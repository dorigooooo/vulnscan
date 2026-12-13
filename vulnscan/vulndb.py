"""Correlate imported application identities with NVD CVE advisories."""

from __future__ import annotations

import json
import os
import re
import sqlite3
from collections import OrderedDict
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC
from email.message import Message
from email.utils import parsedate_to_datetime
from http.client import HTTPException
from pathlib import Path
from time import sleep, time
from typing import IO
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .inventory import ServiceEvidence
from .services import Severity, normalize_service

NVD_ATTRIBUTION = "This product uses data from the NVD API but is not endorsed or certified by the NVD."
_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_RETRYABLE = {403, 429, 503}
_CACHE_SECONDS = 24 * 60 * 60
_MAX_RETRY_WAIT = 120.0
_MAX_PAGE_BYTES = 32 * 1024 * 1024
_COMPONENT = re.compile(r"[a-z0-9._-]+", re.ASCII)
_RELEASE = re.compile(r"[0-9]+(?:\.[0-9]+){1,3}")
_BOUNDARY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+:-]{0,63}")
_CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
_PRODUCTS = {
    "apache httpd": ("apache", "http_server"),
    "apache http server": ("apache", "http_server"),
    "nginx": ("f5", "nginx"),
    "postgresql": ("postgresql", "postgresql"),
}


class NvdError(RuntimeError):
    """The advisory query could not complete."""


@dataclass(frozen=True, slots=True)
class ProductMatch:
    """CPE lookup identity and any reason to review its attribution."""

    cpe_name: str | None
    review_reason: str | None = None


@dataclass(frozen=True, slots=True)
class CveMatch:
    """An advisory association with the original CVSS score and report severity."""

    cve_id: str
    cpe_name: str
    description: str | None
    cvss_score: float | None
    severity: Severity | None
    cvss_source: str | None
    review_reason: str | None
    kev_status: str | None = None
    affected_until: str | None = None
    affected_end_inclusive: bool = False

    @property
    def needs_review(self) -> bool:
        """Return whether the identity or NVD applicability needs review."""
        return self.review_reason is not None


@dataclass(frozen=True, slots=True)
class AdvisoryLookup:
    """A product resolution and the advisories returned for it."""

    product: ProductMatch
    advisories: tuple[CveMatch, ...] = ()


def match_product(service: ServiceEvidence) -> ProductMatch:
    """Resolve one versioned application CPE without guessing from a port.

    Simple formatted CPE 2.3 and URI-bound CPEs are accepted. A curated product
    label can supply a lookup candidate, but its results require review.
    """
    identity = normalize_service(service)
    if identity.identification_method == "table":
        return ProductMatch(None, "The service identity was inferred from the port table.")
    product = " ".join((identity.product or "").casefold().split())
    vendor_product = _PRODUCTS.get(product)
    version = (identity.version or "").strip().lower()
    non_application_prefixes = ("cpe:2.3:o:", "cpe:2.3:h:", "cpe:/o:", "cpe:/h:")
    application_cpes = [cpe for cpe in identity.cpes if not cpe.lower().startswith(non_application_prefixes)]
    if application_cpes:
        return _match_imported_cpe(application_cpes, vendor_product, product, version, identity.confidence)

    if vendor_product is None or not _RELEASE.fullmatch(version):
        return ProductMatch(None, "No exact application CPE or unambiguous product label and release were recorded.")
    parts = ("a", *vendor_product, version, *("*",) * 7)
    return ProductMatch(_format_cpe(parts), "The CPE was inferred from the product label and release.")


def _match_imported_cpe(
    application_cpes: list[str], vendor_product: tuple[str, str] | None, product: str, version: str,
    confidence: int | None,
) -> ProductMatch:
    parsed = {_cpe_parts(cpe) for cpe in application_cpes}
    if len(parsed) != 1:
        return ProductMatch(None, "Imported CPEs are ambiguous or use unsupported encoding.")
    parts, = parsed
    if parts is None:
        return ProductMatch(None, "The imported CPE uses unsupported encoding.")
    if parts[0] != "a" or any(part in {"*", "-"} for part in parts[1:4]):
        return ProductMatch(None, "The imported application CPE lacks a specific product or version.")
    if version and version != parts[3]:
        return ProductMatch(None, "The imported version disagrees with the CPE version.")
    reason = None
    if parts[1:3] == ("nginx", "nginx"):
        parts = ("a", "f5", *parts[2:])
        reason = "The imported NGINX CPE uses a deprecated vendor name."
    if vendor_product is not None and vendor_product != parts[1:3]:
        return ProductMatch(None, "The product label disagrees with the imported CPE.")
    if vendor_product is None and product:
        label = " ".join(re.split(r"[ _-]+", product))
        cpe_product = " ".join(re.split(r"[ _-]+", parts[2]))
        if label not in {cpe_product, f"{parts[1]} {cpe_product}"}:
            reason = reason or "The product label could not be corroborated against the imported CPE."
    if confidence is not None and confidence < 10:
        reason = reason or "The collector reported less than full identity confidence."
    return ProductMatch(_format_cpe(parts), reason)


def _cpe_parts(value: str) -> tuple[str, ...] | None:
    value = value.strip().lower()
    if value.startswith("cpe:2.3:"):
        parts = tuple(value.removeprefix("cpe:2.3:").split(":"))
    elif value.startswith("cpe:/"):
        uri_parts = value.removeprefix("cpe:/").split(":")
        if not 3 <= len(uri_parts) <= 7:
            return None
        # URI binding omits the four extended attributes. Its last field is language.
        parts = tuple(part or "*" for part in uri_parts) + ("*",) * (11 - len(uri_parts))
    else:
        return None
    if len(parts) != 11 or parts[0] not in {"a", "o", "h"}:
        return None
    if any(part != "*" and not _COMPONENT.fullmatch(part) for part in parts):
        return None
    return parts


def _format_cpe(parts: tuple[str, ...]) -> str:
    return "cpe:2.3:" + ":".join(parts)


def cvss_severity(score: float) -> Severity:
    """Map a valid CVSS v3.1 base score to the tool's severity scale."""
    if not 0 <= score <= 10:
        raise ValueError("CVSS base score must be between 0 and 10")
    if score >= 9:
        return Severity.CRITICAL
    if score >= 7:
        return Severity.HIGH
    if score >= 4:
        return Severity.MEDIUM
    return Severity.LOW if score > 0 else Severity.INFO


class NoRedirect(HTTPRedirectHandler):
    """Keep advisory requests on their configured endpoints."""

    def redirect_request(
        self, req: Request, fp: IO[bytes], code: int, msg: str, headers: Message, newurl: str
    ) -> None:
        # The API key is scoped to the configured NVD endpoint.
        return None


class NvdClient:
    """Synchronous NVD client with expiring SQLite results and shared pacing.

    The key comes from ``NVD_API_KEY`` when the client is constructed. Clients
    using the same database share a request budget within each key tier.
    """

    def __init__(
        self,
        cache_path: str | Path | None = None,
        *,
        cache_ttl: int = _CACHE_SECONDS,
        timeout: float = 15.0,
        max_retries: int = 3,
    ) -> None:
        if cache_ttl <= 0 or timeout <= 0 or max_retries < 0:
            raise ValueError("Use a positive cache TTL and timeout and a nonnegative retry count")
        self._cache_path = Path(cache_path) if cache_path is not None else Path.home() / ".vulnscan" / "nvd.sqlite3"
        self._cache_path.parent.mkdir(parents=True, exist_ok=True)
        self._cache_ttl = cache_ttl
        self._timeout = timeout
        self._max_retries = max_retries
        self._api_key = os.environ.get("NVD_API_KEY", "").strip()
        self._tier = "keyed" if self._api_key else "public"
        self._spacing = 0.61 if self._api_key else 6.1
        self._opener = build_opener(NoRedirect())
        self._memory: OrderedDict[str, tuple[float, list[dict]]] = OrderedDict()
        with closing(sqlite3.connect(self._cache_path)) as db, db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS nvd_cache (
                    cpe_name TEXT PRIMARY KEY, expires_at REAL NOT NULL, payload TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS nvd_rate (
                    tier TEXT PRIMARY KEY, next_request REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS nvd_pages (
                    cpe_name TEXT NOT NULL, start_index INTEGER NOT NULL,
                    expires_at REAL NOT NULL, payload TEXT NOT NULL,
                    PRIMARY KEY (cpe_name, start_index)
                );
            """)

    def lookup(self, service: ServiceEvidence) -> AdvisoryLookup:
        """Look up advisories for an imported service identity."""
        product = match_product(service)
        cpe_name = product.cpe_name
        if cpe_name is None:
            return AdvisoryLookup(product)
        records = self._cached_records(cpe_name)
        if records is None:
            records = self._fetch_records(cpe_name)
            expires_at = time() + self._cache_ttl
            with closing(sqlite3.connect(self._cache_path)) as db, db:
                db.execute(
                    "INSERT OR REPLACE INTO nvd_cache VALUES (?, ?, ?)",
                    (cpe_name, expires_at, json.dumps(records)),
                )
                db.execute("DELETE FROM nvd_pages WHERE cpe_name = ?", (cpe_name,))
            self._remember(cpe_name, expires_at, records)
        return AdvisoryLookup(product, tuple(_advisory(record, cpe_name, product) for record in records))

    def _cached_records(self, cpe_name: str) -> list[dict] | None:
        now = time()
        entry = self._memory.get(cpe_name)
        if entry is not None and entry[0] > now:
            self._memory.move_to_end(cpe_name)
            return entry[1]
        with closing(sqlite3.connect(self._cache_path)) as db, db:
            row = db.execute(
                "SELECT expires_at, payload FROM nvd_cache WHERE cpe_name = ? AND expires_at > ?",
                (cpe_name, now),
            ).fetchone()
        if row is None:
            return None
        try:
            records = _records(json.loads(row[1]))
        except (ValueError, NvdError):
            return None
        self._remember(cpe_name, row[0], records)
        return records

    def _remember(self, cpe_name: str, expires_at: float, records: list[dict]) -> None:
        self._memory[cpe_name] = (expires_at, records)
        self._memory.move_to_end(cpe_name)
        if len(self._memory) > 16:
            self._memory.popitem(last=False)

    def _fetch_records(self, cpe_name: str) -> list[dict]:
        records: dict[str, dict] = {}
        start = 0
        expected_total = None
        use_checkpoint = True
        with closing(sqlite3.connect(self._cache_path)) as db, db:
            db.execute("DELETE FROM nvd_pages WHERE expires_at <= ?", (time(),))
        while True:
            saved = None
            if use_checkpoint:
                with closing(sqlite3.connect(self._cache_path)) as db:
                    saved = db.execute(
                        "SELECT payload FROM nvd_pages WHERE cpe_name = ? AND start_index = ? AND expires_at > ?",
                        (cpe_name, start, time()),
                    ).fetchone()
                use_checkpoint = saved is not None
            query = urlencode({"cpeName": cpe_name, "startIndex": start, "resultsPerPage": 200})
            if saved:
                try:
                    page = json.loads(saved[0])
                    rows, total = _page_rows(page, start)
                except (NvdError, ValueError):
                    self._discard_pages(cpe_name)
                    raise NvdError("NVD checkpoint was unreadable. Retry to start from the first page.") from None
            else:
                page = self._get_page(f"{_API_URL}?{query}&isVulnerable&noRejected")
                rows, total = _page_rows(page, start)
            page_ids = {row["cve"]["id"] for row in rows}
            if (expected_total is not None and total != expected_total
                    or len(page_ids) != len(rows) or page_ids & records.keys()):
                self._discard_pages(cpe_name)
                raise NvdError("NVD results changed between pages. Retry the lookup from the first page.")
            expected_total = total
            if not saved and start + len(rows) < total:
                with closing(sqlite3.connect(self._cache_path)) as db, db:
                    db.execute("DELETE FROM nvd_pages WHERE cpe_name = ? AND start_index >= ?", (cpe_name, start))
                    db.execute(
                        "INSERT INTO nvd_pages VALUES (?, ?, ?, ?)",
                        (cpe_name, start, time() + self._cache_ttl, json.dumps(page)),
                    )
            for row in rows:
                cve = row["cve"]
                if cve.get("vulnStatus") != "Rejected":
                    records[cve["id"]] = row
            start += len(rows)
            if start >= total:
                return list(records.values())

    def _discard_pages(self, cpe_name: str) -> None:
        with closing(sqlite3.connect(self._cache_path)) as db, db:
            db.execute("DELETE FROM nvd_pages WHERE cpe_name = ?", (cpe_name,))

    def _get_page(self, url: str) -> dict:
        headers = {"Accept": "application/json"}
        if self._api_key:
            headers["apiKey"] = self._api_key
        request = Request(url, headers=headers)
        for attempt in range(self._max_retries + 1):
            self._reserve_request()
            try:
                with self._opener.open(request, timeout=self._timeout) as response:
                    payload = response.read(_MAX_PAGE_BYTES + 1)
                break
            except HTTPError as exc:
                with exc:
                    status = exc.code
                    if status in _RETRYABLE:
                        delay = max(min(60, 2 ** min(attempt, 6)), _retry_after(exc.headers.get("Retry-After")))
                        self._defer_requests(delay)
                    if status not in _RETRYABLE or attempt == self._max_retries:
                        raise NvdError(f"NVD request failed with HTTP {status}") from None
            except (URLError, OSError, HTTPException) as exc:
                raise NvdError("Could not complete the NVD request") from exc
        if len(payload) > _MAX_PAGE_BYTES:
            raise NvdError("NVD returned a page larger than 32 MiB")
        try:
            page = json.loads(payload)
        except (ValueError, RecursionError) as exc:
            raise NvdError("NVD returned invalid JSON") from exc
        if not isinstance(page, dict):
            raise NvdError("NVD response must be a JSON object")
        return page

    def _reserve_request(self) -> None:
        while True:
            with closing(sqlite3.connect(self._cache_path, isolation_level="IMMEDIATE")) as db, db:
                db.execute("BEGIN IMMEDIATE")
                row = db.execute("SELECT next_request FROM nvd_rate WHERE tier = ?", (self._tier,)).fetchone()
                now = time()
                delay = row[0] - now if row is not None else 0.0
                if delay <= 0:
                    db.execute("INSERT OR REPLACE INTO nvd_rate VALUES (?, ?)", (self._tier, now + self._spacing))
                    return
            if delay > _MAX_RETRY_WAIT:
                raise NvdError("NVD requests are deferred by Retry-After. Try the lookup later.")
            sleep(delay)

    def _defer_requests(self, delay: float) -> None:
        with closing(sqlite3.connect(self._cache_path)) as db, db:
            db.execute(
                "UPDATE nvd_rate SET next_request = MAX(next_request, ?) WHERE tier = ?",
                (time() + delay, self._tier),
            )


def _retry_after(value: str | None) -> float:
    if not value:
        return 0.0
    value = value.strip()
    if value.isascii() and value.isdigit() and len(value) <= 9:
        return float(value)
    try:
        timestamp = parsedate_to_datetime(value)
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=UTC)
        return max(0.0, timestamp.timestamp() - time())
    except (ValueError, OverflowError, OSError):
        return 0.0


def _page_rows(page: object, start: int) -> tuple[list[dict], int]:
    if not isinstance(page, dict):
        raise NvdError("NVD returned an invalid result page")
    rows = _records(page.get("vulnerabilities"))
    total = page.get("totalResults")
    offset = page.get("startIndex")
    if type(total) is not int or type(offset) is not int or offset != start or total < start + len(rows):
        raise NvdError("NVD returned invalid pagination metadata")
    if not rows and start < total:
        raise NvdError("NVD returned an empty page before the end of the results")
    return rows, total


def _records(value: object) -> list[dict]:
    if not isinstance(value, list):
        raise NvdError("NVD response is missing its vulnerabilities array")
    for wrapper in value:
        cve = wrapper.get("cve") if isinstance(wrapper, dict) else None
        cve_id = cve.get("id") if isinstance(cve, dict) else None
        if not isinstance(cve_id, str) or not _CVE_ID.fullmatch(cve_id):
            raise NvdError("NVD response contains an invalid CVE record")
    return value


def _advisory(wrapper: dict, cpe_name: str, product: ProductMatch) -> CveMatch:
    cve = wrapper["cve"]
    descriptions = _objects(cve.get("descriptions"))
    description = next(
        (entry["value"] for entry in descriptions if entry.get("lang") == "en" and isinstance(entry.get("value"), str)),
        None,
    )
    score, source = _cvss(cve.get("metrics"))
    reasons = [product.review_reason] if product.review_reason else []
    matches = _product_matches(cve.get("configurations"), cpe_name)
    if matches is None:
        reasons.append("Check the NVD applicability statement for additional products, qualifiers, or conditions.")
    boundary, inclusive = _shared_boundary(matches) if matches and not reasons else (None, False)
    return CveMatch(
        cve_id=cve["id"],
        cpe_name=cpe_name,
        description=description,
        cvss_score=score,
        severity=cvss_severity(score) if score is not None else None,
        cvss_source=source,
        review_reason=" ".join(reasons) or None,
        affected_until=boundary,
        affected_end_inclusive=inclusive,
    )


def _objects(value: object) -> list[dict]:
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        return []
    return value


def _cvss(metrics: object) -> tuple[float | None, str | None]:
    if not isinstance(metrics, dict):
        return None, None
    candidates: list[tuple[int, float, str | None]] = []
    for metric in _objects(metrics.get("cvssMetricV31")):
        data = metric.get("cvssData")
        score = data.get("baseScore") if isinstance(data, dict) else None
        if not isinstance(score, (int, float)) or isinstance(score, bool) or not 0 <= score <= 10:
            continue
        source = metric.get("source")
        source = source if isinstance(source, str) else None
        priority = 0 if source == "nvd@nist.gov" else 1 if metric.get("type") == "Primary" else 2
        candidates.append((priority, float(score), source))
    if not candidates:
        return None, None
    _, score, source = min(candidates, key=lambda candidate: candidate[0])
    return score, source


def _product_matches(configurations: object, cpe_name: str) -> list[dict] | None:
    """Return constraints only for simple applicability to the queried product."""
    product = _cpe_parts(cpe_name)
    configs = _objects(configurations)
    if product is None or not configs:
        return None
    results = []
    for config in configs:
        nodes = _objects(config.get("nodes"))
        if not _simple_group(config, nodes):
            return None
        for node in nodes:
            matches = _objects(node.get("cpeMatch"))
            if not _simple_group(node, matches) or node.get("children") or node.get("nodes"):
                return None
            for match in matches:
                criteria = match.get("criteria")
                parts = _cpe_parts(criteria) if isinstance(criteria, str) else None
                if match.get("vulnerable") is not True or parts is None or parts[:3] != product[:3]:
                    return None
                if any(expected not in {"*", observed} for expected, observed in zip(parts[4:], product[4:])):
                    return None
                results.append(match)
    return results


def _shared_boundary(matches: list[dict]) -> tuple[str | None, bool]:
    bounds = set()
    for match in matches:
        exclusive = match.get("versionEndExcluding")
        inclusive = match.get("versionEndIncluding")
        if (exclusive is None) == (inclusive is None):
            return None, False
        value = exclusive if exclusive is not None else inclusive
        if not isinstance(value, str) or not _BOUNDARY.fullmatch(value):
            return None, False
        bounds.add((value, inclusive is not None))
    return next(iter(bounds)) if len(bounds) == 1 else (None, False)


def _simple_group(group: dict, members: list[dict]) -> bool:
    operator = group.get("operator", "OR")
    return bool(members) and not group.get("negate") and (
        operator == "OR" or (operator == "AND" and len(members) == 1)
    )
