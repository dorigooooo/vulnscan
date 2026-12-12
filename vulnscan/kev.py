"""Annotate matched CVEs using CISA's Known Exploited Vulnerabilities catalog."""

from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Iterable
from contextlib import closing
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from http.client import HTTPException
from pathlib import Path
from time import time
from urllib.error import HTTPError
from urllib.request import Request, build_opener

from .services import Severity
from .vulndb import CveMatch, NoRedirect

KEV_CATALOG_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
ACTIVELY_EXPLOITED = "ACTIVELY EXPLOITED"
_REFRESH_SECONDS = 24 * 60 * 60
_MAX_CATALOG_BYTES = 16 * 1024 * 1024
_CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
open_catalog = build_opener(NoRedirect()).open


class KevError(RuntimeError):
    """A usable CISA catalog could not be obtained."""


@dataclass(frozen=True, slots=True)
class KevCatalog:
    """A validated catalog snapshot and its local freshness information."""

    cve_ids: frozenset[str]
    version: str
    released_at: datetime
    fetched_at: datetime
    warning: str | None = None

    @property
    def is_stale(self) -> bool:
        """Return whether the snapshot is an expired fallback."""
        return self.warning is not None

    def annotate(self, advisory: CveMatch) -> CveMatch:
        """Raise KEV matches to Critical while retaining CVSS and review evidence."""
        if advisory.cve_id not in self.cve_ids:
            return advisory
        return replace(advisory, severity=Severity.CRITICAL, kev_status=ACTIVELY_EXPLOITED)

    def annotate_all(self, advisories: Iterable[CveMatch]) -> tuple[CveMatch, ...]:
        """Apply this snapshot to matched CVEs in their original order."""
        return tuple(self.annotate(advisory) for advisory in advisories)


def load_kev(cache_path: str | Path | None = None, *, timeout: float = 15.0) -> KevCatalog:
    """Load a cached catalog or reserve its refresh for the next 24 hours.

    A shared SQLite database coordinates refresh attempts across processes.
    Failed downloads and invalid responses leave the last usable copy intact.
    If the first download fails, raise KevError and preserve the daily cooldown.
    """
    if timeout <= 0:
        raise ValueError("KEV download timeout must be positive")
    path = Path(cache_path) if cache_path is not None else Path.home() / ".vulnscan" / "kev.sqlite3"
    path.parent.mkdir(parents=True, exist_ok=True)

    with closing(sqlite3.connect(path)) as db, db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS kev_cache (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                last_attempt REAL NOT NULL,
                fetched_at REAL,
                payload BLOB
            )
        """)
        db.execute("BEGIN IMMEDIATE")
        attempt_time = time()
        row = db.execute("SELECT last_attempt, fetched_at, payload FROM kev_cache WHERE id = 1").fetchone()
        cached = _read_cached(row[1], row[2]) if row is not None else None
        if cached is not None and attempt_time - cached.fetched_at.timestamp() < _REFRESH_SECONDS:
            return cached
        if row is not None and attempt_time - row[0] < _REFRESH_SECONDS:
            return _stale_or_error(cached, "A KEV refresh was attempted within the last 24 hours.")
        db.execute("""
            INSERT INTO kev_cache (id, last_attempt) VALUES (1, ?)
            ON CONFLICT(id) DO UPDATE SET last_attempt = excluded.last_attempt
        """, (attempt_time,))

    try:
        payload = _download_catalog(timeout)
        fetched_at = time()
        catalog = _parse_catalog(payload, fetched_at)
    except KevError as exc:
        if cached is None:
            raise
        return _stale_or_error(cached, str(exc))

    with closing(sqlite3.connect(path)) as db, db:
        db.execute(
            "UPDATE kev_cache SET fetched_at = ?, payload = ? WHERE id = 1 AND last_attempt = ?",
            (fetched_at, payload, attempt_time),
        )
    return catalog


def cache_status(cache_path: Path | None = None) -> str:
    """Read catalog freshness without creating a file or refreshing it."""
    path = cache_path if cache_path is not None else Path.home() / ".vulnscan" / "kev.sqlite3"
    if not path.is_file():
        return "missing"
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        row = db.execute("SELECT fetched_at, payload FROM kev_cache WHERE id = 1").fetchone()
    catalog = _read_cached(*row) if row is not None else None
    if catalog is None:
        return "no usable catalog"
    return "fresh" if time() - catalog.fetched_at.timestamp() < _REFRESH_SECONDS else "stale"


def _stale_or_error(cached: KevCatalog | None, reason: str) -> KevCatalog:
    if cached is None:
        raise KevError(f"{reason} No usable KEV catalog is cached.")
    return replace(cached, warning=f"{reason} Using the last cached KEV catalog.")


def _read_cached(fetched_at: float | None, payload: bytes | None) -> KevCatalog | None:
    if fetched_at is None or payload is None:
        return None
    try:
        return _parse_catalog(payload, fetched_at)
    except KevError:
        return None


def _download_catalog(timeout: float) -> bytes:
    request = Request(KEV_CATALOG_URL, headers={"Accept": "application/json", "User-Agent": "vulnscan"})
    try:
        with open_catalog(request, timeout=timeout) as response:
            payload = response.read(_MAX_CATALOG_BYTES + 1)
    except HTTPError as exc:
        exc.close()
        raise KevError(f"The CISA KEV download failed with HTTP {exc.code}.") from exc
    except (OSError, HTTPException) as exc:
        raise KevError("Could not download the CISA KEV catalog.") from exc
    if len(payload) > _MAX_CATALOG_BYTES:
        raise KevError("The CISA KEV catalog exceeds the 16 MiB input limit.")
    return payload


def _parse_catalog(payload: bytes, fetched_at: float) -> KevCatalog:
    try:
        document = json.loads(payload)
    except (TypeError, ValueError, RecursionError) as exc:
        raise KevError("The KEV catalog is not valid JSON.") from exc
    if not isinstance(document, dict):
        raise KevError("The KEV catalog must be a JSON object.")

    entries = document.get("vulnerabilities")
    count = document.get("count")
    version = document.get("catalogVersion")
    release = document.get("dateReleased")
    if not isinstance(entries, list) or type(count) is not int or count != len(entries):
        raise KevError("The KEV catalog entry count does not match its vulnerabilities array.")
    if not isinstance(version, str) or not version.strip() or not isinstance(release, str):
        raise KevError("The KEV catalog is missing its version or release date.")
    try:
        released_at = datetime.fromisoformat(release)
        if released_at.utcoffset() is None:
            raise ValueError("Missing time zone")
        released_at = released_at.astimezone(UTC)
        fetched = datetime.fromtimestamp(fetched_at, UTC)
    except (TypeError, ValueError, OverflowError, OSError) as exc:
        raise KevError("The KEV catalog has invalid timestamp metadata.") from exc

    cve_ids: set[str] = set()
    for entry in entries:
        cve_id = entry.get("cveID") if isinstance(entry, dict) else None
        if not isinstance(cve_id, str) or not _CVE_ID.fullmatch(cve_id) or cve_id in cve_ids:
            raise KevError("The KEV catalog contains an invalid or duplicate CVE identifier.")
        cve_ids.add(cve_id)
    return KevCatalog(frozenset(cve_ids), version, released_at, fetched)
