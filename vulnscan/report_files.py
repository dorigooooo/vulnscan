"""Write JSON, spreadsheet-safe CSV, and standalone HTML assessment files."""

from __future__ import annotations

import csv
import json
from collections.abc import Iterable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import asdict
from datetime import UTC, datetime
from itertools import chain
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
from typing import TextIO

from .collection import CollectionContext
from .coverage import COVERAGE_STATES, AdvisoryCoverage, endpoint_coverage
from .inventory import Inventory
from .kev import KevCatalog
from .metrics import RunMetrics
from .report_html import _HTML, _HTML_END
from .report_model import ReportFiles, ReportFinding, _counts, _risk_order, report_views
from .report_names import report_label
from .services import Exposure
from .vulndb import NVD_ATTRIBUTION

_CSV_COLUMNS = (
    "ip", "protocol", "port", "rule_id", "title", "severity", "status", "kev_status",
    "cvss_score", "cvss_source", "cpe_name", "description", "review_reason", "evidence", "remediation",
    "product", "version", "finding_key", "triage_status", "triage_reason", "triage_owner", "triage_expires",
    "original_severity", "firewall_exposure", "firewall_priority", "firewall_policy_ids", "firewall_vip_names",
    "firewall_reasons",
)


def write_reports(
    inventory: Inventory,
    findings: Iterable[ReportFinding],
    *,
    exposure: Exposure = Exposure.INTERNAL,
    output_dir: str | Path = "reports",
    generated_at: datetime | None = None,
    advisory_lookup_enabled: bool = False,
    kev_catalog: KevCatalog | None = None,
    warnings: Iterable[str] = (),
    advisory_coverage: Iterable[AdvisoryCoverage] = (),
    collection: CollectionContext | None = None,
    metrics: RunMetrics | None = None,
    firewall: dict | None = None,
) -> ReportFiles:
    """Write all three formats with the same UTC timestamp and return their paths."""
    started = perf_counter()
    generated_at = generated_at if generated_at is not None else datetime.now(UTC)
    if generated_at.utcoffset() is None:
        raise ValueError("Report timestamp must include a time zone")
    generated_at = generated_at.astimezone(UTC)
    items = sorted((finding.as_dict() for finding in findings), key=_risk_order)
    hosts = [{**asdict(host), "ip": str(host.ip)} for host in inventory.hosts]
    coverage = endpoint_coverage(advisory_coverage)
    report = {
        "schema_version": 1,
        "generated_at": generated_at.isoformat(),
        "inventory_source": str(inventory.source),
        "exposure": exposure,
        "warnings": [*inventory.warnings, *warnings],
        "advisory_lookup_enabled": advisory_lookup_enabled,
        "nvd_attribution": NVD_ATTRIBUTION if advisory_lookup_enabled else None,
        "kev_catalog": _catalog_metadata(kev_catalog),
        "hosts": hosts,
        "findings": items,
        "advisory_coverage": [asdict(item) for item in coverage],
        "collection": asdict(collection) if collection is not None else None,
    }
    if firewall is not None:
        report["firewall_exposure"] = firewall
    active = [item for item in items if item["triage"] is None]
    sections, top_risks = report_views(hosts, items)
    summary = _counts(active)
    report["summary"] = {
        "host_count": len(sections),
        "confirmed_count": sum(bucket["confirmed"] for bucket in summary.values()),
        "review_count": sum(bucket["review"] for bucket in summary.values()),
        "kev_count": sum(bool(item["kev_status"]) for item in active),
        "suppressed_count": len(items) - len(active),
        "advisory_coverage": {status: sum(item.status == status for item in coverage) for status in COVERAGE_STATES},
        "by_severity": summary,
    }

    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    label = report_label(generated_at, report["collection"])
    published: list[Path] = []
    with _reserve_report_files(directory, generated_at, label) as paths, TemporaryDirectory(
        prefix=".vulnscan-", dir=directory,
    ) as staging:
        staging_dir = Path(staging)
        json_path = staging_dir / paths.json.name
        csv_path = staging_dir / paths.csv.name
        html_path = staging_dir / paths.html.name
        _write_csv(csv_path, items, firewall)
        with (
            json_path.open("w", encoding="utf-8") as json_stream,
            html_path.open("w", encoding="utf-8", errors="backslashreplace") as html_stream,
        ):
            _write_json_fields(json_stream, report)
            template = _HTML.stream(report=report, sections=sections, top_risks=top_risks, label=paths.label,
                                    report_id=paths.json.name)
            template.enable_buffering(64)
            html_stream.writelines(template)
            json_stream.flush()
            html_stream.flush()
            health = []
            if metrics is not None:
                stage = metrics.stages["reports"]
                stage.items = len(hosts)
                stage.durations.append(perf_counter() - started)
                health = metrics.snapshot()
                json_stream.write(',\n"metrics":' + json.dumps(health, allow_nan=False))
            json_stream.write("\n}\n")
            html_stream.write(_HTML_END.render(report=report, metrics=health))
        try:
            for pending, destination in ((json_path, paths.json), (csv_path, paths.csv), (html_path, paths.html)):
                pending.replace(destination)
                published.append(destination)
        except (OSError, KeyboardInterrupt):
            for destination in published:
                with suppress(OSError):
                    destination.unlink()
            raise
    return paths


@contextmanager
def _reserve_report_files(directory: Path, instant: datetime, label: str) -> Iterator[ReportFiles]:
    """Reserve one basename across all three formats and concurrent writers."""
    base = f"vulnscan-{instant.astimezone():%Y-%m-%d-%H%M}"
    number = 1
    while True:
        stem = base if number == 1 else f"{base}-{number}"
        paths = ReportFiles(directory / f"{stem}.json", directory / f"{stem}.csv", directory / f"{stem}.html", label)
        destinations = (paths.json, paths.csv, paths.html)
        if any(path.exists() or path.is_symlink() for path in destinations):
            number += 1
            continue
        claim = directory / f".{stem}.lock"
        try:
            claim.mkdir()
        except FileExistsError:
            number += 1
            continue
        try:
            if not any(path.exists() or path.is_symlink() for path in destinations):
                yield paths
                return
        finally:
            claim.rmdir()
        number += 1


def _write_json_fields(stream: TextIO, report: dict) -> None:
    """Serialize each record, leaving space for the final run-health footer."""
    encoder = json.JSONEncoder(separators=(",", ":"), allow_nan=False)
    stream.write("{")
    for index, (key, value) in enumerate(report.items()):
        stream.write(",\n" if index else "\n")
        stream.write(encoder.encode(key) + ":")
        if not isinstance(value, list):
            stream.write(encoder.encode(value))
            continue
        stream.write("[")
        for row_index, record in enumerate(value):
            if row_index:
                stream.write(",\n")
            stream.write(encoder.encode(record))
        stream.write("]")


def _catalog_metadata(catalog: KevCatalog | None) -> dict | None:
    if catalog is None:
        return None
    return {
        "version": catalog.version,
        "released_at": catalog.released_at.isoformat(),
        "fetched_at": catalog.fetched_at.isoformat(),
        "stale": catalog.is_stale,
        "warning": catalog.warning,
    }


def _write_csv(path: Path, findings: Iterable[dict], firewall: dict | None = None) -> None:
    with path.open("w", encoding="utf-8-sig", errors="backslashreplace", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=_CSV_COLUMNS, quoting=csv.QUOTE_ALL)
        writer.writeheader()
        firewall_rows = ({**issue, "triage": None, "status": "Configuration observation"}
                         for issue in (firewall["findings"] if firewall else ()))
        for item in chain(findings, firewall_rows):
            row = {key: item.get(key) for key in _CSV_COLUMNS}
            row["evidence"] = "\n".join(item["evidence"])
            if reach := item.get("firewall"):
                row["firewall_exposure"] = reach["status"]
                row["firewall_policy_ids"] = ", ".join(reach["policy_ids"])
                row["firewall_vip_names"] = ", ".join(reach["vip_names"])
                row["firewall_reasons"] = "\n".join(reach["reasons"])
            elif issue_policy := item.get("policy_id"):
                row["firewall_policy_ids"] = issue_policy
            if issue_vip := item.get("vip_name"):
                row["firewall_vip_names"] = issue_vip
            if item["triage"]:
                for field, value in item["triage"].items():
                    row[f"triage_{field}"] = value
            writer.writerow({key: _csv_cell(value) for key, value in row.items()})


def _csv_cell(value: object) -> object:
    if isinstance(value, str):
        trimmed = value.lstrip(" \t\r\n\v\f\ufeff")
        if value.startswith(("\t", "\r", "\n")) or trimmed.startswith(tuple("=+-@＝＋－＠")):
            return "'" + value
    return value
