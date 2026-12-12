"""Regenerate the documentation report from the local synthetic fixture."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory

from vulnscan.collection import CollectionContext
from vulnscan.inventory import load_inventory
from vulnscan.kev import KevCatalog
from vulnscan.report import ReportFinding, write_reports
from vulnscan.services import Exposure, configuration_findings
from vulnscan.tls_check import tls_findings
from vulnscan.vulndb import CveMatch, cvss_severity

_ROOT = Path(__file__).resolve().parents[1]
_FIXTURE = Path("tests/fixtures/synthetic_inventory.json")
_ASSESSED_AT = datetime(2026, 12, 12, 20, 0, tzinfo=UTC)


def main() -> None:
    """Use real report formatting with synthetic CVE and KEV matches."""
    fixture_path = _ROOT / _FIXTURE
    inventory = replace(
        load_inventory(fixture_path),
        source=Path(_FIXTURE.name),
        warnings=("Demonstration only. All host observations, CVE IDs, and KEV designations are synthetic.",),
    )
    records = json.loads(fixture_path.read_text(encoding="utf-8"))["demo_advisories"]
    catalog = KevCatalog(
        cve_ids=frozenset(record["cve_id"] for record in records if record.get("kev")),
        version="synthetic-demo",
        released_at=_ASSESSED_AT,
        fetched_at=_ASSESSED_AT,
    )
    findings = []
    endpoints = {}
    for host in inventory.hosts:
        findings.extend(ReportFinding.from_configuration(item) for item in configuration_findings(host))
        findings.extend(ReportFinding.from_configuration(item) for item in tls_findings(host, as_of=_ASSESSED_AT))
        for service in host.services:
            endpoints[str(host.ip), service.port] = host, service

    for record in records:
        host, service = endpoints[record["ip"], record["port"]]
        match = CveMatch(
            cve_id=record["cve_id"],
            cpe_name=record["cpe_name"],
            description=record["description"],
            cvss_score=record["cvss_score"],
            severity=cvss_severity(record["cvss_score"]),
            cvss_source="synthetic fixture",
            review_reason=record.get("review_reason"),
        )
        findings.append(ReportFinding.from_advisory(host, service, catalog.annotate(match), Exposure.INTERNAL))

    report = _ROOT / "docs" / "sample-report.html"
    with TemporaryDirectory(prefix="vulnscan-sample-") as staging:
        files = write_reports(
            inventory, findings, output_dir=staging, generated_at=_ASSESSED_AT,
            advisory_lookup_enabled=True, kev_catalog=catalog,
            collection=CollectionContext("192.0.2.0/24, 198.51.100.0/24", "Synthetic lab"),
        )
        copyfile(files.html, report)
    print(report.relative_to(_ROOT))


if __name__ == "__main__":
    main()
