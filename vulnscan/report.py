"""Write an assessment as JSON, spreadsheet-safe CSV, and standalone HTML."""

from __future__ import annotations

import csv
import json
import os
import sys
from collections import defaultdict
from collections.abc import Iterable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from itertools import chain
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
from typing import TextIO

from jinja2 import Environment, StrictUndefined
from rich import box
from rich.cells import cell_len, set_cell_size
from rich.console import Console
from rich.table import Table
from rich.text import Text

from .collection import CollectionContext
from .coverage import COVERAGE_STATES, AdvisoryCoverage, endpoint_coverage
from .fortigate_policy import Reachability
from .inventory import HostEvidence, Inventory, ServiceEvidence, Transport
from .kev import KevCatalog
from .metrics import HEALTH_TABLE, RunMetrics
from .report_names import report_label
from .services import ConfigurationFinding, Exposure, Severity
from .targets import Address
from .triage import TriageDecision, finding_key
from .vulndb import NVD_ATTRIBUTION, CveMatch

_SEVERITIES = ("Critical", "High", "Medium", "Low", "Info", "Unrated")
_SEVERITY_STYLES = {"Critical": "bold red", "High": "red", "Medium": "yellow", "Low": "cyan", "Info": "dim"}
_TERMINAL_RULE_LABELS = {
    "advisory.os-identity-review": "OS identity",
    "advisory.identity-review": "Identity review",
}
_IP_WIDTH = len("255.255.255.255")
_PORT_WIDTH = len("tcp/65535")
_PRODUCT_WIDTH = 12
_CSV_COLUMNS = (
    "ip", "protocol", "port", "rule_id", "title", "severity", "status", "kev_status",
    "cvss_score", "cvss_source", "cpe_name", "description", "review_reason", "evidence", "remediation",
    "product", "version", "finding_key", "triage_status", "triage_reason", "triage_owner", "triage_expires",
    "original_severity", "firewall_exposure", "firewall_priority", "firewall_policy_ids", "firewall_vip_names",
    "firewall_reasons",
)


@dataclass(frozen=True, slots=True)
class ReportFinding:
    """A configuration or advisory finding with its original evidence."""

    ip: Address
    port: int | None
    protocol: Transport | None
    rule_id: str
    title: str
    severity: Severity | None
    evidence: tuple[str, ...]
    remediation: str
    review_reason: str | None = None
    kev_status: str | None = None
    cvss_score: float | None = None
    cvss_source: str | None = None
    cpe_name: str | None = None
    description: str | None = None
    product: str | None = None
    version: str | None = None
    triage: TriageDecision | None = None
    original_severity: str | None = None
    firewall: Reachability | None = None
    firewall_priority: str | None = None

    @property
    def finding_key(self) -> str:
        """Identify the finding even when its severity or review status changes."""
        return finding_key(self.ip, self.protocol, self.port, self.rule_id)

    @classmethod
    def from_configuration(cls, finding: ConfigurationFinding) -> ReportFinding:
        """Convert a service or TLS rule result into a report finding."""
        return cls(
            finding.ip, finding.port, finding.protocol, finding.rule_id, finding.title,
            finding.severity, finding.evidence, finding.remediation,
            product=finding.product, version=finding.version,
        )

    @classmethod
    def from_advisory(
        cls, host: HostEvidence, service: ServiceEvidence, advisory: CveMatch, exposure: Exposure
    ) -> ReportFinding:
        """Attach an NVD advisory association to its imported endpoint."""
        cpe = _application_cpe(advisory.cpe_name)
        evidence = (*identity_evidence(service, exposure), f"NVD lookup CPE: {advisory.cpe_name}")
        remediation = ("Check the installed build and configuration against the vendor advisory. "
                       "Apply the supported update or mitigation if it is affected.")
        if advisory.affected_until:
            upper = advisory.affected_until
            if advisory.affected_end_inclusive:
                evidence += (f"NVD lists {upper} as the last affected version (inclusive).",)
                upgrade = f"Upgrade to a vendor-fixed release later than {upper}."
            else:
                evidence += (f"NVD lists {upper} as the exclusive affected-version upper bound.",)
                upgrade = f"Upgrade to {upper} or later if the vendor confirms the release fixes your package."
            remediation = f"Verify the installed package against the vendor advisory. {upgrade}"
        return cls(
            ip=host.ip,
            port=service.port,
            protocol=service.protocol,
            rule_id=advisory.cve_id,
            title=advisory.cve_id,
            severity=advisory.severity,
            evidence=evidence,
            remediation=remediation,
            review_reason=advisory.review_reason,
            kev_status=advisory.kev_status,
            cvss_score=advisory.cvss_score,
            cvss_source=advisory.cvss_source,
            cpe_name=advisory.cpe_name,
            description=advisory.description,
            product=service.product or (cpe[1].replace("_", " ") if cpe else None),
            version=service.version or (cpe[2] if cpe else None),
        )

    def as_dict(self) -> dict:
        """Return the JSON and HTML representation of the finding."""
        item = {
            **asdict(self),
            "ip": str(self.ip),
            "severity": self.severity or "Unrated",
            "status": "Needs review" if self.review_reason else "Confirmed match",
            "finding_key": self.finding_key,
        }
        if self.firewall is None:
            for field in ("firewall", "original_severity", "firewall_priority"):
                item.pop(field)
        return item


def identity_evidence(service: ServiceEvidence, exposure: Exposure) -> tuple[str, ...]:
    """Keep recorded identity observations together for advisory findings."""
    evidence = [f"Assessment exposure: {exposure.value}"]
    for label, value in (("Reported product", service.product), ("Reported version", service.version)):
        if value:
            evidence.append(f"{label}: {value}")
    evidence.extend(f"Imported CPE: {cpe}" for cpe in service.cpes)
    return tuple(evidence)


@dataclass(frozen=True, slots=True)
class ReportFiles:
    """Paths to the three reports written for an assessment."""

    json: Path
    csv: Path
    html: Path
    label: str = "Assessment report"

    def as_dict(self) -> dict[str, str]:
        """Return paths suitable for console output and JSON serialization."""
        return {"json": str(self.json), "csv": str(self.csv), "html": str(self.html)}


@dataclass(frozen=True, slots=True)
class _TerminalRow:
    ip: str
    ports: str
    product: str
    rule: str
    severity: str
    status: str
    compact_ports: str
    compact_rule: str


def print_summary(
    files: ReportFiles, findings: Iterable[ReportFinding], *, exposure: Exposure, width: int | None = None,
    firewall: dict | None = None,
) -> None:
    """Display a compact assessment summary with Rich."""
    console = Console(
        width=width if width is not None else _terminal_width(),
        height=24,
        color_system=None,
        no_color=True,
        legacy_windows=False,
        force_terminal=False,
        force_interactive=False,
        force_jupyter=False,
        markup=False,
        emoji=False,
        highlight=False,
    )
    all_items = [finding.as_dict() for finding in findings]
    items = sorted((item for item in all_items if item["triage"] is None), key=_risk_order)
    console.print(Text(f"Assessment summary ({exposure.value} exposure)", style="bold"))
    counts = Table(box=box.ASCII)
    counts.add_column("Severity")
    counts.add_column("Confirmed", justify="right")
    counts.add_column("Review", justify="right")
    for severity, count in _counts(items).items():
        counts.add_row(Text(severity, style=_SEVERITY_STYLES.get(severity, "")), str(count["confirmed"]), str(count["review"]))
    console.print(counts)
    if len(items) != len(all_items):
        console.print(f"Suppressed findings: {len(all_items) - len(items)}")

    if items:
        rows = _terminal_rows(items)
        console.print(Text("Top findings", style="bold"))
        console.print(_terminal_table(rows[:10], console.width))
        if len(rows) > 10:
            console.print(f"Showing 10 of {len(rows)} rows. See the reports for the full list.")
    else:
        console.print("No findings were generated.")
    if firewall is not None:
        console.print(Text("Firewall exposure", style="bold"))
        for status, count in firewall["counts"].items():
            console.print(_terminal_text(f"  {status} · {count} recorded endpoints"))
        for item in [entry for entry in items if (entry.get("firewall") or {}).get("status") == "Internet-exposed"][:5]:
            policies = ", ".join(item["firewall"]["policy_ids"])
            vips = ", ".join(item["firewall"]["vip_names"])
            console.print(_terminal_text(
                f"  {_endpoint_label(item)} · {item['rule_id']} · {item['original_severity']} → {item['severity']}"
                + (f" · Policies {policies}" if policies else "") + (f" · VIPs {vips}" if vips else "")
            ))
        for issue in firewall["findings"][:10]:
            evidence = issue["evidence"][0]
            console.print(_terminal_text(f"  {issue['severity']} · {issue['title']} · {evidence}"))
        if len(firewall["findings"]) > 10:
            console.print("  See the reports for all firewall findings.")
        for warning in firewall["warnings"]:
            console.print(_terminal_text(f"  Review · {warning}"))
    console.print(Text("Reports", style="bold"))
    console.print(_terminal_text(f"  {files.html.parent} · {files.label}"), soft_wrap=True)
    console.print(Text.assemble(("  HTML  ", "bold"), _terminal_text(str(files.html))), soft_wrap=True)


def _terminal_width() -> int:
    """Measure stdout directly, using a fixed width for redirected output."""
    try:
        return os.get_terminal_size(sys.stdout.fileno()).columns or 80
    except (AttributeError, OSError, ValueError):
        return 80


def _terminal_rows(items: list[dict]) -> list[_TerminalRow]:
    groups: dict[tuple[str, ...], list[dict]] = defaultdict(list)
    for item in items:
        key = _terminal_group_key(item)
        if key is not None:
            groups[key].append(item)

    rows = []
    shown = set()
    for item in items:
        key = _terminal_group_key(item)
        if key is not None:
            if key in shown:
                continue
            shown.add(key)
        members = groups[key] if key is not None else [item]
        rule_id = item["rule_id"]
        rule = compact_rule = _TERMINAL_RULE_LABELS.get(rule_id, rule_id)
        product = _product_caption(item)
        if len(members) > 1:
            if rule_id == "advisory.identity-review":
                product = item["product"]
            else:
                count = len({member["rule_id"] for member in members})
                confirmed = len({member["rule_id"] for member in members if not member["review_reason"]})
                compact_rule = f"{count} {'CVE' if count == 1 else 'CVEs'}"
                rule = f"{compact_rule} ({confirmed} confirmed)"
        ports, compact_ports = _terminal_ports(members)
        rows.append(_TerminalRow(
            ip=item["ip"],
            ports=ports,
            product=product,
            rule=rule,
            severity=item["severity"],
            status="Confirmed" if any(not member["review_reason"] for member in members) else "Review",
            compact_ports=compact_ports,
            compact_rule=compact_rule,
        ))
    return rows


def _terminal_group_key(item: dict) -> tuple[str, ...] | None:
    if item["rule_id"] == "advisory.identity-review" and item["product"]:
        product = " ".join(item["product"].split()).casefold()
        return item["ip"], "identity-review", product
    return _group_key(item)


def _terminal_ports(members: list[dict]) -> tuple[str, str]:
    ports_by_protocol = defaultdict(set)
    for item in members:
        if item["port"] is not None:
            ports_by_protocol[item["protocol"]].add(item["port"])
    if not ports_by_protocol:
        return "Host", "Host"
    protocol = min(ports_by_protocol)
    first = f"{protocol}/{min(ports_by_protocol[protocol])}"
    count = sum(len(ports) for ports in ports_by_protocol.values())
    compact = f"{first} +{count - 1}" if count > 1 else first
    if count > 2:
        return compact, compact
    full = " ".join(
        f"{protocol}/" + ",".join(str(port) for port in sorted(ports))
        for protocol, ports in sorted(ports_by_protocol.items())
    )
    return full, compact


def _terminal_table(rows: list[_TerminalRow], console_width: int) -> Table:
    wide_rules = [row.rule for row in rows]
    compact_rules = [row.compact_rule for row in rows]
    status_width = max(len("Status"), *(len(row.status) for row in rows))
    severity_width = len("Severity")
    risk_width = max(len("Risk / status"), *(len(row.severity) + 1 + len(row.status) for row in rows))
    longest_ip = max(len(row.ip) for row in rows)
    min_ip_width = min(_IP_WIDTH, longest_ip)
    ip_width = min_ip_width
    port_width = max(_PORT_WIDTH, *(len(row.compact_ports) for row in rows))

    # Prefer the detailed columns when they leave room for the product. Narrow
    # layouts combine risk and status and can shorten grouped CVE captions.
    for combined, rules in ((False, wide_rules), (False, compact_rules), (True, wide_rules), (True, compact_rules)):
        rule_width = max(len("Rule / CVE"), *(len(rule) for rule in rules))
        tail_width = risk_width + 6 if combined else severity_width + status_width + 7
        product_width = console_width - ip_width - port_width - rule_width - tail_width
        if product_width >= _PRODUCT_WIDTH:
            break
    else:
        return _stacked_terminal_table(rows, console_width)

    spare = product_width - _PRODUCT_WIDTH
    extra_ip = min(spare, longest_ip - ip_width)
    ip_width += extra_ip
    extra_ports = min(spare - extra_ip, max(0, max(len(row.ports) for row in rows) - port_width))
    port_width += extra_ports
    product_width -= extra_ip + extra_ports

    table = Table(box=box.ASCII, expand=True, padding=0)
    table.add_column("IP", width=ip_width, min_width=min_ip_width, no_wrap=True)
    table.add_column("Port", width=port_width, min_width=_PORT_WIDTH, no_wrap=True)
    table.add_column("Product", width=product_width, no_wrap=True)
    table.add_column("Rule / CVE", width=rule_width, no_wrap=True)
    if combined:
        table.add_column("Risk / status", width=risk_width, no_wrap=True)
    else:
        table.add_column("Severity", width=severity_width, no_wrap=True)
        table.add_column("Status", width=status_width, no_wrap=True)
    for row, rule in zip(rows, rules):
        ip, ports = _terminal_address_cells(row, ip_width, port_width)
        severity = Text(row.severity, style=_SEVERITY_STYLES.get(row.severity, ""))
        risk_cells = (Text.assemble(severity, " ", row.status),) if combined else (severity, Text(row.status))
        table.add_row(ip, ports, _terminal_product(row.product, product_width), _terminal_text(rule), *risk_cells)
    return table


def _stacked_terminal_table(rows: list[_TerminalRow], width: int) -> Table:
    """Give each finding the full line width when the columns cannot fit."""
    table = Table(box=box.ASCII, expand=True, padding=0, show_header=False)
    width = max(1, width - 2)
    table.add_column(width=width, no_wrap=True)
    for index, row in enumerate(rows):
        ip = _terminal_ip(row.ip, width)
        ports = row.ports if len(ip) + 2 + len(row.ports) <= width else row.compact_ports
        endpoint_separator = "  " if len(ip) + 2 + len(ports) <= width else "\n"
        rule = row.rule if len(row.rule) <= width else row.compact_rule
        risk_width = len(row.severity) + 1 + len(row.status)
        rule_separator = "  " if len(rule) + 2 + risk_width <= width else "\n"
        risk_separator = " " if risk_width <= width else "\n"
        table.add_row(Text.assemble(
            _terminal_product(row.product, width), "\n",
            _terminal_text(ip), endpoint_separator, _terminal_text(ports), "\n",
            _terminal_text(rule), rule_separator,
            (row.severity, _SEVERITY_STYLES.get(row.severity, "")), risk_separator, row.status,
        ))
        if index + 1 < len(rows):
            table.add_row()
    return table


def _terminal_address_cells(row: _TerminalRow, ip_width: int, port_width: int) -> tuple[Text, Text]:
    ip = _terminal_ip(row.ip, ip_width)
    ports = row.ports if len(row.ports) <= port_width else row.compact_ports
    return _terminal_text(ip), _terminal_text(ports)


def _terminal_ip(value: str, width: int) -> str:
    if len(value) <= width:
        return value
    if width < 8:
        return _terminal_product(value, width).plain
    return f"{value[:width - 7]}...{value[-4:]}"


def _terminal_product(value: str, width: int) -> Text:
    product = _terminal_text(value)
    if cell_len(product.plain) > width:
        if width < 4:
            return Text("." * width)
        return Text(set_cell_size(product.plain, width - 3).rstrip() + "...")
    return product


def _terminal_text(value: str) -> Text:
    # Imported strings are literal text. Drop control characters that can affect a terminal.
    return Text("".join(character if character.isprintable() else " " for character in value))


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


def _risk_order(item: dict) -> tuple:
    return (
        _SEVERITIES.index(item["severity"]), not bool(item["kev_status"]),
        {"Elevated": 0, "Review": 1, "Lower": 2}.get(item.get("firewall_priority") or "", 1),
        bool(item["review_reason"]), item["ip"], item["protocol"] or "", item["port"] or 0, item["rule_id"],
    )


def _counts(findings: Iterable[dict]) -> dict[str, dict[str, int]]:
    counts = {severity: {"confirmed": 0, "review": 0} for severity in _SEVERITIES}
    for finding in findings:
        status = "review" if finding["review_reason"] else "confirmed"
        counts[finding["severity"]][status] += 1
    return counts


def _application_cpe(value: str | None) -> tuple[str, str, str, str] | None:
    parts = value.split(":", 7) if value else []
    if len(parts) == 8 and parts[:3] == ["cpe", "2.3", "a"]:
        return parts[3], parts[4], parts[5], parts[6]
    return None


def _group_key(item: dict) -> tuple[str, ...] | None:
    if not item["rule_id"].startswith("CVE-"):
        return None
    cpe = _application_cpe(item["cpe_name"])
    if cpe:
        return item["ip"], "cpe", *cpe
    if item["product"] and item["version"]:
        return item["ip"], "label", item["product"].casefold(), item["version"].casefold()
    return None


def _product_caption(item: dict) -> str:
    cpe = _application_cpe(item["cpe_name"])
    product = item["product"] or (cpe[1].replace("_", " ") if cpe else "")
    version = item["version"] or (cpe[2] if cpe else "")
    return " ".join(value for value in (product, version) if value) or "-"


def _advisory_groups(items: list[dict]) -> dict[tuple[str, ...], dict]:
    by_product: dict[tuple[str, ...], list[dict]] = defaultdict(list)
    for item in items:
        key = _group_key(item)
        if key is not None:
            by_product[key].append(item)

    groups = {}
    for key, findings in by_product.items():
        if len(findings) < 2:
            continue
        first = findings[0]
        endpoints = {_endpoint_label(item) for item in findings}
        confirmed = [item for item in findings if not item["review_reason"]]
        review = [item for item in findings if item["review_reason"]]
        groups[key] = {
            "title": _product_caption(first),
            "cve_count": len({item["rule_id"] for item in findings}),
            "endpoint": next(iter(endpoints)) if len(endpoints) == 1 else f"{first['ip']} · {len(endpoints)} endpoints",
            "severity": first["severity"],
            "status": f"{len(confirmed)} confirmed · {len(review)} need review",
            "kev_status": next((item["kev_status"] for item in findings if item["kev_status"]), None),
            "confirmed": confirmed,
            "review": review,
        }
    return groups


def _endpoint_label(item: dict) -> str:
    if item["port"] is None:
        return f"{item['ip']} · host-wide"
    return f"{item['ip']} · {item['protocol']}/{item['port']}"


def _top_risks(items: list[dict], groups: dict[tuple[str, ...], dict]) -> list[dict]:
    rows = []
    shown = set()
    for item in items:
        key = _group_key(item)
        if key is not None and key in groups:
            if key in shown:
                continue
            rows.append(groups[key])
            shown.add(key)
        else:
            rows.append({**item, "endpoint": _endpoint_label(item), "cve_count": 0})
        if len(rows) == 10:
            break
    return rows


def report_views(hosts: list[dict], findings: list[dict]) -> tuple[list[dict], list[dict]]:
    """Build shared host sections and the ranked risks from saved observations."""
    active = sorted((item for item in findings if not item.get("triage")), key=_risk_order)
    groups = _advisory_groups(active)
    return _host_sections(hosts, findings, groups), _top_risks(active, groups)


def _host_sections(hosts: list[dict], findings: list[dict], groups: dict[tuple[str, ...], dict]) -> list[dict]:
    observations = defaultdict(list)
    by_host = defaultdict(list)
    for host in hosts:
        observations[host["ip"]].append(host)
    for finding in findings:
        by_host[finding["ip"]].append(finding)
    grouped_by_host = defaultdict(list)
    for key, group in groups.items():
        grouped_by_host[key[0]].append(group)
    sections = []
    for ip in observations.keys() | by_host.keys():
        items = [item for item in by_host[ip] if not item.get("triage")]
        records = observations[ip]
        device = next((host.get("device") for host in records if host.get("device")), None)
        ungrouped = [item for item in items if _group_key(item) not in groups]
        sections.append({
            "ip": ip,
            "hostnames": tuple(dict.fromkeys(name for host in records for name in host["hostnames"])),
            "records": records,
            "device": device,
            "confirmed": [item for item in ungrouped if not item["review_reason"]],
            "review": [item for item in ungrouped if item["review_reason"]],
            "suppressed": [item for item in by_host[ip] if item.get("triage")],
            "review_count": sum(bool(item["review_reason"]) for item in items),
            "advisory_groups": grouped_by_host[ip],
            "counts": _counts(items),
        })
    return sorted(sections, key=_host_order)


def _host_order(section: dict) -> tuple:
    counts = section["counts"]
    rank = tuple(-counts[severity][status] for severity in _SEVERITIES for status in ("confirmed", "review"))
    return (*rank, section["ip"])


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


_JINJA = Environment(autoescape=True, undefined=StrictUndefined, trim_blocks=True, lstrip_blocks=True)
_JINJA.filters["pretty_json"] = lambda value: json.dumps(value, indent=2, allow_nan=False)
_THEME = (Path(__file__).parent / "assets" / "theme.css").read_text(encoding="utf-8")

FIREWALL_SECTION = """
{% if firewall %}
<section class="panel" aria-labelledby="firewall-exposure">
  <h2 id="firewall-exposure">Firewall exposure</h2>
  <p>Reachability reflects the imported FortiGate policy snapshot. Listener states come from the inventory.</p>
  {% if firewall.wan_interfaces %}<p>WAN interfaces {{ firewall.wan_interfaces | join(', ') }}</p>{% endif %}
  <dl class="metrics">{% for status, count in firewall.counts.items() %}<div><dt>{{ status }}</dt><dd>{{ count }}</dd></div>{% endfor %}</dl>
  {% if firewall.warnings %}<ul>{% for warning in firewall.warnings %}<li>{{ warning }}</li>{% endfor %}</ul>{% endif %}
  <h3>Firewall configuration findings</h3>
  {% for issue in firewall.findings %}
    <article><h4>{{ issue.title }}</h4><p><strong class="{{ issue.severity | lower }}">{{ issue.severity }}</strong>
      · <code>{{ issue.rule_id }}</code>{% if issue.ip %} · {{ issue.ip }}{% endif %}</p>
      <ul>{% for line in issue.evidence %}<li>{{ line }}</li>{% endfor %}</ul>
      <p><strong>Remediation</strong> {{ issue.remediation }}</p></article>
  {% else %}<p>No firewall configuration rules matched.</p>{% endfor %}
  {% if firewall.get('more_findings') %}<p>See the exported report for the remaining firewall findings.</p>{% endif %}
  {% if firewall.endpoints %}<details><summary>Recorded endpoint paths</summary>
    <div class="table-wrap"><table><thead><tr><th scope="col">Endpoint</th><th scope="col">Recorded state</th><th scope="col">Exposure</th>
      <th scope="col">Policy and VIP evidence</th></tr></thead><tbody>
    {% for endpoint in firewall.endpoints %}<tr><td>{{ endpoint.ip }} · {{ endpoint.protocol }}/{{ endpoint.port }}</td>
      <td>{{ endpoint.observed_states | join(', ') }}</td>
      <td>{{ endpoint.status }}</td><td>
      {% if endpoint.policy_ids %}<div>Policies {{ endpoint.policy_ids | join(', ') }}</div>{% endif %}
      {% if endpoint.vip_names %}<div>VIPs {{ endpoint.vip_names | join(', ') }}</div>{% endif %}
      {% for reason in endpoint.reasons %}<div>{{ reason }}</div>{% endfor %}
    </td></tr>{% endfor %}</tbody></table></div>
    {% if firewall.get('more_endpoints') %}<p>Showing the first {{ firewall.endpoints | length }} paths. See the JSON or HTML export for all endpoints.</p>{% endif %}
  </details>{% endif %}
</section>
{% endif %}
"""

FIREWALL_FINDING = """
{% if item.get('firewall') %}
  <p><strong>{{ item.firewall.status }}</strong> · Original severity {{ item.original_severity }}
    · {{ item.firewall_priority }} priority
  {% if item.firewall.policy_ids %} · Policies {{ item.firewall.policy_ids | join(', ') }}{% endif %}
  {% if item.firewall.vip_names %} · VIPs {{ item.firewall.vip_names | join(', ') }}{% endif %}</p>
  {% for reason in item.firewall.reasons %}<p>{{ reason }}</p>{% endfor %}
{% endif %}
"""

_HTML = _JINJA.from_string("""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
  <title>{{ label }} · vulnscan</title>
  <style>""" + _THEME + """</style>
</head>
<body class="snapshot">
{% macro finding(item, review=false) %}
  <div class="finding{% if review %} review{% endif %}">
    <h4>{{ item.title }}{% if item.title != item.rule_id %} <code>{{ item.rule_id }}</code>{% endif %}</h4>
    <p><strong class="{{ item.severity | lower }}">{{ item.severity }}</strong> · {% if item.port is none %}Host-wide{% else %}{{ item.protocol }}/{{ item.port }}{% endif %}
      {% if item.kev_status %} · <strong class="tag">{{ item.kev_status }}</strong>{% endif %}
      {% if item.cvss_score is not none %} · CVSS v3.1 {{ item.cvss_score }}{% if item.cvss_source %} ({{ item.cvss_source }}){% endif %}{% endif %}</p>
""" + FIREWALL_FINDING + """
    {% if item.description %}<p>{{ item.description }}</p>{% endif %}
    {% if item.triage %}<p><strong>{{ item.triage.status | replace('_', ' ') | capitalize }}</strong> · {{ item.triage.owner }} · expires {{ item.triage.expires }}</p>
    <p>{{ item.triage.reason }}</p>{% endif %}
    {% if item.review_reason %}<p><strong>Review reason</strong> {{ item.review_reason }}</p>{% endif %}
    <p><strong>Evidence</strong></p>
    <ul>{% for entry in item.evidence %}<li>{{ entry }}</li>{% endfor %}</ul>
    <p><strong>Remediation</strong> {{ item.remediation }}</p>
  </div>
{% endmacro %}
<header>
  <h1>Vulnerability assessment</h1>
  <p><span title="{{ report_id }}">{{ label }}</span> · {{ report.exposure | capitalize }} exposure</p>
  <p>Inventory <code>{{ report.inventory_source }}</code></p>
  {% if report.collection %}<p>Scope {{ report.collection.scope }}{% if report.collection.vantage %} · Vantage {{ report.collection.vantage }}{% endif %}</p>
    {% if report.collection.nmap_options %}<p>Recorded Nmap options <code>{{ report.collection.nmap_options | join(' ') }}</code></p>{% endif %}
  {% endif %}
</header>
<main>
  <section class="panel" aria-labelledby="executive-summary">
    <h2 id="executive-summary">Executive summary</h2>
    <dl class="metrics">
      <div><dt>Hosts</dt><dd>{{ report.summary.host_count }}</dd></div>
      <div><dt>Confirmed matches</dt><dd>{{ report.summary.confirmed_count }}</dd></div>
      <div><dt>Needs review</dt><dd>{{ report.summary.review_count }}</dd></div>
      <div><dt>KEV findings</dt><dd>{{ report.summary.kev_count }}</dd></div>
      {% if report.summary.suppressed_count %}<div><dt>Suppressed</dt><dd>{{ report.summary.suppressed_count }}</dd></div>{% endif %}
    </dl>
    <p>Confirmed matches are supported by imported evidence. For CVEs, verify the installed build and configuration against the vendor advisory.</p>
    {% if not report.advisory_lookup_enabled %}<p>Advisory lookups were disabled for this assessment.</p>{% endif %}
    {% if report.kev_catalog %}<p>KEV catalog {{ report.kev_catalog.version }} · downloaded {{ report.kev_catalog.fetched_at }}{% if report.kev_catalog.stale %} · cached snapshot{% endif %}</p>{% endif %}
    {% if report.warnings %}<details><summary>Assessment warnings ({{ report.warnings | length }})</summary>
      <ul>{% for warning in report.warnings %}<li>{{ warning }}</li>{% endfor %}</ul>
    </details>{% endif %}
    {% if report.advisory_coverage %}<details><summary>Advisory coverage ({{ report.advisory_coverage | length }} endpoints)</summary>
      <p>{% for status, count in report.summary.advisory_coverage.items() %}{{ status | replace('_', ' ') | capitalize }} {{ count }}{% if not loop.last %} · {% endif %}{% endfor %}</p>
      <ul>{% for item in report.advisory_coverage %}<li>{{ item.ip }} · {{ item.protocol }}/{{ item.port }} · {{ item.reason }}</li>{% endfor %}</ul>
    </details>{% endif %}
    <h3>Findings by severity</h3>
    <div class="table-wrap"><table>
      <thead><tr><th scope="col">Severity</th><th scope="col">Confirmed matches</th><th scope="col">Needs review</th></tr></thead>
      <tbody>{% for severity, count in report.summary.by_severity.items() %}
        <tr><th scope="row">{{ severity }}</th><td>{{ count.confirmed }}</td><td>{{ count.review }}</td></tr>
      {% endfor %}</tbody>
    </table></div>
    <h3>Top 10 risks</h3>
    {% if top_risks %}<div class="table-wrap"><table>
      <thead><tr><th scope="col">Finding</th><th scope="col">Endpoint</th><th scope="col">Severity</th><th scope="col">Status</th></tr></thead>
      <tbody>{% for item in top_risks %}
        <tr><td>{{ item.title }}{% if item.cve_count %} · {{ item.cve_count }} CVE{% if item.cve_count != 1 %}s{% endif %}{% endif %}</td><td>{{ item.endpoint }}</td>
          <td class="{{ item.severity | lower }}">{{ item.severity }}</td>
          <td>{{ item.status }}{% if item.kev_status %} · <strong class="tag">{{ item.kev_status }}</strong>{% endif %}</td></tr>
      {% endfor %}</tbody>
    </table></div>{% else %}<p>No findings were generated.</p>{% endif %}
    <h3>Hosts ranked by risk</h3>
    {% if sections %}<div class="table-wrap"><table>
      <thead><tr><th scope="col">Host</th>{% for severity in report.summary.by_severity %}<th scope="col">{{ severity }}</th>{% endfor %}<th scope="col">Needs review</th></tr></thead>
      <tbody>{% for host in sections %}
        <tr><th scope="row"><a href="#host-{{ loop.index }}">{{ host.ip }}</a></th>
          {% for count in host.counts.values() %}<td>{{ count.confirmed + count.review }}</td>{% endfor %}
          <td>{{ host.review_count }}</td></tr>
      {% endfor %}</tbody>
    </table></div>{% else %}<p>No hosts were imported.</p>{% endif %}
  </section>
  {% set firewall = report.get('firewall_exposure') %}
""" + FIREWALL_SECTION + """
  <section aria-labelledby="host-details">
    <h2 id="host-details">Host details</h2>
    {% for host in sections %}<article class="host" id="host-{{ loop.index }}">
      <h3>{{ host.ip }}</h3>
      {% if host.hostnames %}<p>Hostnames {{ host.hostnames | join(", ") }}</p>{% endif %}
      {% if host.device %}<p>Device{% if host.device.label %} · {{ host.device.label }}{% endif %}{% if host.device.mac %} · {{ host.device.mac }}{% endif %}{% if host.device.vendor %} · {{ host.device.vendor }}{% endif %}</p>
        {% if host.device.reasons %}<ul>{% for reason in host.device.reasons %}<li>{{ reason }}</li>{% endfor %}</ul>{% endif %}
      {% endif %}
      {% if host.confirmed or not host.advisory_groups %}<h4>Confirmed findings</h4>
      {% for item in host.confirmed %}{{ finding(item) }}{% else %}<p>None recorded.</p>{% endfor %}{% endif %}
      {% if host.review or not host.advisory_groups %}<h4>Findings needing review</h4>
      {% for item in host.review %}{{ finding(item, true) }}{% else %}<p>None recorded.</p>{% endfor %}{% endif %}
      {% if host.advisory_groups %}<h4>Product advisories</h4>
        {% for group in host.advisory_groups %}<details>
          <summary><strong>{{ group.title }}</strong> · {{ group.cve_count }} CVE{% if group.cve_count != 1 %}s{% endif %}
            · <strong class="{{ group.severity | lower }}">{{ group.severity }}</strong>
            {% if group.kev_status %} · <strong class="tag">{{ group.kev_status }}</strong>{% endif %}</summary>
          {% if group.confirmed %}<p><strong>Confirmed matches</strong></p>
          {% for item in group.confirmed %}{{ finding(item) }}{% endfor %}{% endif %}
          {% if group.review %}<p><strong>Needs review</strong></p>
          {% for item in group.review %}{{ finding(item, true) }}{% endfor %}{% endif %}
        </details>{% endfor %}
      {% endif %}
      {% if host.suppressed %}<details><summary>Suppressed findings ({{ host.suppressed | length }})</summary>
        {% for item in host.suppressed %}{{ finding(item) }}{% endfor %}
      </details>{% endif %}
      {% for record in host.records %}
        <details><summary>Imported service evidence · host status {{ record.status }}</summary>
        {% for service in record.services %}
          <p><strong>{{ service.protocol }}/{{ service.port }}</strong> · {{ service.state }}{% if service.name %} · {{ service.name }}{% endif %}
            {% if service.product %} · {{ service.product }}{% endif %}{% if service.version %} {{ service.version }}{% endif %}</p>
          {% if service.extra_info %}<p>{{ service.extra_info }}</p>{% endif %}
          {% if service.banner %}<pre>{{ service.banner }}</pre>{% endif %}
          {% if service.cpes %}<ul>{% for cpe in service.cpes %}<li><code>{{ cpe }}</code></li>{% endfor %}</ul>{% endif %}
          {% if service.http is not none %}<p>HTTP evidence</p><pre>{{ service.http | pretty_json }}</pre>{% endif %}
          {% if service.tls is not none %}<p>TLS evidence</p><pre>{{ service.tls | pretty_json }}</pre>{% endif %}
        {% else %}<p>No service observations.</p>{% endfor %}
        </details>
      {% endfor %}
    </article>{% endfor %}
  </section>
""")
_HTML_END = _JINJA.from_string(HEALTH_TABLE + """
</main>
{% if report.nvd_attribution %}<footer><p>{{ report.nvd_attribution }}</p></footer>{% endif %}
</body>
</html>
""")
