"""Rich presentation for terminal assessment summaries."""

from __future__ import annotations

import os
import sys
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass

from rich import box
from rich.cells import cell_len, set_cell_size
from rich.console import Console
from rich.table import Table
from rich.text import Text

from .report_model import (
    ReportFiles,
    ReportFinding,
    _counts,
    _endpoint_label,
    _group_key,
    _product_caption,
    _risk_order,
)
from .services import Exposure

_SEVERITY_STYLES = {"Critical": "bold red", "High": "red", "Medium": "yellow", "Low": "cyan", "Info": "dim"}
_TERMINAL_RULE_LABELS = {
    "advisory.os-identity-review": "OS identity",
    "advisory.identity-review": "Identity review",
}
_IP_WIDTH = len("255.255.255.255")
_PORT_WIDTH = len("tcp/65535")
_PRODUCT_WIDTH = 12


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
        _print_firewall(console, items, firewall)
    console.print(Text("Reports", style="bold"))
    console.print(_terminal_text(f"  {files.html.parent} · {files.label}"), soft_wrap=True)
    console.print(Text.assemble(("  HTML  ", "bold"), _terminal_text(str(files.html))), soft_wrap=True)


def _print_firewall(console: Console, items: list[dict], firewall: dict) -> None:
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
