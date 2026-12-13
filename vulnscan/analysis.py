"""Import, assess, and present a local inventory."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime
from ipaddress import IPv4Address
from pathlib import Path
from socket import gethostname
from webbrowser import Error as BrowserError
from webbrowser import open as open_browser

from .advisories import assess_advisories
from .collection import CollectionContext
from .devices import enrich_devices
from .fortigate import load_fortigate
from .fortigate_policy import FortiGatePolicy
from .fortigate_risk import apply_firewall
from .inventory import Inventory, load_inventory
from .local import Parser, newest_xml, print_diff
from .metrics import RunMetrics
from .report import ReportFiles, ReportFinding, print_summary, write_reports
from .services import Exposure, configuration_findings
from .settings import Settings, load_settings
from .targets import parse_scope
from .tls_check import tls_findings
from .triage import TriageDecision, load_triage


def analysis_parser(*, debug: bool = False) -> Parser:
    parser = Parser(
        prog="vulnscan",
        description="Assess authorized inventory from existing JSON or Nmap XML files. Scope options filter imported hosts.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Examples:
  vulnscan scan.xml
  vulnscan scan.xml --scope 192.0.2.0/24 --exclude 192.0.2.1
  vulnscan scan.xml --targets-file scope.txt
  vulnscan assets.json --scope 2001:db8::/64 --force
  vulnscan scan.xml --exposure external --output assessment-reports
  vulnscan scan.xml --devices device-inventory.csv --triage-file decisions.json
  vulnscan scan.xml --fortigate backup.conf --wan-interfaces wan1,wan2
  vulnscan scan.xml --no-browser --no-advisories --metrics
  vulnscan scan.xml --vantage "Lab VLAN" --config vulnscan.toml --debug
  vulnscan --diff old.json new.json --json-stdout""",
    )
    parser.debug = debug
    parser.add_argument("inventory", nargs="?", help="Local JSON or Nmap XML inventory file")
    parser.add_argument("--diff", nargs=2, metavar=("OLD_JSON", "NEW_JSON"), help="Compare two saved reports")
    parser.add_argument(
        "--scope", action="append", default=[], metavar="IP_OR_RANGE",
        help="Include an IP, CIDR, or dash range. Repeat to include more than one.",
    )
    parser.add_argument(
        "--targets-file", metavar="FILE",
        help="Read additional included addresses and ranges from a UTF-8 text file, one per line.",
    )
    parser.add_argument(
        "--exclude", action="append", default=[], metavar="IP_OR_RANGE",
        help="Exclude an IP, CIDR, or dash range. Repeat to exclude more than one.",
    )
    parser.add_argument(
        "--force", action="store_true",
        help="Allow an explicit scope larger than 65,536 addresses before exclusions.",
    )
    parser.add_argument(
        "--exposure",
        type=Exposure,
        choices=tuple(Exposure),
        help="Assessment context (default: internal)",
    )
    parser.add_argument("--output", help="Report directory (default: reports)")
    parser.add_argument("--scans-dir", help="Look here for the newest XML when using analyze (default: scans)")
    parser.add_argument("--config", help="Read local defaults from this TOML file")
    parser.add_argument("--debug", action="store_true", help="Show tracebacks for reported errors")
    parser.add_argument("--devices", help="Merge a local Advanced IP Scanner CSV export")
    parser.add_argument("--vantage", help="Record the collection vantage point for report comparisons")
    parser.add_argument("--fortigate", metavar="PATH", help="Read an unencrypted local FortiOS text backup")
    parser.add_argument("--wan-interfaces", action="append", metavar="NAME[,NAME]",
                        help="Override detected WAN interfaces with recorded names. Repeat or separate names with commas.")
    parser.add_argument("--triage-file", help="Local JSON triage decisions (default: ~/.vulnscan/triage.json, if present)")
    parser.add_argument(
        "--no-advisories", action="store_true", help="Run local configuration and TLS checks only"
    )
    parser.add_argument(
        "--json-stdout", action="store_true", help="Print full findings JSON or include full report paths in a diff"
    )
    parser.add_argument("--metrics", action="store_true", help="Print rate, errors, and duration by stage")
    parser.add_argument("--no-browser", action="store_true", help="Write reports without launching the dashboard")
    return parser


def analyze(argv: Sequence[str], *, debug: bool = False, newest: bool = False) -> int:
    parser = analysis_parser(debug=debug)
    args = parser.parse_args(argv)
    if args.diff is not None:
        return _legacy_diff(parser, args)
    metrics = RunMetrics()
    try:
        defaults = load_settings(args.config)
        source = _source(args, defaults, newest=newest)
        firewall_model = _firewall_model(args, defaults, metrics)
        inventory, scope = _import_inventory(source, args, defaults, metrics)
        with metrics.measure("triage load") as stage:
            decisions = load_triage(args.triage_file or defaults.triage_file)
            stage.items = len(decisions)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    return _assess(parser, args, defaults, inventory, scope, decisions, firewall_model, metrics)


def _legacy_diff(parser: Parser, args: argparse.Namespace) -> int:
    comparison_options = {"diff", "metrics", "json_stdout", "config", "debug"}
    if any(value != parser.get_default(name) for name, value in vars(args).items() if name not in comparison_options):
        parser.error("--diff takes two report paths and cannot be combined with inventory assessment options")
    return print_diff(parser, args.diff, metrics=args.metrics, json_stdout=args.json_stdout)


def _source(args: argparse.Namespace, defaults: Settings, *, newest: bool) -> str:
    if args.inventory:
        return args.inventory
    if newest:
        try:
            return str(newest_xml(Path(args.scans_dir or defaults.scans_dir)))
        except OSError as exc:
            raise ValueError(f"{exc} To specify a file, run `vulnscan PATH_TO.xml`.") from exc
    raise ValueError("Supply a saved XML or JSON inventory, for example `vulnscan scan.xml`.")


def _firewall_model(args: argparse.Namespace, defaults: Settings, metrics: RunMetrics) -> FortiGatePolicy | None:
    backup = args.fortigate or defaults.fortigate
    interfaces = tuple(name.strip() for arg in args.wan_interfaces for name in arg.split(",")) if (
        args.wan_interfaces is not None
    ) else defaults.wan_interfaces
    if interfaces and (not backup or not all(interfaces)):
        raise ValueError("--wan-interfaces requires a FortiGate backup and nonempty interface names.")
    if not backup:
        return None
    with metrics.measure("firewall import", 1) as stage:
        model = FortiGatePolicy(load_fortigate(backup), interfaces)
        stage.errors["configuration warning"] += len(model.warnings)
    return model


def _import_inventory(
    source: str, args: argparse.Namespace, defaults: Settings, metrics: RunMetrics,
) -> tuple[Inventory, str]:
    includes = args.scope if args.scope or args.targets_file is not None else defaults.scope
    if args.force and not (includes or args.targets_file is not None):
        raise ValueError("--force requires --scope or --targets-file")
    with metrics.measure("import") as stage:
        inventory = load_inventory(source)
        stage.items = len(inventory.hosts)
        stage.errors["parse warning"] += len(inventory.warnings)
    with metrics.measure("devices", len(inventory.hosts)) as stage:
        before = len(inventory.warnings)
        inventory = enrich_devices(inventory, args.devices)
        stage.errors["device warning"] += len(inventory.warnings) - before
    with metrics.measure("scope", len(inventory.hosts)):
        return _filter_inventory(inventory, includes, args.targets_file, args.exclude or defaults.exclude, args.force)


def _apply_triage(
    findings: list[ReportFinding], decisions: dict[str, TriageDecision], as_of: datetime, metrics: RunMetrics,
) -> list[str]:
    expired = set()
    for index, finding in enumerate(metrics.track("triage apply", findings)):
        key = finding.finding_key
        decision = decisions.get(key)
        if decision is None:
            continue
        if decision.expires <= as_of.date().isoformat():
            expired.add(key)
        else:
            findings[index] = replace(finding, triage=decision)
    metrics.stages["triage apply"].errors["expired decision"] += len(expired)
    return [f"Triage expired for {key}. The finding is active again." for key in sorted(expired)]


def _assess(
    parser: Parser, args: argparse.Namespace, defaults: Settings, inventory: Inventory, scope: str,
    decisions: dict[str, TriageDecision], firewall_model: FortiGatePolicy | None, metrics: RunMetrics,
) -> int:
    exposure = args.exposure or defaults.exposure
    as_of = datetime.now(UTC)
    vantage = args.vantage.strip() or None if args.vantage is not None else gethostname().strip() or None
    collection = CollectionContext(scope, vantage, inventory.nmap_options)
    findings = _configuration_findings(inventory, exposure, as_of, metrics)
    warnings: list[str] = []
    advisory_findings, catalog, coverage = assess_advisories(
        inventory, exposure, warnings, enabled=not args.no_advisories, metrics=metrics,
        progress=not args.no_advisories and sys.stderr.isatty(),
    )
    findings.extend(advisory_findings)
    warnings.extend(_apply_triage(findings, decisions, as_of, metrics))
    firewall = None
    if firewall_model is not None:
        with metrics.measure("firewall exposure") as stage:
            findings, firewall = apply_firewall(firewall_model, inventory, findings)
            stage.items = len(firewall["endpoints"])
    for warning in (*inventory.warnings, *warnings):
        print(f"{inventory.source}: {warning}", file=sys.stderr)
    try:
        files = write_reports(
            inventory, findings, exposure=exposure, output_dir=args.output or defaults.reports_dir,
            generated_at=as_of, advisory_lookup_enabled=not args.no_advisories, kev_catalog=catalog,
            warnings=warnings, advisory_coverage=coverage, collection=collection, metrics=metrics, firewall=firewall,
        )
    except (OSError, ValueError) as exc:
        parser.error(f"Could not write reports: {exc}. Run `vulnscan doctor` or select a writable folder with --output.")
    _present(args, files, findings, exposure, firewall, metrics)
    return 0


def _configuration_findings(inventory: Inventory, exposure: Exposure, as_of: datetime, metrics: RunMetrics) -> list[ReportFinding]:
    findings = [ReportFinding.from_configuration(finding)
                for host in metrics.track("service and HTTP", inventory.hosts)
                for finding in configuration_findings(host, exposure=exposure)]
    findings.extend(ReportFinding.from_configuration(finding)
                    for host in metrics.track("TLS", inventory.hosts)
                    for finding in tls_findings(host, exposure=exposure, as_of=as_of))
    return findings


def _present(
    args: argparse.Namespace, files: ReportFiles, findings: list[ReportFinding], exposure: Exposure,
    firewall: dict | None, metrics: RunMetrics,
) -> None:
    if args.json_stdout:
        result = {"exposure": exposure, "findings": [finding.as_dict() for finding in findings], "reports": files.as_dict()}
        if firewall is not None:
            result["firewall_exposure"] = firewall
        print(json.dumps(result, indent=2))
    else:
        print_summary(files, findings, exposure=exposure, firewall=firewall)
    if args.metrics:
        metrics.print(stderr=args.json_stdout)
    if not (args.json_stdout or args.no_browser):
        show_results(files)


def show_results(files: ReportFiles) -> None:
    """Open the new report on an available loopback port or fall back to HTML."""
    try:
        from .dashboard import MAX_REPORT_SIZE, create_app, run_dashboard

        if files.json.stat().st_size > MAX_REPORT_SIZE:
            raise OSError("The JSON report exceeds the dashboard's 64 MiB limit")
        app = create_app(files.json.parent)
        run_dashboard(app, IPv4Address("127.0.0.1"), 0, open_browser=True, report_name=files.json.name)
    except (ImportError, OSError, RuntimeError) as exc:
        print(f"Dashboard unavailable ({exc}). Opening the HTML report.", file=sys.stderr)
        try:
            if open_browser(files.html.resolve().as_uri()):
                return
        except (OSError, BrowserError):
            pass
        print(f"Open the report at {files.html}", file=sys.stderr)


def _filter_inventory(
    inventory: Inventory,
    includes: Sequence[str],
    targets_file: str | None,
    excludes: Sequence[str],
    force: bool,
) -> tuple[Inventory, str]:
    if includes or targets_file is not None:
        scope = parse_scope(includes, targets_file=targets_file, exclude=excludes, force=force)
        return inventory.in_scope(scope), ", ".join(scope.address_ranges) or "Empty scope"
    if excludes:
        excluded = parse_scope(excludes, force=True)
        return replace(inventory, hosts=tuple(host for host in inventory.hosts if not excluded.contains(host.ip))), (
            "All imported hosts excluding " + ", ".join(excluded.address_ranges)
        )
    return inventory, "All imported hosts"

