"""Command-line entry point for assessing imported inventory."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path

from .advisories import assess_advisories as _advisories
from .collection import CollectionContext
from .devices import enrich_devices
from .diff import DiffError, compare_reports
from .fortigate import load_fortigate
from .fortigate_policy import FortiGatePolicy
from .fortigate_risk import apply_firewall
from .inventory import Inventory, load_inventory
from .local import Parser, local_action, newest_xml, welcome
from .metrics import RunMetrics
from .report import ReportFinding, print_summary, write_reports
from .services import Exposure, configuration_findings
from .settings import load_settings
from .targets import parse_scope
from .tls_check import tls_findings
from .triage import load_triage


def main(argv: Sequence[str] | None = None) -> int:
    """Assess an imported inventory and write JSON, CSV, and HTML reports."""
    try:
        return _run(argv)
    except KeyboardInterrupt:
        print("\nInterrupted. Rerun the same analysis to resume valid cached NVD pages.", file=sys.stderr)
        return 130


def _run(argv: Sequence[str] | None) -> int:
    args_list = list(argv) if argv is not None else sys.argv[1:]
    debug = "--debug" in args_list
    if debug:
        args_list.remove("--debug")
    if not args_list:
        welcome()
        return 0
    if args_list[:1] == ["serve"]:
        return _serve(args_list[1:], debug=debug)
    if args_list[0] in {"doctor", "plan", "open", "compare", "triage"}:
        result = local_action(args_list[0], args_list[1:], debug=debug)
        if isinstance(result, int):
            return result
        args_list = result
    analyze = args_list[:1] == ["analyze"]
    if analyze:
        args_list = args_list[1:]
    parser = Parser(
        prog="vulnscan",
        description="Assess authorized inventory from existing JSON or Nmap XML files. Scope options filter imported hosts.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Examples:
  vulnscan --help
  vulnscan doctor
  vulnscan plan 192.0.2.0/24
  vulnscan analyze
  vulnscan analyze --scans-dir evidence
  vulnscan open
  vulnscan compare
  vulnscan compare --metrics
  vulnscan triage "192.0.2.10|tcp|23|service.telnet" --accept --reason "Accepted for lab" --days 90
  vulnscan analyze --config vulnscan.toml
  vulnscan scan.xml
  vulnscan scan.xml --scope 192.0.2.0/24 --exclude 192.0.2.1
  vulnscan scan.xml --targets-file scope.txt
  vulnscan assets.json --scope 2001:db8::/64 --force
  vulnscan scan.xml --exposure external --output assessment-reports
  vulnscan assets.json --no-advisories
  vulnscan scan.xml --json-stdout
  vulnscan scan.xml --metrics
  vulnscan analyze scan.xml --debug
  vulnscan scan.xml --triage-file local-triage.json
  vulnscan scan.xml --devices asset-export.csv
  vulnscan scan.xml --vantage "Lab management VLAN"
  vulnscan analyze scan.xml --fortigate policy.conf --wan-interfaces wan1,wan2
  vulnscan serve --reports-dir reports
  vulnscan serve --no-browser
  vulnscan --diff old.json new.json""",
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
    args = parser.parse_args(args_list)
    metrics = RunMetrics()
    if args.diff is not None:
        if args.inventory is not None or any((
            args.scope, args.targets_file is not None, args.exclude, args.force,
            args.exposure is not None, args.output is not None, args.no_advisories,
            args.triage_file is not None, args.devices is not None, args.vantage is not None,
            args.fortigate is not None, args.wan_interfaces is not None,
        )):
            parser.error("--diff takes two report paths and cannot be combined with inventory assessment options")
        try:
            with metrics.measure("diff", 2):
                changes = compare_reports(*args.diff, friendly=not args.json_stdout)
        except DiffError as exc:
            parser.error(str(exc))
        print(json.dumps(changes, indent=2))
        if args.metrics:
            metrics.print(stderr=True)
        return 0
    try:
        defaults = load_settings(args.config)
    except ValueError as exc:
        parser.error(f"{exc} Check your import options with `vulnscan analyze --help`.")
    if analyze and args.inventory is None:
        try:
            args.inventory = str(newest_xml(Path(args.scans_dir or defaults.scans_dir)))
        except (OSError, ValueError) as exc:
            parser.error(f"{exc} To specify a file, run `vulnscan analyze PATH_TO.xml`.")
    if args.inventory is None:
        parser.error("supply an inventory file or --diff OLD_JSON NEW_JSON")
    if not args.scope and args.targets_file is None:
        args.scope = defaults.scope
    args.exclude = args.exclude or defaults.exclude
    if args.force and not (args.scope or args.targets_file is not None):
        parser.error("--force requires --scope or --targets-file")
    exposure = args.exposure if args.exposure is not None else defaults.exposure
    backup = args.fortigate or defaults.fortigate
    interfaces = tuple(name.strip() for arg in args.wan_interfaces for name in arg.split(",")) if (
        args.wan_interfaces is not None
    ) else defaults.wan_interfaces
    if interfaces and (not backup or not all(interfaces)):
        parser.error("--wan-interfaces requires a FortiGate backup and nonempty interface names.")
    firewall_model = None
    try:
        if backup:
            with metrics.measure("firewall import", 1) as stage:
                firewall_model = FortiGatePolicy(load_fortigate(backup), interfaces)
                stage.errors["configuration warning"] += len(firewall_model.warnings)
        with metrics.measure("import") as stage:
            inventory = load_inventory(args.inventory)
            stage.items = len(inventory.hosts)
            stage.errors["parse warning"] += len(inventory.warnings)
        with metrics.measure("devices", len(inventory.hosts)) as stage:
            before = len(inventory.warnings)
            inventory = enrich_devices(inventory, args.devices)
            stage.errors["device warning"] += len(inventory.warnings) - before
        with metrics.measure("scope", len(inventory.hosts)):
            inventory, scope_label = _filter_inventory(inventory, args.scope, args.targets_file, args.exclude, args.force)
        with metrics.measure("triage load") as stage:
            decisions = load_triage(args.triage_file or defaults.triage_file)
            stage.items = len(decisions)
    except ValueError as exc:
        parser.error(str(exc))

    assessment_time = datetime.now(UTC)
    collection = CollectionContext(scope_label, args.vantage.strip() or None if args.vantage else None, inventory.nmap_options)
    findings = [
        ReportFinding.from_configuration(finding)
        for host in metrics.track("service and HTTP", inventory.hosts)
        for finding in configuration_findings(host, exposure=exposure)
    ]
    findings.extend(
        ReportFinding.from_configuration(finding)
        for host in metrics.track("TLS", inventory.hosts)
        for finding in tls_findings(host, exposure=exposure, as_of=assessment_time)
    )
    warnings: list[str] = []
    advisory_findings, catalog, coverage = _advisories(
        inventory, exposure, warnings, enabled=not args.no_advisories, metrics=metrics,
        progress=not args.no_advisories and sys.stderr.isatty(),
    )
    findings.extend(advisory_findings)

    expired = set()
    for index, finding in enumerate(metrics.track("triage apply", findings)):
        key = finding.finding_key
        decision = decisions.get(key)
        if decision is None:
            continue
        if decision.expires <= assessment_time.date().isoformat():
            expired.add(key)
        else:
            findings[index] = replace(finding, triage=decision)
    warnings.extend(f"Triage expired for {key}. The finding is active again." for key in sorted(expired))
    metrics.stages["triage apply"].errors["expired decision"] += len(expired)
    firewall = None
    if firewall_model is not None:
        with metrics.measure("firewall exposure") as stage:
            findings, firewall = apply_firewall(firewall_model, inventory, findings)
            stage.items = len(firewall["endpoints"])

    for warning in (*inventory.warnings, *warnings):
        print(f"{inventory.source}: {warning}", file=sys.stderr)
    try:
        files = write_reports(
            inventory,
            findings,
            exposure=exposure,
            output_dir=args.output if args.output is not None else defaults.reports_dir,
            generated_at=assessment_time,
            advisory_lookup_enabled=not args.no_advisories,
            kev_catalog=catalog,
            warnings=warnings,
            advisory_coverage=coverage,
            collection=collection,
            metrics=metrics,
            firewall=firewall,
        )
    except (OSError, ValueError) as exc:
        parser.error(f"Could not write reports: {exc}. Check write access with `vulnscan doctor`, "
                     "or set a writable folder with `vulnscan analyze PATH_TO.xml --output OUTPUT_DIR`.")
    if args.json_stdout:
        document = {
            "exposure": exposure,
            "findings": [finding.as_dict() for finding in findings],
            "reports": files.as_dict(),
        }
        if firewall is not None:
            document["firewall_exposure"] = firewall
        print(json.dumps(document, indent=2))
    else:
        print_summary(files, findings, exposure=exposure, firewall=firewall)
    if args.metrics:
        metrics.print(stderr=args.json_stdout)
    return 0


def _serve(argv: Sequence[str], *, debug: bool = False) -> int:
    parser = Parser(prog="vulnscan serve", description="Browse saved reports in a read-only dashboard.")
    parser.debug = debug
    parser.add_argument("--reports-dir", help="Directory containing saved JSON reports")
    parser.add_argument("--config", help="Read local defaults from this TOML file")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5000, help="TCP port (default: 5000)")
    parser.add_argument("--allow-remote", action="store_true", help="Allow an unauthenticated non-loopback bind")
    parser.add_argument("--no-browser", action="store_true", help="Skip opening the dashboard in the default browser")
    args = parser.parse_args(argv)
    try:
        address = ip_address(args.host)
        reports_dir = args.reports_dir or load_settings(args.config).reports_dir
    except ValueError as exc:
        parser.error(str(exc))
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    if not address.is_loopback and not args.allow_remote:
        parser.error("A non-loopback bind requires --allow-remote")
    try:
        from .dashboard import create_app, run_dashboard
    except ModuleNotFoundError as exc:
        if exc.name != "flask":
            raise
        parser.error("Install the dashboard extra with python -m pip install '.[dashboard]'")
    app = create_app(reports_dir, allow_remote=not address.is_loopback)
    if not address.is_loopback:
        print("Warning: the dashboard exposes saved reports without authentication.", file=sys.stderr)
    try:
        run_dashboard(app, address, args.port, open_browser=not args.no_browser)
    except OSError as exc:
        parser.error(f"Could not start the dashboard: {exc}. Try `vulnscan serve --port 5001`.")
    return 0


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


if __name__ == "__main__":
    raise SystemExit(main())
