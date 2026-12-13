"""Command-line entry points for local inventory assessment."""

from __future__ import annotations

import sys
from collections.abc import Sequence
from ipaddress import ip_address
from pathlib import Path

from .analysis import analysis_parser, analyze
from .local import (
    Parser,
    command_parser,
    compare,
    doctor,
    legacy_open,
    legacy_plan,
    saved_reports,
    triage,
)
from .settings import load_settings

_QUICK_HELP = """vulnscan opens an assessment from a saved Nmap XML or JSON file.

  vulnscan scan.xml   Analyze a file and open its results
  vulnscan serve      Open the latest saved report
  vulnscan compare    Compare the two latest reports
  vulnscan doctor     Check the local setup
  vulnscan triage "192.0.2.10|tcp|23|service.telnet" --accept --reason "Lab only"
                     Record a decision for a finding

Use --help-all for advanced options.
"""


def main(argv: Sequence[str] | None = None) -> int:
    """Run the assessment workflow or a saved-report command."""
    try:
        return _dispatch(list(argv) if argv is not None else sys.argv[1:])
    except KeyboardInterrupt:
        print("\nInterrupted. Rerun the same analysis to resume valid cached NVD pages.", file=sys.stderr)
        return 130


def _dispatch(args: list[str]) -> int:
    debug = "--debug" in args
    if debug:
        args.remove("--debug")
    if not args or args == ["--help"] or args == ["-h"]:
        print(_QUICK_HELP, end="")
        return 0
    if args == ["--help-all"]:
        _advanced_help()
        return 0
    command, *options = args
    if command == "analyze":
        _deprecated("analyze", "vulnscan FILE")
        return analyze(options, debug=debug, newest=True)
    if command in _ALIASES:
        action, replacement = _ALIASES[command]
        _deprecated(command, replacement)
        return action(options, debug=debug)
    if command in _COMMANDS:
        return _COMMANDS[command](options, debug=debug)
    return analyze(args, debug=debug)


def _advanced_help() -> None:
    print(analysis_parser().format_help(), end="")
    for parser in (_serve_parser(), *(command_parser(name) for name in ("compare", "doctor", "triage"))):
        print("\n" + parser.format_help(), end="")


def _deprecated(command: str, replacement: str) -> None:
    print(f"`vulnscan {command}` is deprecated. Use `{replacement}`.", file=sys.stderr)


def _serve_parser(*, debug: bool = False) -> Parser:
    parser = Parser(prog="vulnscan serve", description="Browse saved reports in a read-only dashboard.")
    parser.debug = debug
    parser.add_argument("--reports-dir", help="Directory containing saved JSON reports")
    parser.add_argument("--config", help="Read local defaults from this TOML file")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5000, help="TCP port (default: 5000)")
    parser.add_argument("--allow-remote", action="store_true", help="Allow an unauthenticated non-loopback bind")
    parser.add_argument("--no-browser", action="store_true", help="Skip opening the dashboard in the default browser")
    return parser


def serve(argv: Sequence[str], *, debug: bool = False) -> int:
    parser = _serve_parser(debug=debug)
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

        latest = saved_reports(Path(reports_dir), "json")
        if not address.is_loopback:
            print("Warning: the dashboard exposes saved reports without authentication.", file=sys.stderr)
        app = create_app(reports_dir, allow_remote=not address.is_loopback)
        run_dashboard(app, address, args.port, open_browser=not args.no_browser,
                      report_name=latest[0].name if latest else None)
    except ImportError:
        parser.error('Install the project with `python -m pip install "."`.')
    except OSError as exc:
        parser.error(f"Could not start the dashboard: {exc}. Try `vulnscan serve --port 5001`.")
    return 0


_COMMANDS = {"serve": serve, "compare": compare, "doctor": doctor, "triage": triage}
_ALIASES = {"open": (legacy_open, "vulnscan serve"), "plan": (legacy_plan, "vulnscan FILE --scope RANGE")}


if __name__ == "__main__":
    raise SystemExit(main())
