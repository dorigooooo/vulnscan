"""Local CLI shortcuts for preparing and viewing offline assessments."""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import sqlite3

# Used only for the installed Nmap version command.
import subprocess  # nosec B404
import sys
import traceback
import webbrowser
from collections.abc import Sequence
from html import unescape
from pathlib import Path
from tempfile import TemporaryFile
from typing import NoReturn

from .diff import DiffError, compare_reports
from .kev import cache_status
from .metrics import RunMetrics
from .report_names import report_label, saved_report_order
from .settings import load_settings
from .targets import parse_scope
from .triage import record_decision


class Parser(argparse.ArgumentParser):
    """Help users recover from input errors and opt into diagnostic tracebacks."""

    debug = False

    def error(self, message: str) -> NoReturn:
        if self.debug and sys.exception() is not None:
            traceback.print_exc()
        help_flag = "--help-all" if self.prog == "vulnscan" else "--help"
        self.exit(2, f"{self.prog}: {message}\nRun `{self.prog} {help_flag}` for options and examples.\n")


def newest_xml(directory: Path) -> Path:
    """Return the newest local XML by mtime with a deterministic tie breaker."""
    files = [path for path in directory.iterdir() if path.suffix.casefold() == ".xml" and path.is_file()]
    if not files:
        raise ValueError(f"No XML inventory in {directory}. Run `vulnscan analyze PATH_TO.xml`.")
    return max(files, key=lambda path: (path.stat().st_mtime_ns, path.name))


def saved_reports(directory: Path, extension: str) -> list[Path]:
    """Find generated reports in reverse assessment timestamp order."""
    reports = []
    for path in directory.glob(f"*.{extension}"):
        if path.is_file() and (order := saved_report_order(path)) is not None:
            reports.append((order, path))
    return [path for _, path in sorted(reports, reverse=True)]


def _opened_label(path: Path) -> str:
    with path.open(encoding="utf-8", errors="replace") as stream:
        header = stream.read(16_384)
    match = re.search(r"<title>(.*?) · vulnscan</title>", header)
    if match:
        label = unescape(match[1])
    else:
        order = saved_report_order(path)
        vantage = re.search(r"<p>Scope [^<]* · Vantage ([^<]+)</p>", header)
        collection = {"vantage": unescape(vantage[1])} if vantage else None
        label = report_label(order[0], collection) if order else "Saved assessment"
    return "".join(char for char in label if char.isprintable())


def command_parser(command: str, *, debug: bool = False) -> Parser:
    parser = Parser(prog=f"vulnscan {command}")
    parser.debug = debug
    parser.add_argument("--config", help="Read local defaults from this TOML file")
    if command == "plan":
        parser.description = "Validate a range for an offline import."
        parser.add_argument("range", help="Authorized IP, CIDR, or inclusive dash range")
        parser.add_argument("--exclude", action="append", default=[])
        parser.add_argument("--force", action="store_true", help="Allow more than 65,536 addresses")
    elif command == "triage":
        parser.description = "Record a time-limited triage decision for a saved finding key."
        parser.add_argument("finding_key")
        disposition = parser.add_mutually_exclusive_group(required=True)
        disposition.add_argument("--accept", dest="status", action="store_const", const="risk_accepted")
        disposition.add_argument("--false-positive", dest="status", action="store_const", const="false_positive")
        parser.add_argument("--reason", required=True)
        parser.add_argument("--days", type=int, default=90)
        parser.add_argument("--owner", default="Local analyst")
        parser.add_argument("--triage-file")
    else:
        parser.add_argument("--reports-dir", help="Local directory containing report files")
    if command == "compare":
        parser.add_argument("reports", nargs="*", metavar="REPORT_JSON")
        parser.add_argument("--metrics", action="store_true", help="Print comparison timing to stderr")
        parser.add_argument("--json-stdout", action="store_true", help="Include full report paths for scripts")
    return parser


def doctor(argv: Sequence[str], *, debug: bool = False) -> int:
    parser = command_parser("doctor", debug=debug)
    args = parser.parse_args(argv)
    try:
        return _doctor(Path(args.reports_dir or load_settings(args.config).reports_dir))
    except ValueError as exc:
        parser.error(str(exc))


def triage(argv: Sequence[str], *, debug: bool = False) -> int:
    parser = command_parser("triage", debug=debug)
    args = parser.parse_args(argv)
    try:
        defaults = load_settings(args.config)
        path = record_decision(args.triage_file or defaults.triage_file, args.finding_key,
                               args.status, args.reason, args.owner, args.days)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(f"Recorded {args.status.replace('_', ' ')} in {path}")
    return 0


def compare(argv: Sequence[str], *, debug: bool = False) -> int:
    parser = command_parser("compare", debug=debug)
    args = parser.parse_args(argv)
    pair = args.reports
    if not pair:
        try:
            directory = Path(args.reports_dir or load_settings(args.config).reports_dir)
            saved = saved_reports(directory, "json")
        except (OSError, ValueError) as exc:
            parser.error(str(exc))
        if len(saved) < 2:
            parser.error(f"Found fewer than two JSON reports in {directory}. Run `vulnscan scan.xml` again.")
        pair = [str(saved[1]), str(saved[0])]
    if len(pair) != 2:
        parser.error("Provide two reports. Run `vulnscan compare OLD_JSON NEW_JSON`.")
    return print_diff(parser, pair, metrics=args.metrics, json_stdout=args.json_stdout)


def print_diff(parser: Parser, pair: Sequence[str], *, metrics: bool, json_stdout: bool) -> int:
    run = RunMetrics()
    try:
        with run.measure("diff", 2):
            changes = compare_reports(pair[0], pair[1], friendly=not json_stdout)
    except DiffError as exc:
        parser.error(str(exc))
    print(json.dumps(changes, indent=2))
    if metrics:
        run.print(stderr=True)
    return 0


def legacy_open(argv: Sequence[str], *, debug: bool = False) -> int:
    parser = command_parser("open", debug=debug)
    args = parser.parse_args(argv)
    try:
        directory = Path(args.reports_dir or load_settings(args.config).reports_dir)
        reports = saved_reports(directory, "html")
        if not reports:
            parser.error(f"No HTML reports in {directory}. Run `vulnscan scan.xml` first.")
        path = reports[0].resolve()
        if not webbrowser.open(path.as_uri()):
            parser.error(f"Could not open a browser. Open {path} directly.")
        print(f"Opened {_opened_label(path)}")
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    return 0


def legacy_plan(argv: Sequence[str], *, debug: bool = False) -> int:
    parser = command_parser("plan", debug=debug)
    args = parser.parse_args(argv)
    try:
        settings = load_settings(args.config)
        scope = parse_scope([args.range], exclude=args.exclude or settings.exclude, force=args.force)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(f"{scope.address_count:,} addresses in scope")
    print("Included scope:", ", ".join(scope.address_ranges))
    print(f"Place the XML export from your authorized collector in {settings.scans_dir}/.")
    analyzed = " ".join(f'--scope "{interval}"' for interval in scope.address_ranges)
    print(f'Analyze the newest XML: vulnscan analyze {analyzed}{" --force" if args.force else ""} --no-advisories')
    print(f"Default report folder: {settings.reports_dir}")
    return 0


def _doctor(directory: Path) -> int:
    print(f"Python {sys.version.split()[0]}. Requires Python 3.11 or newer.")
    system = platform.system()
    report_hint = '"${TMPDIR:-/tmp}"'
    if system == "Windows":
        install = "On Windows, install with `winget install Insecure.Nmap`."
        key_hint = 'PowerShell: `$env:NVD_API_KEY = "YOUR_KEY"`'
        report_hint = "$env:TEMP"
    elif system == "Darwin":
        install = "On macOS, install with Homebrew using `brew install nmap`."
        key_hint = 'zsh: `export NVD_API_KEY="YOUR_KEY"`'
    elif system == "Linux":
        install = "On Linux, use `sudo apt install nmap` on Debian/Ubuntu or `sudo dnf install nmap` on Fedora."
        key_hint = 'bash: `export NVD_API_KEY="YOUR_KEY"`'
    else:
        install = "Install Nmap with your system's package manager if you need it."
        key_hint = 'POSIX shell: `export NVD_API_KEY="YOUR_KEY"`'
    binary = shutil.which("nmap")
    if binary is None:
        print(f"Nmap is optional for existing inventories. {install}")
    else:
        try:
            # PATH-resolved executable, fixed argument, and no shell.
            result = subprocess.run(  # nosec B603
                [binary, "--version"], capture_output=True, text=True, check=True, timeout=5,
            )
            print(result.stdout.splitlines()[0] if result.stdout else "Nmap is installed.")
        except (OSError, subprocess.SubprocessError):
            print("Could not read Nmap's version. Run `nmap --version` to check your installation.")
    if os.environ.get("NVD_API_KEY", "").strip():
        print("NVD_API_KEY is set.")
    else:
        print(f"NVD_API_KEY is optional. Set it for this shell session in {key_hint}.")
    try:
        directory.mkdir(parents=True, exist_ok=True)
        with TemporaryFile(dir=directory) as stream:
            stream.write(b"vulnscan doctor")
        print(f"Reports directory is writable: {directory}")
    except OSError as exc:
        print(f"Cannot write to {directory}: {exc}. Try `vulnscan doctor --reports-dir {report_hint}`.")
        return 1
    try:
        print(f"KEV cache: {cache_status()}. A normal assessment with matched CVEs refreshes it when eligible.")
    except (OSError, sqlite3.Error):
        print("KEV cache is unreadable. Check the file permissions under ~/.vulnscan.")
    return 0
