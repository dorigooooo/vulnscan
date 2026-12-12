"""Local CLI shortcuts for preparing and viewing offline assessments."""

from __future__ import annotations

import argparse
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

from .kev import cache_status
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
        self.exit(2, f"{self.prog}: {message}\nRun `{self.prog} --help` for options and examples.\n")


def welcome() -> None:
    """Print the simplest entry points to the offline workflow."""
    print("vulnscan analyzes recorded inventory.\n"
          "  vulnscan doctor             Check your setup\n"
          "  vulnscan analyze            Analyze the newest XML in scans/\n"
          "  vulnscan open               Open the latest HTML report\n"
          "Run vulnscan --help for more options.")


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


def local_action(command: str, argv: Sequence[str], *, debug: bool = False) -> list[str] | int:
    """Run an offline shortcut or return arguments for the legacy diff mode."""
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
    args = parser.parse_args(argv)
    try:
        settings = load_settings(args.config)
        if command == "triage":
            path = record_decision(args.triage_file or settings.triage_file, args.finding_key,
                                   args.status, args.reason, args.owner, args.days)
            print(f"Recorded {args.status.replace('_', ' ')} in {path}")
            return 0
        if command == "doctor":
            return _doctor(Path(args.reports_dir or settings.reports_dir))
        if command == "plan":
            scope = parse_scope([args.range], exclude=args.exclude or settings.exclude, force=args.force)
            print(f"{scope.address_count:,} addresses in scope")
            print("Included scope:", ", ".join(scope.address_ranges))
            print(f"Place the XML export from your authorized collector in {settings.scans_dir}/.")
            analyzed = " ".join(f'--scope "{interval}"' for interval in scope.address_ranges)
            print(f'Analyze the newest XML: vulnscan analyze {analyzed}{" --force" if args.force else ""} --no-advisories')
            print(f"Default report folder: {settings.reports_dir}")
            return 0
        directory = Path(args.reports_dir or settings.reports_dir)
        if command == "open":
            reports = saved_reports(directory, "html")
            if not reports:
                parser.error(f"No HTML reports in {directory}. Run `vulnscan analyze` first.")
            path = reports[0].resolve()
            if not webbrowser.open(path.as_uri()):
                parser.error(f"Could not open a browser. Open {path} directly.")
            print(f"Opened {_opened_label(path)}")
            return 0
        if args.reports:
            if len(args.reports) != 2:
                parser.error("Provide two reports. Run `vulnscan compare OLD_JSON NEW_JSON`.")
            pair = args.reports
        else:
            saved = saved_reports(directory, "json")
            if len(saved) < 2:
                parser.error(f"Found fewer than two JSON reports in {directory}. Run `vulnscan analyze` again.")
            pair = [str(saved[1]), str(saved[0])]
        return ["--diff", *pair, *(["--metrics"] if args.metrics else []),
                *(["--json-stdout"] if args.json_stdout else [])]
    except (OSError, ValueError) as exc:
        parser.error(str(exc))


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
