"""Read-only local browser for existing vulnscan assessments."""

from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path

from flask import Flask, abort, render_template, request
from jinja2 import DictLoader

from .dashboard_template import PAGE
from .diff import DiffError, compare_documents, report_snapshot
from .metrics import HEALTH_TABLE
from .report import report_views

_REPORT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,230}\.json")
_MAX_REPORT_SIZE = 64 * 1024 * 1024
_SEVERITIES = ("Critical", "High", "Medium", "Low", "Info", "Unrated")


def create_app(reports_directory: str | Path, *, allow_remote: bool = False) -> Flask:
    """Build a dashboard confined to one explicitly selected directory."""
    root = Path(reports_directory).resolve()
    app = Flask(__name__, static_folder=None)
    app.config.update(DEBUG=False, TRUSTED_HOSTS=None if allow_remote else ["localhost", "127.0.0.1", "[::1]"])
    app.jinja_loader = DictLoader({"dashboard.html": PAGE, "health.html": HEALTH_TABLE})
    app.jinja_env.autoescape = True

    @app.after_request
    def secure_response(response):
        response.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    def get_report(name: str) -> dict:
        try:
            return _read_report(root, name)
        except (OSError, ValueError, RecursionError):
            abort(404, "Report not found or unreadable")

    @app.get("/")
    def index() -> str:
        return render_template("dashboard.html", page="index", reports=_report_list(root))

    @app.get("/reports/<name>")
    def overview(name: str) -> str:
        document = get_report(name)
        hosts, top_risks = report_views(document["hosts"], document["findings"])
        return render_template("dashboard.html", page="overview", name=name, report=document, hosts=hosts, top_risks=top_risks)

    @app.get("/reports/<name>/hosts/<address>")
    def host_page(name: str, address: str) -> str:
        document = get_report(name)
        hosts, _ = report_views(document["hosts"], document["findings"])
        host = next((item for item in hosts if item["ip"] == address), None)
        if host is None:
            abort(404, "Host not found in this report")
        findings = [item for item in document["findings"] if item["ip"] == address]
        return render_template("dashboard.html", page="host", name=name, host=host, findings=findings)

    @app.get("/reports/<name>/health")
    def health(name: str) -> str:
        document = get_report(name)
        rows = document.get("metrics")
        metrics = [
            row for row in rows[:40]
            if isinstance(row, dict) and isinstance(row.get("errors"), dict) and isinstance(row.get("stage"), str)
        ] if isinstance(rows, list) else []
        return render_template("dashboard.html", page="health", name=name, metrics=metrics)

    @app.get("/reports/<name>/findings")
    def find(name: str) -> str:
        document = get_report(name)
        filters = {key: request.args.get(key, "").strip() for key in ("q", "severity", "status", "kev", "host", "product")}
        findings = [item for item in document["findings"] if _matches(item, filters)]
        return render_template("dashboard.html", page="find", name=name, filters=filters, findings=findings,
                               severities=_SEVERITIES)

    @app.get("/compare")
    def compare() -> str:
        old, new = request.args.get("old", ""), request.args.get("new", "")
        changes = None
        error = None
        if old and new:
            previous, current = get_report(old), get_report(new)
            try:
                changes = compare_documents(previous, current, old, new)
            except DiffError as exc:
                error = str(exc)
        return render_template("dashboard.html", page="compare", reports=_report_list(root),
                               old=old, new=new, changes=changes, error=error)

    return app


def _read_report(root: Path, name: str) -> dict:
    if not _REPORT_NAME.fullmatch(name):
        raise ValueError("Expected a report filename")
    path = root / name
    original = path.lstat()
    if not stat.S_ISREG(original.st_mode) or path.resolve(strict=True).parent != root:
        raise ValueError("Report must be a regular file inside the configured directory")
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        if not os.path.samestat(original, opened) or not stat.S_ISREG(opened.st_mode):
            raise ValueError("The report changed while opening it")
        raw = stream.read(_MAX_REPORT_SIZE + 1)
    if len(raw) > _MAX_REPORT_SIZE:
        raise ValueError("Report exceeds 64 MiB")
    document = json.loads(raw.decode("utf-8-sig"))
    report_snapshot(document, Path(name))
    if not isinstance(document.get("summary"), dict):
        raise DiffError("Report summary is missing")
    for host in document["hosts"]:
        names = host.get("hostnames")
        host["hostnames"] = [name for name in names if isinstance(name, str)] if isinstance(names, list) else []
    for finding in document["findings"]:
        for field in ("title", "cpe_name", "product", "version", "kev_status", "review_reason", "description", "remediation"):
            if not isinstance(finding.get(field), str):
                finding[field] = None
        if finding.get("severity") not in _SEVERITIES:
            finding["severity"] = "Unrated"
        if not isinstance(finding.get("evidence"), list):
            finding["evidence"] = []
        if not isinstance(finding.get("triage"), dict):
            finding["triage"] = None
    return document


def _report_list(root: Path) -> list[dict]:
    reports = []
    for path in root.glob("*.json"):
        try:
            document = _read_report(root, path.name)
        except (OSError, ValueError, RecursionError):
            continue
        reports.append({"name": path.name, "date": document["generated_at"], "summary": document["summary"],
                        "collection": document.get("collection"), "exposure": document["exposure"]})
    return sorted(reports, key=lambda report: (report["date"], report["name"]), reverse=True)


def _matches(item: dict, filters: dict[str, str]) -> bool:
    triage = item.get("triage")
    status = str(triage.get("status", "")) if triage else item["status"]
    text = " ".join(str(item.get(field) or "") for field in ("rule_id", "title", "description", "product", "evidence"))
    return (
        (not filters["severity"] or item["severity"] == filters["severity"])
        and (not filters["status"] or status == filters["status"])
        and (not filters["kev"] or bool(item["kev_status"]) == (filters["kev"] == "yes"))
        and filters["host"].casefold() in item["ip"].casefold()
        and filters["product"].casefold() in (item["product"] or "").casefold()
        and filters["q"].casefold() in text.casefold()
    )
