"""Read-only local browser for existing vulnscan assessments."""

from __future__ import annotations

import json
import os
import re
import stat
import sys
import webbrowser
from collections.abc import Callable
from datetime import UTC, datetime
from importlib import import_module
from ipaddress import IPv4Address, IPv6Address, ip_address
from pathlib import Path
from threading import Thread
from urllib.parse import quote, urlencode

from flask import Flask, Response, abort, redirect, render_template, request, url_for
from jinja2 import DictLoader
from werkzeug.serving import make_server

from .dashboard_template import PAGE
from .diff import DiffError, compare_documents, report_snapshot
from .fortigate_policy import ExposureStatus
from .metrics import HEALTH_TABLE
from .report import FIREWALL_FINDING, FIREWALL_SECTION, report_views
from .report_names import report_label, time_from_value

_REPORT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,230}\.json")
_MAX_REPORT_SIZE = 64 * 1024 * 1024
_SEVERITIES = ("Critical", "High", "Medium", "Low", "Info", "Unrated")
_ASSETS = {"theme.css": "text/css", "dashboard.js": "text/javascript", "favicon.svg": "image/svg+xml"}
_PAGE_SIZE = 40


def run_dashboard(
    app: Flask, address: IPv4Address | IPv6Address, port: int, *, open_browser: bool, report_name: str | None = None,
) -> None:
    """Start the selected WSGI server and optionally open its bound URL."""
    host = str(address)
    browser_host = ("127.0.0.1" if address.version == 4 else "::1") if address.is_unspecified else host
    authority = f"[{browser_host}]" if address.version == 6 else browser_host
    if address.is_loopback:
        app.config["TRUSTED_HOSTS"] = [*app.config["TRUSTED_HOSTS"], authority]
    try:
        waitress = import_module("waitress")
    except ModuleNotFoundError as exc:
        if exc.name != "waitress":
            raise
        try:
            server = make_server(host, port, app, threaded=True)
        except SystemExit as exc:
            raise OSError("The local dashboard could not bind its listening socket") from exc
        run, close = server.serve_forever, server.server_close
        bound_port = port or server.server_port
    else:
        listener = waitress.create_server(app, host=host, port=port)
        run, close = listener.run, listener.close
        bound_port = port or int(listener.effective_port)

    try:
        location = f"reports/{quote(report_name, safe='')}" if report_name else ""
        url = f"http://{authority}:{bound_port}/{location}"
        print(f"Dashboard listening at {url}", flush=True)
        if open_browser:
            Thread(target=_open_browser, args=(url,), daemon=True).start()
        run()
    finally:
        close()


def _open_browser(url: str) -> None:
    try:
        if webbrowser.open(url):
            return
    except (OSError, webbrowser.Error):
        pass
    print(f"Could not open a browser. Open {url} manually.", file=sys.stderr)


def create_app(reports_directory: str | Path, *, allow_remote: bool = False) -> Flask:
    """Build a dashboard confined to one explicitly selected directory."""
    root = Path(reports_directory).resolve()
    app = Flask(__name__, static_folder=None)
    app.config.update(DEBUG=False, TRUSTED_HOSTS=None if allow_remote else ["localhost", "127.0.0.1", "[::1]"])
    app.jinja_loader = DictLoader({"dashboard.html": PAGE, "health.html": HEALTH_TABLE,
                                  "firewall.html": FIREWALL_SECTION, "firewall_finding.html": FIREWALL_FINDING})
    app.jinja_env.autoescape = True
    metadata: dict[str, tuple[tuple[int, ...], dict]] = {}

    @app.after_request
    def secure_response(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        )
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

    def render(page: str, **context) -> str:
        history = _report_list(root, metadata)
        name = context.get("name")
        label = next((item["label"] for item in history if item["name"] == name), None)
        return render_template("dashboard.html", page=page, reports=history, report_label=label, **context)

    _register_navigation(app, lambda: _report_list(root, metadata), get_report, render)
    _register_overview(app, lambda: _report_list(root, metadata), get_report, render)
    _register_findings(app, get_report, render)
    return app


def _register_navigation(
    app: Flask, reports: Callable[[], list[dict]], get_report: Callable[[str], dict], render: Callable[..., str],
) -> None:
    app.add_url_rule("/assets/<asset>", endpoint="assets", view_func=_asset)

    @app.errorhandler(404)
    def missing(_error):
        return render_template("dashboard.html", page="missing", reports=[]), 404

    @app.get("/")
    def index() -> str:
        saved = reports()
        if not saved:
            return render_template("dashboard.html", page="start", reports=[])
        rows, paging = _paginate(saved)
        return render_template("dashboard.html", page="index", reports=saved, report_rows=rows, paging=paging)

    @app.get("/start")
    def start() -> str:
        return render("start")

    @app.get("/select")
    def select():
        name = request.args.get("report", "")
        if not _REPORT_NAME.fullmatch(name):
            abort(404)
        return redirect(url_for("overview", name=name))

    @app.get("/compare")
    def compare() -> str:
        old, new = request.args.get("old", ""), request.args.get("new", "")
        changes, error = _comparison(get_report, old, new)
        return render("compare", old=old, new=new, changes=changes, error=error, name=new if changes else None)

    @app.context_processor
    def table_helpers() -> dict:
        return {"query_url": _query_url, "sort_url": _sort_url, "status_label": _status}


def _asset(asset: str) -> Response:
    if asset not in _ASSETS:
        abort(404)
    return Response((Path(__file__).parent / "assets" / asset).read_bytes(), mimetype=_ASSETS[asset])


def _comparison(get_report: Callable[[str], dict], old: str, new: str) -> tuple[dict | None, str | None]:
    if not old or not new:
        return None, None
    previous, current = get_report(old), get_report(new)
    try:
        changes = compare_documents(previous, current, old, new)
    except DiffError as exc:
        return None, str(exc)
    changes.pop("old_report")
    changes.pop("new_report")
    return changes, None


def _register_overview(
    app: Flask, reports: Callable[[], list[dict]], get_report: Callable[[str], dict], render: Callable[..., str],
) -> None:
    @app.get("/reports/<name>")
    def overview(name: str) -> str:
        document = get_report(name)
        hosts, top_risks = report_views(document["hosts"], document["findings"])
        history = reports()
        return render_template("dashboard.html", page="overview", name=name, report=document, hosts=hosts[:10],
                               top_risks=top_risks, reports=history, trend=_trend(history),
                               report_label=_label(document),
                               breakdown=_breakdown(document["summary"]))

    @app.get("/reports/<name>/hosts")
    def host_list(name: str) -> str:
        document = get_report(name)
        hosts, _ = report_views(document["hosts"], document["findings"])
        query = request.args.get("q", "").strip()[:250]
        if query:
            hosts = [host for host in hosts if query.casefold() in
                     " ".join((host["ip"], *host["hostnames"])).casefold()]
        sort = request.args.get("sort", "risk")
        if sort == "ip":
            hosts.sort(key=lambda host: _ip_sort(host["ip"]), reverse=request.args.get("dir") == "desc")
        rows, page_info = _paginate(hosts)
        return render("hosts", name=name, hosts=rows, paging=page_info, query=query, sort=sort)

    @app.get("/reports/<name>/hosts/<address>")
    def host_page(name: str, address: str) -> str:
        document = get_report(name)
        findings = [(index, item) for index, item in enumerate(document["findings"]) if item["ip"] == address]
        hosts, _ = report_views([host for host in document["hosts"] if host["ip"] == address],
                                [item for _, item in findings])
        host = next((item for item in hosts if item["ip"] == address), None)
        if host is None:
            abort(404, "Host not found in this report")
        rows, page_info = _paginate(findings)
        return render("host", name=name, host=host, findings=rows, paging=page_info)

    @app.get("/reports/<name>/health")
    def health(name: str) -> str:
        document = get_report(name)
        rows = document.get("metrics")
        metrics = [
            row for row in rows[:40]
            if isinstance(row, dict) and isinstance(row.get("errors"), dict) and isinstance(row.get("stage"), str)
        ] if isinstance(rows, list) else []
        return render("health", name=name, metrics=metrics)


def _register_findings(app: Flask, get_report: Callable[[str], dict], render: Callable[..., str]) -> None:
    @app.get("/reports/<name>/findings")
    def find(name: str) -> str:
        return render_findings(name)

    @app.get("/reports/<name>/triage")
    def triage(name: str) -> str:
        return render_findings(name, triaged=True)

    def render_findings(name: str, *, triaged: bool = False) -> str:
        document = get_report(name)
        filters = {key: request.args.get(key, "").strip()[:250]
                   for key in ("q", "severity", "status", "kev", "host", "product")}
        findings = [(index, item) for index, item in enumerate(document["findings"])
                    if (not triaged or item["triage"]) and _matches(item, filters)]
        sort = request.args.get("sort", "severity")
        keys = {"severity": lambda item: (_SEVERITIES.index(item["severity"]), item.get("firewall_priority") == "Lower"),
                "ip": lambda item: _ip_sort(item["ip"]),
                "rule": lambda item: item["rule_id"].casefold(),
                "product": lambda item: (item["product"] or "").casefold(),
                "status": lambda item: _status(item).casefold()}
        sort_key = keys.get(sort, keys["severity"])
        findings.sort(key=lambda pair: sort_key(pair[1]), reverse=request.args.get("dir") == "desc")
        rows, page_info = _paginate(findings)
        return render("triage" if triaged else "find", name=name, filters=filters, findings=rows,
                      severities=_SEVERITIES, paging=page_info, sort=sort)

    @app.get("/reports/<name>/findings/<int:index>")
    def finding_page(name: str, index: int) -> str:
        findings = get_report(name)["findings"]
        if index >= len(findings):
            abort(404)
        item = findings[index]
        key = item.get("finding_key")
        safe_key = key if isinstance(key, str) and re.fullmatch(r"[A-Za-z0-9_.:|%-]{1,300}", key) else None
        return render("finding", name=name, item=item, safe_key=safe_key)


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
        host["hostnames"] = _strings(host.get("hostnames"))
    for finding in document["findings"]:
        _normalize_finding(finding)
    document["firewall_exposure"] = _firewall_view(document.get("firewall_exposure"))
    return document


def _normalize_finding(finding: dict) -> None:
    for field in ("title", "cpe_name", "product", "version", "kev_status", "review_reason", "description", "remediation"):
        if not isinstance(finding.get(field), str):
            finding[field] = None
    if finding.get("severity") not in _SEVERITIES:
        finding["severity"] = "Unrated"
    if not isinstance(finding.get("evidence"), list):
        finding["evidence"] = []
    if not isinstance(finding.get("triage"), dict):
        finding["triage"] = None
    finding["firewall"] = _path_evidence(finding.get("firewall"))
    if finding.get("firewall_priority") not in ("Elevated", "Review", "Lower"):
        finding["firewall_priority"] = None
    if finding.get("original_severity") not in _SEVERITIES:
        finding["original_severity"] = "Unrated"


def _strings(value: object) -> list[str]:
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def _path_evidence(value: object) -> dict | None:
    if not isinstance(value, dict) or value.get("status") not in tuple(ExposureStatus):
        return None
    return {"status": value["status"], **{key: _strings(value.get(key)) for key in ("policy_ids", "vip_names", "reasons")}}


def _firewall_view(value: object) -> dict | None:
    if not isinstance(value, dict) or not isinstance(value.get("counts"), dict):
        return None
    findings = value.get("findings")
    endpoints = value.get("endpoints")
    issues = [{**item, "evidence": _strings(item.get("evidence"))} for item in findings[:100]
              if isinstance(item, dict) and isinstance(item.get("severity"), str)] if isinstance(findings, list) else []
    paths = []
    if isinstance(endpoints, list):
        for endpoint in endpoints[:100]:
            if isinstance(endpoint, dict) and (evidence := _path_evidence(endpoint)) is not None:
                paths.append({**endpoint, **evidence, "observed_states": _strings(endpoint.get("observed_states"))})
    return {
        "counts": {label.value: _count(value["counts"].get(label.value)) for label in ExposureStatus},
        "wan_interfaces": _strings(value.get("wan_interfaces")),
        "warnings": _strings(value.get("warnings")),
        "endpoints": paths,
        "findings": issues,
        "more_endpoints": isinstance(endpoints, list) and len(endpoints) > 100,
        "more_findings": isinstance(findings, list) and len(findings) > 100,
    }


def _report_list(root: Path, cache: dict[str, tuple[tuple[int, ...], dict]]) -> list[dict]:
    entries: dict[str, tuple[tuple[int, ...], dict]] = {}
    for path in root.glob("*.json"):
        try:
            info = path.lstat()
            fingerprint = (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
            existing = cache.get(path.name)
            if existing and existing[0] == fingerprint:
                entries[path.name] = existing
                continue
            document = _read_report(root, path.name)
        except (OSError, ValueError, RecursionError):
            continue
        entries[path.name] = (fingerprint, {
            "name": path.name, "date": document["generated_at"], "label": _label(document), "summary": document["summary"],
            "collection": document.get("collection"), "exposure": document["exposure"],
        })
    cache.update(entries)
    for name in cache.keys() - entries.keys():
        cache.pop(name, None)
    return sorted((entry[1] for entry in entries.values()),
                  key=lambda report: (time_from_value(report["date"]) or datetime.min.replace(tzinfo=UTC),
                                      report["name"]), reverse=True)


def _label(document: dict) -> str:
    instant = time_from_value(document.get("generated_at"))
    return report_label(instant, document.get("collection")) if instant is not None else "Saved assessment"


def _paginate(rows: list) -> tuple[list, dict]:
    pages = max(1, (len(rows) + _PAGE_SIZE - 1) // _PAGE_SIZE)
    page = min(pages, max(1, request.args.get("page", 1, type=int)))
    first = (page - 1) * _PAGE_SIZE
    return rows[first:first + _PAGE_SIZE], {"page": page, "pages": pages, "total": len(rows)}


def _query_url(**updates) -> str:
    keys = {"q", "severity", "status", "kev", "host", "product", "dir", "sort", "page"}
    parameters = {key: value for key, value in request.args.items() if key in keys and len(value) <= 250}
    parameters.update(updates)
    base = url_for(request.endpoint or "index", **(request.view_args or {}))
    return f"{base}?{urlencode(parameters)}" if parameters else base


def _sort_url(field: str) -> str:
    descending = request.args.get("sort") == field and request.args.get("dir") != "desc"
    return _query_url(sort=field, dir="desc" if descending else "asc", page=1)


def _ip_sort(address: str) -> tuple[int, int]:
    ip = ip_address(address)
    return ip.version, int(ip)


def _status(item: dict) -> str:
    return str(item["triage"].get("status", "")) if item.get("triage") else str(item["status"])


def _count(value: object) -> int:
    return min(value, 10**9) if type(value) is int and value >= 0 else 0


def _breakdown(summary: dict) -> list[tuple[str, int, float]]:
    buckets = summary.get("by_severity")
    buckets = buckets if isinstance(buckets, dict) else {}
    counts = {}
    for label in _SEVERITIES:
        bucket = buckets.get(label)
        counts[label] = _count(bucket.get("confirmed")) + _count(bucket.get("review")) if isinstance(bucket, dict) else 0
    largest = max(counts.values()) or 1
    return [(label, count, round(count * 100 / largest, 2)) for label, count in counts.items()]


def _trend(reports: list[dict]) -> list[dict]:
    recent = list(reversed(reports[:12]))
    largest = max((_count(report["summary"].get("confirmed_count")) for report in recent), default=0) or 1
    return [
        {"date": report["date"][:10], "count": (count := _count(report["summary"].get("confirmed_count"))),
         "x": 16 + 288 * index / max(1, len(recent) - 1), "y": 98 - 82 * count / largest}
        for index, report in enumerate(recent)
    ]


def _matches(item: dict, filters: dict[str, str]) -> bool:
    status = _status(item)
    text = " ".join(str(item.get(field) or "") for field in ("rule_id", "title", "description", "product", "evidence"))
    return (
        (not filters["severity"] or item["severity"] == filters["severity"])
        and (not filters["status"] or status == filters["status"])
        and (not filters["kev"] or bool(item["kev_status"]) == (filters["kev"] == "yes"))
        and filters["host"].casefold() in item["ip"].casefold()
        and filters["product"].casefold() in (item["product"] or "").casefold()
        and filters["q"].casefold() in text.casefold()
    )
