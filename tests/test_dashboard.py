from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from vulnscan import dashboard
from vulnscan.cli import main
from vulnscan.dashboard import create_app
from vulnscan.inventory import DeviceEvidence, HostEvidence, Inventory, ServiceEvidence
from vulnscan.report import ReportFinding, write_reports
from vulnscan.services import Severity
from vulnscan.triage import TriageDecision


def _assessment(directory, day, state="open"):
    ip = ip_address("192.0.2.20")
    device = DeviceEvidence(vendor="Example", label="Likely printer", reasons=("Synthetic vendor evidence",))
    host = HostEvidence(ip, hostnames=("<script>example</script>",), services=(ServiceEvidence(23, state),), device=device)
    triage = TriageDecision("risk_accepted", "Lab-only exposure", "Example reviewer", "2099-01-01")
    findings = [ReportFinding(ip, 23, "tcp", "service.telnet", "Telnet listener", Severity.HIGH, ("Synthetic evidence",),
                              "Disable Telnet", product="Example product", triage=triage)] if state == "open" else []
    return write_reports(Inventory(Path("synthetic.json"), (host,)), findings, output_dir=directory,
                         generated_at=datetime(2026, 12, day, tzinfo=UTC)).json


def test_dashboard_browses_saved_evidence_and_reuses_the_report_diff(tmp_path):
    old = _assessment(tmp_path, 1)
    new = _assessment(tmp_path, 2, "closed")
    client = create_app(tmp_path).test_client()
    index = client.get("/")
    assert index.status_code == 200 and old.name in index.get_data(as_text=True)
    overview = client.get(f"/reports/{old.name}")
    assert "Executive summary" in overview.get_data(as_text=True)
    assert overview.headers["X-Frame-Options"] == "DENY"
    assert overview.headers["X-Content-Type-Options"] == "nosniff"
    assert "default-src 'none'" in overview.headers["Content-Security-Policy"]
    host = client.get(f"/reports/{old.name}/hosts/192.0.2.20").get_data(as_text=True)
    assert "Likely printer" in host and "Example reviewer" in host and "Synthetic evidence" in host
    assert "&lt;script&gt;example&lt;/script&gt;" in host and "<script>example</script>" not in host
    found = client.get(f"/reports/{old.name}/findings", query_string={
        "product": "example", "q": "telnet", "severity": "High", "status": "risk_accepted", "host": "192.0.2", "kev": "no",
    })
    assert "1 matches" in found.get_data(as_text=True)
    assert "0 matches" in client.get(f"/reports/{old.name}/findings?kev=yes").get_data(as_text=True)
    compared = client.get("/compare", query_string={"old": old.name, "new": new.name})
    assert compared.status_code == 200 and '"closed_ports": [' in compared.get_data(as_text=True)
    assert client.post(f"/reports/{old.name}").status_code == 405
    assert client.get("/", headers={"Host": "untrusted.example"}).status_code == 400


def test_dashboard_rejects_paths_outside_configured_directory(tmp_path):
    root = tmp_path / "reports"
    inside = _assessment(root, 1)
    outside = _assessment(tmp_path, 2)
    client = create_app(root).test_client()
    for name in (f"../{outside.name}", f"..\\{outside.name}", str(outside)):
        assert client.get("/compare", query_string={"old": name, "new": inside.name}).status_code == 404
    assert client.get(f"/reports/%2e%2e%2f{outside.name}").status_code == 404
    alias = root / "alias.json"
    try:
        alias.symlink_to(outside)
    except OSError:
        return
    assert client.get("/reports/alias.json").status_code == 404


def test_serve_requires_explicit_remote_opt_in(tmp_path, monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(dashboard, "run_dashboard", lambda app, address, port, **kwargs:
                        calls.append((str(address), port, kwargs["open_browser"])))
    with pytest.raises(SystemExit, match="2"):
        main(["serve", "--host", "0.0.0.0", "--reports-dir", str(tmp_path)])
    assert not calls and "--allow-remote" in capsys.readouterr().err
    assert main(["serve", "--reports-dir", str(tmp_path)]) == 0
    assert main(["serve", "--reports-dir", str(tmp_path), "--no-browser"]) == 0
    assert calls == [("127.0.0.1", 5000, True), ("127.0.0.1", 5000, False)]


@pytest.mark.parametrize("use_waitress", [True, False])
def test_dashboard_opens_browser_only_after_the_selected_server_binds(tmp_path, monkeypatch, use_waitress):
    app = create_app(tmp_path)
    events = []

    def bind(*args, **kwargs):
        events.append(("bind", args, kwargs))
        return SimpleNamespace(run=serve, close=close, serve_forever=serve, server_close=close)

    def serve():
        events.append("run")

    def close():
        events.append("close")

    def load(name):
        assert name == "waitress"
        if use_waitress:
            return SimpleNamespace(create_server=bind)
        raise ModuleNotFoundError(name=name)

    def launch(*, target, args, daemon):
        assert daemon
        return SimpleNamespace(start=lambda: target(*args))

    monkeypatch.setattr(dashboard, "import_module", load)
    monkeypatch.setattr(dashboard, "make_server", Mock(side_effect=AssertionError("Fallback used")) if use_waitress else bind)
    monkeypatch.setattr(dashboard, "Thread", launch)
    monkeypatch.setattr(dashboard.webbrowser, "open", lambda url: events.append(("browser", url)) or True)
    dashboard.run_dashboard(app, ip_address("::1"), 5001, open_browser=True)
    expected = ("bind", (app,), {"host": "::1", "port": 5001}) if use_waitress else (
        "bind", ("::1", 5001, app), {"threaded": True},
    )
    assert events == [expected, ("browser", "http://[::1]:5001/"), "run", "close"]


def test_start_here_is_the_empty_home_page(tmp_path):
    client = create_app(tmp_path).test_client()
    empty = client.get("/")
    assert "Start here" in empty.text
    assert "Collect an Nmap XML export" in empty.text and "vulnscan analyze scan.xml" in empty.text
    assert "View the results" in empty.text
    _assessment(tmp_path, 1)
    assert "<h1>Saved reports</h1>" in client.get("/").text
    assert "<h1>Start here</h1>" in client.get("/start").text


def test_dashboard_pages_sort_paginate_and_use_local_assets(tmp_path):
    ip = ip_address("192.0.2.10")
    host = HostEvidence(ip, hostnames=("web.example",))
    findings = [
        ReportFinding(ip, port, "tcp", f"example.rule-{port:03}", f"Synthetic finding {port}",
                      Severity.HIGH, ("Recorded only",), "Example remediation")
        for port in range(1, 46)
    ]
    report = write_reports(Inventory(Path("synthetic.json"), (host,)), findings, output_dir=tmp_path)
    name = report.json.name
    client = create_app(tmp_path).test_client()
    path = f"/reports/{name}"
    first = client.get(f"{path}/findings?sort=rule&dir=desc")
    assert "45 matches" in first.text and "Page 1 of 2" in first.text
    assert first.text.index("example.rule-045") < first.text.index("example.rule-044")
    assert "example.rule-001" not in first.text
    assert 'aria-sort="descending"' in first.text
    assert 'data-theme-control' in first.text and 'aria-label="Change theme" title="Change theme"' in first.text
    assert "data-theme-sun" in first.text and "data-theme-moon" in first.text
    assert "Dark theme</button>" not in first.text
    assert 'aria-label="Search this report"' in first.text
    assert first.text.count("<h1>") == 1
    assert "'unsafe-inline'" not in first.headers["Content-Security-Policy"]
    next_page = client.get(f"{path}/findings?sort=rule&dir=desc&page=2")
    assert "example.rule-001" in next_page.text and "Page 2 of 2" in next_page.text
    filtered = client.get(f"{path}/findings?q=example.rule-001&name=ignored")
    assert "Clear q filter" in filtered.text and "1 matches" in filtered.text
    assert "web.example" in client.get(f"{path}/hosts?sort=ip").text
    assert "0 matches" in client.get(f"{path}/triage").text
    detail = client.get(f"{path}/findings/0")
    assert 'aria-label="Breadcrumb"' in detail.text and 'data-copy="copy-rule"' in detail.text
    assert detail.text.index("<h1>") < detail.text.index("<h2>")
    assert "Page unavailable" in client.get(f"{path}/findings/100").text
    assert client.get("/assets/theme.css").status_code == 200
    assert client.get("/assets/dashboard.js").status_code == 200
    assert client.get("/assets/elsewhere.css").status_code == 404


def test_severity_labels_meet_aa_contrast_in_both_themes(tmp_path):
    css = create_app(tmp_path).test_client().get("/assets/theme.css").text
    themes = [css.split("@media", 1)[0], css.split(':root[data-theme="dark"]', 1)[1].split("}", 1)[0]]

    def color(block, name):
        return block.split(f"--{name}: #", 1)[1].split(";", 1)[0].replace("fff", "ffffff")[:6]

    def luminance(hex_value):
        channels = [int(hex_value[part:part + 2], 16) / 255 for part in (0, 2, 4)]
        linear = [value / 12.92 if value <= 0.04045 else ((value + 0.055) / 1.055) ** 2.4 for value in channels]
        return sum(channel * weight for channel, weight in zip(linear, (0.2126, 0.7152, 0.0722), strict=True))

    for block in themes:
        for severity in ("critical", "high", "medium", "low", "info", "unrated"):
            for background in ("surface", "raised", "bg"):
                low, high = sorted((luminance(color(block, severity)), luminance(color(block, background))))
                assert (high + 0.05) / (low + 0.05) >= 4.5, (severity, background, block)
