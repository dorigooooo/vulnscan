from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path

import pytest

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
    from flask import Flask

    monkeypatch.setattr(Flask, "run", lambda self, **kwargs: calls.append(kwargs))
    with pytest.raises(SystemExit, match="2"):
        main(["serve", "--host", "0.0.0.0", "--reports-dir", str(tmp_path)])
    assert not calls and "--allow-remote" in capsys.readouterr().err
    assert main(["serve", "--reports-dir", str(tmp_path)]) == 0
    assert calls == [{"host": "127.0.0.1", "port": 5000, "debug": False, "use_reloader": False}]
