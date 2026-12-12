import json
from pathlib import Path

import pytest

from vulnscan.cli import main
from vulnscan.triage import load_triage


def test_triage_is_exported_and_expired_decisions_reappear(tmp_path, capsys):
    inventory = tmp_path / "inventory.json"
    inventory.write_text(json.dumps({"hosts": [
        {"ip": ip, "services": [{"port": 23, "state": "open", "name": "telnet"}]}
        for ip in ("192.0.2.10", "192.0.2.11")
    ]}), encoding="utf-8")
    decisions = tmp_path / "triage.json"
    decisions.write_text(json.dumps({
        "192.0.2.10|tcp|23|service.telnet": {
            "status": "risk_accepted", "owner": "Lab", "reason": "Approved <test>", "expires": "2099-01-01",
        },
        "192.0.2.11|tcp|23|service.telnet": {
            "status": "false_positive", "owner": "Lab", "reason": "Old decision", "expires": "2000-01-01",
        },
    }), encoding="utf-8")
    assert main([str(inventory), "--triage-file", str(decisions), "--no-advisories", "--json-stdout", "--output", str(tmp_path)]) == 0
    captured = capsys.readouterr()
    report_files = json.loads(captured.out)["reports"]
    report = json.loads(Path(report_files["json"]).read_text(encoding="utf-8"))
    suppressed, active = report["findings"]
    assert suppressed["triage"]["status"] == "risk_accepted"
    assert active["triage"] is None
    assert report["summary"]["confirmed_count"] == report["summary"]["suppressed_count"] == 1
    assert "Triage expired for 192.0.2.11" in captured.err
    html = Path(report_files["html"]).read_text(encoding="utf-8")
    assert "Suppressed findings (1)" in html and "Approved &lt;test&gt;" in html
    assert "192.0.2.10" not in html.split("Top 10 risks", 1)[1].split("Hosts ranked by risk", 1)[0]


def test_missing_or_duplicate_explicit_triage_is_rejected(tmp_path):
    path = tmp_path / "triage.json"
    with pytest.raises(ValueError, match="not found"):
        load_triage(path)
    path.write_text('{"key": {}, "key": {}}', encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate"):
        load_triage(path)
