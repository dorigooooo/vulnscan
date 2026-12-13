import json
from pathlib import Path
from unittest.mock import Mock

from vulnscan import advisories, cli
from vulnscan.vulndb import AdvisoryLookup, NvdError, match_product


def test_report_separates_empty_success_from_missing_identity_and_failed_lookup(tmp_path, monkeypatch, capsys):
    inventory = tmp_path / "synthetic.json"
    inventory.write_text(json.dumps({"hosts": [{"ip": "192.0.2.40", "services": [
        {"port": 80, "state": "open", "cpes": ["cpe:/a:example:server:1.2"]},
        {"port": 81, "state": "open", "cpes": ["cpe:/a:example:server:1.3"]},
        {"port": 82, "state": "open", "name": "http"},
        {"port": 83, "state": "open", "product": "Unknown server"},
    ]}]}), encoding="utf-8")

    def lookup(service):
        if service.port == 81:
            raise NvdError("synthetic timeout")
        return AdvisoryLookup(match_product(service))

    query = Mock(side_effect=lookup)
    monkeypatch.setattr(advisories, "NvdClient", lambda: Mock(lookup=query))
    assert cli.main([str(inventory), "--output", str(tmp_path), "--json-stdout"]) == 0
    published = json.loads(capsys.readouterr().out)["reports"]
    report = json.loads(Path(published["json"]).read_text(encoding="utf-8"))
    assert {row["port"]: row["status"] for row in report["advisory_coverage"]} == {
        80: "no_matches", 81: "failed", 82: "skipped", 83: "skipped",
    }
    assert report["summary"]["advisory_coverage"] == {"no_matches": 1, "matched": 0, "skipped": 2, "failed": 1}
    assert query.call_count == 2
    assert "Advisory coverage (4 endpoints)" in Path(published["html"]).read_text(encoding="utf-8")
