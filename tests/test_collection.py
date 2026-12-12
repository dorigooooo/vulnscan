import json
from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path

from vulnscan.cli import main
from vulnscan.collection import CollectionContext
from vulnscan.diff import compare_reports
from vulnscan.inventory import HostEvidence, Inventory, ServiceEvidence
from vulnscan.report import write_reports


def test_collection_records_scope_vantage_and_only_allowlisted_options(tmp_path, capsys):
    path = tmp_path / "synthetic.xml"
    path.write_text('''<nmaprun args="nmap -sV -p 80,443 --script=ssl-cert --script-args password=synthetic-secret">
      <host><address addrtype="ipv4" addr="192.0.2.10"/></host></nmaprun>''', encoding="utf-8")
    assert main([str(path), "--vantage", "Lab VLAN", "--scope", "192.0.2.0/24", "--exclude", "192.0.2.0",
                 "--no-advisories", "--json-stdout", "--output", str(tmp_path)]) == 0
    report_path = Path(json.loads(capsys.readouterr().out)["reports"]["json"])
    text = report_path.read_text(encoding="utf-8")
    assert "synthetic-secret" not in text
    assert json.loads(text)["collection"] == {
        "vantage": "Lab VLAN", "scope": "192.0.2.1-192.0.2.255",
        "nmap_options": ["--script ssl-cert", "-p 80,443", "-sV"],
    }


def test_collection_context_changes_move_port_transitions_to_coverage(tmp_path):
    ip = ip_address("192.0.2.10")
    first = Inventory(Path("synthetic-a.xml"), (HostEvidence(ip, services=(ServiceEvidence(443, "open"),)),))
    second = Inventory(Path("synthetic-b.xml"), (HostEvidence(ip, services=(ServiceEvidence(443, "closed"),)),))
    old = write_reports(first, [], output_dir=tmp_path, generated_at=datetime(2026, 1, 1, tzinfo=UTC),
                        collection=CollectionContext("192.0.2.0-192.0.2.255", "Lab VLAN", ("-sV",)))
    new = write_reports(second, [], output_dir=tmp_path, generated_at=datetime(2026, 1, 2, tzinfo=UTC),
                        collection=CollectionContext("192.0.2.10", "Guest VLAN", ("-Pn",)))
    changes = compare_reports(old.json, new.json)
    assert changes["closed_ports"] == []
    assert len(changes["coverage_changes"]["ports"]) == 1
    notes = changes["coverage_changes"]["notes"]
    assert any("vantage" in note for note in notes)
    assert any("scope" in note for note in notes)
    assert any("Nmap options" in note for note in notes)


def test_unknown_vantage_does_not_verify_a_recorded_port_transition(tmp_path):
    from ipaddress import ip_address
    from pathlib import Path

    from vulnscan.inventory import HostEvidence, Inventory, ServiceEvidence

    identity = ip_address("192.0.2.10")
    scope = CollectionContext("192.0.2.10", None)
    files = [
        write_reports(Inventory(Path("synthetic.xml"), (HostEvidence(identity, services=(ServiceEvidence(23, state),)),)),
                      [], output_dir=tmp_path, collection=scope)
        for state in ("open", "closed")
    ]
    changes = compare_reports(files[0].json, files[1].json)
    assert changes["closed_ports"] == []
    assert changes["coverage_changes"]["ports"]
    assert any("vantage is missing" in note for note in changes["coverage_changes"]["notes"])
