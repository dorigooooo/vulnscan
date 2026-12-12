import csv
import json
from ipaddress import ip_address
from pathlib import Path

import pytest

from vulnscan.cli import main
from vulnscan.dashboard import create_app
from vulnscan.fortigate import FortiGateError, load_fortigate
from vulnscan.fortigate_policy import ExposureStatus, FortiGatePolicy
from vulnscan.fortigate_risk import apply_firewall
from vulnscan.inventory import HostEvidence, Inventory, ServiceEvidence
from vulnscan.report import ReportFinding, print_summary, write_reports
from vulnscan.services import Exposure, Severity

FIXTURES = Path(__file__).parent / "fixtures"


def test_parse_quoted_names_lists_and_policy_order():
    config = load_fortigate(FIXTURES / "fortigate-office.conf")
    assert not config.warnings and not config.unsupported_path
    assert config.table("system interface")["wan1"]["allowaccess"] == ("https", "ssh")
    assert config.table("firewall addrgrp")["Office cameras"]["member"] == ("Camera range", "Office subnet")
    assert config.table("firewall vip")["Camera forward"]["mappedip"] == ("192.0.2.20",)
    assert config.table("firewall service custom")["Camera port"]["tcp-portrange"] == ("8080", "8443-8444")
    assert list(config.table("firewall policy")) == ["30", "10", "50"]


def test_sensitive_values_and_ignored_nested_objects_never_enter_model(tmp_path):
    file = tmp_path / "test.conf"
    file.write_text('''config system interface
    edit "wan1"
        set role wan
        set password "SYNTHETIC-PASSWORD"
        set psksecret ENC SYNTHETIC-ENC
        set ip ENC SYNTHETIC-IP
        set certificate "-----BEGIN CERTIFICATE-----
end
SYNTHETIC-CERT
-----END CERTIFICATE-----"
        config ipv6
            set ip6-allowaccess https
        end
    next
end
config vpn certificate local
    edit ignored
        set private-key "-----BEGIN PRIVATE KEY-----
SYNTHETIC-KEY
-----END PRIVATE KEY-----"
    next
end
''', encoding="utf-8")
    config = load_fortigate(file)
    assert config.table("system interface") == {"wan1": {"role": ("wan",), "__uncertain__": ("yes",)}}
    assert "SYNTHETIC-" not in repr(config)
    assert config.warnings


@pytest.mark.parametrize("content", [b"#encrypted-config\nopaque", b"\x00binary", b"#config-version=x\nopaque", b"\xff"])
def test_encrypted_or_non_text_input_has_safe_instructions(tmp_path, content):
    path = tmp_path / "encrypted.conf"
    path.write_bytes(content)
    with pytest.raises(FortiGateError, match="Encryption disabled") as error:
        load_fortigate(path)
    assert "opaque" not in str(error.value)


def test_malformed_file_reports_only_line_number():
    with pytest.raises(FortiGateError, match="near line 4"):
        load_fortigate(FIXTURES / "fortigate-malformed.conf")


def test_vip_zone_groups_scheduled_paths_and_disabled_policy():
    firewall = FortiGatePolicy(load_fortigate(FIXTURES / "fortigate-office.conf"))
    assert firewall.wan == ("wan1",)
    camera = firewall.evaluate(ip_address("192.0.2.20"), "tcp", 8080)
    assert camera.status == ExposureStatus.INTERNET
    assert camera.policy_ids == ("10", "30") and camera.vip_names == ("Camera forward",)
    scheduled = firewall.evaluate(ip_address("192.0.2.23"), "tcp", 8443)
    assert scheduled.status == ExposureStatus.POSSIBLE and scheduled.policy_ids == ("10",)
    assert any("schedule" in reason for reason in scheduled.reasons)
    assert firewall.evaluate(ip_address("192.0.2.20"), "udp", 8080).status == ExposureStatus.INTERNAL
    assert FortiGatePolicy(firewall.config, ("lan",)).evaluate(
        ip_address("192.0.2.20"), "tcp", 8080
    ).status == ExposureStatus.INTERNAL
    with pytest.raises(FortiGateError, match="override"):
        FortiGatePolicy(firewall.config, ("missing",))


def test_translated_port_matching_and_dynamic_destination(tmp_path):
    original = (FIXTURES / "fortigate-office.conf").read_text(encoding="utf-8")
    source = tmp_path / "translated.conf"
    source.write_text(original.replace("set extport 8080", "set extport 10443")
                      .replace('set dstaddr "Office cameras"', 'set dstaddr "Camera hostname"'), encoding="utf-8")
    firewall = FortiGatePolicy(load_fortigate(source))
    external = firewall.evaluate(ip_address("198.51.100.20"), "tcp", 10443)
    assert external.status == ExposureStatus.INTERNET and external.vip_names == ("Camera forward",)
    unknown = firewall.evaluate(ip_address("192.0.2.77"), "tcp", 8080)
    assert unknown.status == ExposureStatus.POSSIBLE and unknown.policy_ids == ("10",)
    assert any("dynamic" in reason for reason in unknown.reasons)
    assert any("without DNS" in warning for warning in firewall.warnings)
    source.write_text(source.read_text(encoding="utf-8").replace("extip 198.51.100.20", "extip 0.0.0.0"),
                      encoding="utf-8")
    wan_bound = FortiGatePolicy(load_fortigate(source)).evaluate(ip_address("198.51.100.10"), "tcp", 10443)
    assert wan_bound.status == ExposureStatus.INTERNET and wan_bound.vip_names == ("Camera forward",)


def test_earlier_deny_and_unsupported_path_do_not_produce_false_certainty(tmp_path):
    source = tmp_path / "ordered.conf"
    original = (FIXTURES / "fortigate-any.conf").read_text(encoding="utf-8")
    deny = original[original.index("    edit 99"):original.rindex("end")]
    source.write_text(original.replace(deny, deny.replace("99", "100").replace("accept", "deny") + deny), encoding="utf-8")
    ip = ip_address("192.0.2.80")
    assert FortiGatePolicy(load_fortigate(source)).evaluate(ip, "tcp", 23).status == ExposureStatus.INTERNAL
    with source.open("a", encoding="utf-8") as stream:
        stream.write("config firewall central-dnat-map\nend\n")
    result = FortiGatePolicy(load_fortigate(source)).evaluate(ip, "tcp", 23)
    assert result.status == ExposureStatus.POSSIBLE and any("Central" in reason for reason in result.reasons)


def test_firewall_risk_changes_priority_and_exports_minimum_evidence(tmp_path, capsys):
    ip = ip_address("192.0.2.20")
    inventory = Inventory(Path("synthetic.json"), (HostEvidence(ip, services=(
        ServiceEvidence(8080, "open"), ServiceEvidence(8443, "open"), ServiceEvidence(22, "open"),
    )),))
    config = FortiGatePolicy(load_fortigate(FIXTURES / "fortigate-office.conf"))
    findings, firewall = apply_firewall(config, inventory, [
        ReportFinding(ip, port, "tcp", "example.finding", "Example finding", Severity.HIGH, (), "Review",
                      review_reason="Verify build") for port in (8080, 8443, 22)
    ])
    assert [item.severity for item in findings] == [Severity.CRITICAL, Severity.HIGH, Severity.HIGH]
    assert [item.firewall_priority for item in findings] == ["Elevated", "Review", "Lower"]
    assert findings[0].original_severity == "High" and findings[0].review_reason == "Verify build"
    assert {item["rule_id"] for item in firewall["findings"]} == {
        "firewall.wan-admin-access", "firewall.disabled-risky-policy", "firewall.vip-risky-host",
    }
    files = write_reports(inventory, findings, output_dir=tmp_path, firewall=firewall)
    payload = json.loads(files.json.read_text(encoding="utf-8"))
    assert payload["firewall_exposure"]["endpoints"][1]["vip_names"] == ["Camera forward"]
    assert "fortigate-office.conf" not in files.json.read_text(encoding="utf-8")
    with files.csv.open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert rows[0]["original_severity"] == "High" and "30" in rows[0]["firewall_policy_ids"]
    assert any(row["severity"] == "Info" and row["rule_id"] == "firewall.disabled-risky-policy" for row in rows)
    assert "Firewall exposure" in files.html.read_text(encoding="utf-8")
    print_summary(files, findings, exposure=Exposure.INTERNAL, firewall=firewall)
    summary = capsys.readouterr().out
    assert "Firewall exposure" in summary and "Internet-exposed" in summary


def test_any_service_policy_and_wan_admin_rules():
    model = FortiGatePolicy(load_fortigate(FIXTURES / "fortigate-any.conf"))
    _, firewall = apply_firewall(model, Inventory(Path("synthetic.json"), ()), ())
    assert {item["rule_id"] for item in firewall["findings"]} == {
        "firewall.wan-any-service", "firewall.wan-admin-access",
    }


def test_vip_risk_does_not_require_the_forwarded_port_in_the_inventory():
    ip = ip_address("192.0.2.20")
    inventory = Inventory(Path("synthetic.json"), (HostEvidence(ip, services=(ServiceEvidence(22, "open"),)),))
    model = FortiGatePolicy(load_fortigate(FIXTURES / "fortigate-office.conf"))
    _, firewall = apply_firewall(model, inventory, (
        ReportFinding(ip, 22, "tcp", "example", "Example", Severity.HIGH, (), "Review"),
    ))
    issue = next(entry for entry in firewall["findings"] if entry["rule_id"] == "firewall.vip-risky-host")
    assert issue["vip_name"] == "Camera forward" and issue["severity"] == Severity.MEDIUM
    assert "Verify whether an enabled policy" in issue["evidence"][1]


def test_cli_toml_dashboard_and_escaping(tmp_path, capsys):
    backup = tmp_path / "private-config-filename.conf"
    fixture = (FIXTURES / "fortigate-office.conf").read_text(encoding="utf-8")
    backup.write_text(fixture.replace("Camera forward", "<script>fake-vip</script>").replace(
        "set role wan", "set role wan\n        set password ENC DO-NOT-RETAIN"
    ), encoding="utf-8")
    settings = tmp_path / "settings.toml"
    settings.write_text(f'fortigate = "{backup.as_posix()}"\nwan_interfaces = ["lan"]\n', encoding="utf-8")
    args = ["analyze", str(FIXTURES / "fortigate-office-inventory.json"), "--config", str(settings),
            "--no-advisories", "--output", str(tmp_path / "reports"), "--json-stdout"]
    assert main([*args, "--wan-interfaces", "wan1"]) == 0
    captured = capsys.readouterr()
    doc = json.loads(captured.out)
    assert doc["firewall_exposure"]["wan_interfaces"] == ["wan1"]
    assert any(endpoint["observed_states"] == ["closed"] for endpoint in doc["firewall_exposure"]["endpoints"])
    critical = next(item for item in doc["findings"] if item["rule_id"] == "http.admin-over-http")
    assert critical["severity"] == "Critical" and critical["original_severity"] == "High"
    paths = {kind: Path(path) for kind, path in doc["reports"].items()}
    with create_app(paths["json"].parent).test_client() as client:
        page = client.get(f'/reports/{paths["json"].name}')
        assert page.status_code == 200 and "Firewall exposure" in page.text
        assert "&lt;script&gt;fake-vip&lt;/script&gt;" in page.text and "<script>fake-vip</script>" not in page.text
        detail = client.get(f'/reports/{paths["json"].name}/findings/0')
        assert "Internet-exposed" in detail.text and "Original severity High" in detail.text
    for output in (captured.out, captured.err, *(path.read_text(encoding="utf-8-sig") for path in paths.values())):
        assert "DO-NOT-RETAIN" not in output and backup.name not in output
