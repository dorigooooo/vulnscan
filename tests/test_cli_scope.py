import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from vulnscan import advisories, cli


@pytest.fixture
def inventory_path(tmp_path):
    addresses = ("192.0.2.1", "192.0.2.10", "192.0.2.11", "192.0.2.12", "198.51.100.10", "2001:db8::1")
    hosts = [
        {"ip": address, "services": [{"port": 23, "state": "open", "name": "telnet"}]}
        for address in addresses
    ]
    hosts[0]["services"].append({
        "port": 443, "state": "open", "cpes": ["cpe:2.3:a:apache:http_server:2.4.59:*:*:*:*:*:*:*"],
    })
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps({"hosts": hosts}), encoding="utf-8")
    return path


def _reported_hosts(capsys):
    paths = json.loads(capsys.readouterr().out)["reports"]
    document = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
    return {host["ip"] for host in document["hosts"]}


def test_scope_combines_inline_and_file_targets_before_exclusions(tmp_path, inventory_path, monkeypatch, capsys):
    target_file = tmp_path / "targets.txt"
    target_file.write_text("# Additional scope\n192.0.2.12\n2001:db8::1\n", encoding="utf-8")
    blocked = Mock(side_effect=AssertionError("Excluded or out-of-scope CPE must not be queried"))
    monkeypatch.setattr(advisories, "NvdClient", blocked)
    assert cli.main([
        str(inventory_path), "--scope", "192.0.2.0/28", "--scope", "198.51.100.10",
        "--targets-file", str(target_file), "--exclude", "192.0.2.1", "--exclude", "192.0.2.11-192.0.2.12",
        "--output", str(tmp_path / "reports"), "--json-stdout",
    ]) == 0
    assert _reported_hosts(capsys) == {"192.0.2.10", "198.51.100.10", "2001:db8::1"}
    blocked.assert_not_called()


def test_exclude_by_itself_filters_the_imported_hosts(tmp_path, inventory_path, capsys):
    assert cli.main([
        str(inventory_path), "--exclude", "192.0.2.0/24", "--no-advisories", "--output", str(tmp_path / "reports"),
        "--json-stdout",
    ]) == 0
    assert _reported_hosts(capsys) == {"198.51.100.10", "2001:db8::1"}


def test_force_overrides_the_size_limit_without_expanding_ipv6(tmp_path, inventory_path, capsys):
    command = [str(inventory_path), "--scope", "2001:db8::/64", "--output", str(tmp_path / "reports"), "--json-stdout"]
    with pytest.raises(SystemExit) as error:
        cli.main(command)
    assert error.value.code == 2
    assert "--force" in capsys.readouterr().err
    assert cli.main([*command, "--force"]) == 0
    assert _reported_hosts(capsys) == {"2001:db8::1"}


@pytest.mark.parametrize("option", ["--scope", "--exclude"])
def test_invalid_scope_values_are_usage_errors(inventory_path, option, capsys):
    with pytest.raises(SystemExit) as error:
        cli.main([str(inventory_path), option, "invalid-address"])
    assert error.value.code == 2
    assert "Invalid IP address" in capsys.readouterr().err


def test_quick_help_lists_five_commands_and_keeps_advanced_options_separate(capsys):
    assert cli.main(["--help"]) == 0
    quick = capsys.readouterr().out
    assert len([line for line in quick.splitlines() if line.startswith("  vulnscan ")]) == 5
    assert not any(flag in quick for flag in ("--metrics", "--wan-interfaces", "--force"))
    assert not any(command in quick for command in ("  vulnscan plan ", "  vulnscan open ", "  vulnscan analyze "))
    assert cli.main(["--help-all"]) == 0
    text = capsys.readouterr().out
    options, examples = text.split("Examples:", 1)
    for option in ("--help", "--diff", "--scope", "--targets-file", "--exclude", "--force",
                   "--exposure", "--output", "--no-advisories", "--json-stdout"):
        assert option in options and option in examples
    assert "--wan-interfaces" in options and "--allow-remote" in text


def test_documented_xml_to_report_and_diff_workflow(tmp_path, capsys):
    output = tmp_path / "reports"
    report_paths = []
    for state in ("open", "closed"):
        scan = tmp_path / f"{state}.xml"
        scan.write_text(f"""<nmaprun>
          <host><address addr="192.0.2.1" addrtype="ipv4"/></host>
          <host><address addr="192.0.2.10" addrtype="ipv4"/><ports>
            <port protocol="tcp" portid="23"><state state="{state}"/>
              <service name="telnet" method="probed" conf="10"/>
            </port></ports></host>
        </nmaprun>""", encoding="utf-8")
        assert cli.main([
            str(scan), "--scope", "192.0.2.0/24", "--exclude", "192.0.2.1", "--output", str(output), "--json-stdout",
            "--vantage", "Synthetic lab VLAN",
        ]) == 0
        files = json.loads(capsys.readouterr().out)["reports"]
        assert "Vulnerability assessment" in Path(files["html"]).read_text(encoding="utf-8")
        report_paths.append(files["json"])
    assert cli.main(["--diff", *report_paths]) == 0
    diff = json.loads(capsys.readouterr().out)
    assert [item["port"] for item in diff["closed_ports"]] == [23]
    assert [item["rule_id"] for item in diff["fixed_findings"]] == ["service.telnet"]
