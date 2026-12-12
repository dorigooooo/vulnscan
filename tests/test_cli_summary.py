import csv
import json
import re
from pathlib import Path
from unittest.mock import Mock

from vulnscan import cli


def test_default_summary_is_compact_and_json_stdout_keeps_every_finding(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("COLUMNS", "140")
    monkeypatch.setenv("NO_COLOR", "1")
    inventory = tmp_path / "inventory.json"
    inventory.write_text(json.dumps({"hosts": [
        {"ip": f"192.0.2.{number}", "services": [
            {"port": 23, "state": "open", "name": "telnet", "product": "[bold]Example\x1b[31m"},
        ]}
        for number in range(101, 113)
    ]}), encoding="utf-8")
    args = [str(inventory), "--output", str(tmp_path / "reports"), "--no-advisories"]
    assert cli.main(args) == 0
    summary = capsys.readouterr().out
    assert "Assessment summary (internal exposure)" in summary
    assert "Confirmed" in summary and "Needs review" in summary
    assert re.search(r"High\s+12\s+0", summary)
    assert "Top findings" in summary and "Rule / CVE" in summary and "Product" in summary
    assert "service.telnet" in summary and "[bold]Example" in summary and "\x1b" not in summary
    assert "192.0.2.110" in summary and "192.0.2.111" not in summary
    assert "Showing 10 of 12 findings" in summary
    assert all(f".{extension}" in summary for extension in ("json", "csv", "html"))
    assert '"findings":' not in summary and "Disable Telnet" not in summary

    assert cli.main([*args, "--json-stdout"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert set(document) == {"exposure", "findings", "reports"}
    assert len(document["findings"]) == 12
    assert "Disable Telnet" in document["findings"][0]["remediation"]
    assert all(Path(path).is_file() for path in document["reports"].values())

    monkeypatch.setenv("COLUMNS", "80")
    assert cli.main(args) == 0
    narrow_table = capsys.readouterr().out.split("Top findings", 1)[1].split("Reports", 1)[0]
    assert "Confirmed" in narrow_table and "192.0.2.101" in narrow_table


def test_os_cpes_are_one_host_wide_info_review_per_host(tmp_path, monkeypatch, capsys):
    windows_uri = "cpe:/o:microsoft:windows"
    windows_formatted = "cpe:2.3:o:microsoft:windows:*:*:*:*:*:*:*:*"
    other_app = "cpe:/a:example:unversioned_application"
    xml_hosts = []
    for ip, ports in (
        ("192.0.2.40", [(135, "open", windows_uri), (139, "open", windows_uri)]),
        ("192.0.2.40", [(445, "open", windows_formatted), (3389, "closed", windows_uri), (8443, "open", other_app)]),
        ("198.51.100.11", [(135, "open", windows_uri)]),
    ):
        services = "".join(
            f'<port protocol="tcp" portid="{port}"><state state="{state}"/>'
            f'<service name="msrpc" method="probed" conf="10"><cpe>{cpe}</cpe></service></port>'
            for port, state, cpe in ports
        )
        xml_hosts.append(f'<host><address addr="{ip}" addrtype="ipv4"/><ports>{services}</ports></host>')
    inventory = tmp_path / "inventory.xml"
    inventory.write_text(f"<nmaprun>{''.join(xml_hosts)}</nmaprun>", encoding="utf-8")
    blocked = Mock(side_effect=AssertionError("OS-only and unversioned CPEs must not call NVD"))
    monkeypatch.setattr(cli, "NvdClient", blocked)
    assert cli.main([str(inventory), "--output", str(tmp_path / "reports"), "--json-stdout"]) == 0
    result = json.loads(capsys.readouterr().out)
    os_findings = [item for item in result["findings"] if item["rule_id"] == "advisory.os-identity-review"]
    assert {item["ip"] for item in os_findings} == {"192.0.2.40", "198.51.100.11"}
    assert len(os_findings) == 2
    assert all(item["severity"] == "Info" and item["status"] == "Needs review" for item in os_findings)
    assert all(item["port"] is None and item["protocol"] is None for item in os_findings)
    first = next(item for item in os_findings if item["ip"] == "192.0.2.40")
    assert "Observed endpoints: tcp/135, tcp/139, tcp/445" in first["evidence"]
    assert sum(windows_uri in value for value in first["evidence"]) == 1
    app, = [item for item in result["findings"] if item["rule_id"] == "advisory.identity-review"]
    assert (app["port"], app["severity"]) == (8443, "Unrated")
    blocked.assert_not_called()
    with Path(result["reports"]["csv"]).open(encoding="utf-8-sig", newline="") as stream:
        host_rows = [item for item in csv.DictReader(stream) if item["rule_id"] == "advisory.os-identity-review"]
    assert len(host_rows) == 2 and all(not item["port"] and not item["protocol"] for item in host_rows)
    assert "Host-wide" in Path(result["reports"]["html"]).read_text(encoding="utf-8")
