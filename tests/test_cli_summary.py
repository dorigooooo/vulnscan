import csv
import json
from ipaddress import ip_address
from pathlib import Path
from unittest.mock import Mock

import pytest

from vulnscan import advisories, cli
from vulnscan import report_terminal as report
from vulnscan.report import ReportFiles, ReportFinding, print_summary
from vulnscan.services import Exposure, Severity


def test_default_summary_is_compact_and_json_stdout_keeps_every_finding(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(report, "_terminal_width", lambda: 140)
    inventory = tmp_path / "inventory.json"
    inventory.write_text(json.dumps({"hosts": [
        {"ip": f"192.0.2.{number}", "services": [
            {"port": 23, "state": "open", "name": "telnet", "product": "[bold]Example\x1b[31m"},
        ]}
        for number in range(101, 113)
    ]}), encoding="utf-8")
    args = [str(inventory), "--output", str(tmp_path / "reports"), "--no-advisories", "--no-browser"]
    assert cli.main(args) == 0
    summary = capsys.readouterr().out
    assert "Assessment summary (internal exposure)" in summary
    assert "Confirmed" in summary and "Review" in summary
    assert any(line.replace("|", " ").split() == ["High", "12", "0"] for line in summary.splitlines()), summary
    assert "Top findings" in summary and "Rule / CVE" in summary and "Product" in summary, summary
    assert "service.telnet" in summary and "[bold]Example" in summary and "\x1b" not in summary, summary
    assert "192.0.2.110" in summary and "192.0.2.111" not in summary, summary
    assert "Showing 10 of 12 rows" in summary
    assert ".html" in summary and ".json" not in summary and ".csv" not in summary
    assert '"findings":' not in summary and "Disable Telnet" not in summary

    assert cli.main([*args, "--json-stdout"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert set(document) == {"exposure", "findings", "reports"}
    assert len(document["findings"]) == 12
    assert "Disable Telnet" in document["findings"][0]["remediation"]
    assert all(Path(path).is_file() for path in document["reports"].values())

    monkeypatch.setattr(report, "_terminal_width", lambda: 80)
    assert cli.main(args) == 0
    narrow_table = capsys.readouterr().out.split("Top findings", 1)[1].split("Reports", 1)[0]
    assert "Confirmed" in narrow_table and "192.0.2.101" in narrow_table, narrow_table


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
    monkeypatch.setattr(advisories, "NvdClient", blocked)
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


@pytest.mark.parametrize("width", [80, 140])
def test_terminal_fills_width_and_keeps_rule_ids_on_one_line(tmp_path, capsys, width):
    files = ReportFiles(*(tmp_path / f"report.{extension}" for extension in ("json", "csv", "html")))
    longest_product = "Example product with an excessively descriptive release name " * 3
    cve_id = "CVE-2099-1234567890123456789"
    os_rule = "advisory.os-identity-review"
    findings = [
        ReportFinding(ip_address("255.255.255.255"), 65535, "tcp", cve_id, cve_id, Severity.HIGH,
                      (), "Verify build", product=longest_product),
        ReportFinding(ip_address("2001:db8:1234:5678:9abc:def0:1234:5678"), None, None, os_rule,
                      "OS review", Severity.INFO, (), "Verify build", review_reason="OS CPE"),
    ]
    print_summary(files, findings, exposure=Exposure.INTERNAL, width=width)
    table = capsys.readouterr().out.split("Top findings\n", 1)[1].split("Reports\n", 1)[0]
    lines = table.splitlines()
    assert max(map(len, lines)) == width, table
    assert any(cve_id in line and "Confirmed" in line for line in lines), table
    assert any("255.255.255.255" in line and "tcp/65535" in line for line in lines), table
    assert any("OS identity" in line and "Review" in line for line in lines), table
    assert os_rule not in table and "Needs review" not in table, table
    assert longest_product.rstrip() not in table and "Example" in table, table


def test_terminal_rolls_up_cves_and_identity_reviews_before_selecting_top_rows(tmp_path, capsys):
    files = ReportFiles(*(tmp_path / f"report.{extension}" for extension in ("json", "csv", "html")))
    asset = ip_address("192.0.2.244")
    other = ip_address("198.51.100.244")
    cve_group = [
        ReportFinding(
            asset, 53, "udp", f"CVE-2099-{number}", "Example advisory",
            Severity.HIGH if number == 1000 else Severity.MEDIUM, (), "Verify build",
            review_reason=None if number == 1000 else "Check applicability",
            cpe_name="cpe:2.3:a:example:dnsmasq:2.83:*:*:*:*:*:*:*", product="dnsmasq", version="2.83",
        )
        for number in range(1000, 1006)
    ]
    identity_rule = "advisory.identity-review"
    identity_group = [
        ReportFinding(asset, port, "tcp", identity_rule, "Identity review", None, (), "Verify product",
                      review_reason="Missing version", product="nginx" if port != 631 else "NGINX")
        for port in (443, 631, 80, 443)
    ]
    separate_rows = [
        ReportFinding(asset, 53, "udp", "CVE-2099-1100", "Another version", Severity.LOW, (), "Verify build",
                      product="dnsmasq", version="2.84"),
        ReportFinding(other, 80, "tcp", identity_rule, "Identity review", None, (), "Verify product",
                      review_reason="Missing version", product="nginx"),
        ReportFinding(asset, 8080, "tcp", identity_rule, "Unidentified service", None, (), "Verify product",
                      review_reason="Unknown product"),
    ]
    print_summary(files, [*cve_group, *identity_group, *separate_rows], exposure=Exposure.INTERNAL, width=100)
    summary = capsys.readouterr().out
    table = summary.split("Top findings\n", 1)[1].split("Reports\n", 1)[0]
    lines = table.splitlines()
    cve_lines = [line for line in lines if "6 CVEs (1 confirmed)" in line]
    assert len(cve_lines) == 1 and all(value in cve_lines[0] for value in ("dnsmasq 2.83", "High", "Confirmed", "udp/53")), table
    assert all(item.rule_id not in table for item in cve_group), table
    nginx_lines = [line for line in lines if "tcp/80 +2" in line]
    assert len(nginx_lines) == 1 and all(value in nginx_lines[0] for value in (str(asset), "nginx", "Identity review", "Review")), table
    assert "dnsmasq 2.84" in table and "CVE-2099-1100" in table, table
    assert any(str(other) in line and "Identity review" in line for line in lines), table
    assert any("tcp/8080" in line and "Identity review" in line for line in lines), table
    assert "Showing 10" not in summary, table


@pytest.mark.parametrize("width", [24, 40, 55, 69, 70, 80, 100, 140])
def test_real_world_grouped_rows_prioritize_products_across_widths(tmp_path, monkeypatch, capsys, width):
    monkeypatch.setenv("COLUMNS", "34")
    monkeypatch.setenv("TERM", "dumb")
    monkeypatch.setenv("FORCE_COLOR", "3")
    files = ReportFiles(*(tmp_path / f"report.{extension}" for extension in ("json", "csv", "html")))
    findings = [
        ReportFinding(
            ip_address("10.0.0.1"), 53, "tcp", f"CVE-2099-{number}", "Example advisory",
            Severity.HIGH if number == 1000 else Severity.MEDIUM, (), "Verify build",
            review_reason=None if number == 1003 else "Check applicability",
            product="dnsmasq", version="2.83",
        )
        for number in range(1000, 1006)
    ]
    findings.extend(
        ReportFinding(ip_address("10.0.0.244"), port, "tcp", "advisory.identity-review", "Identity review",
                      None, (), "Verify product", review_reason="Missing version", product="nginx")
        for port in (80, 443, 631)
    )
    findings.append(ReportFinding(
        ip_address("10.0.0.244"), 443, "tcp", "http.missing-hsts", "HSTS missing",
        Severity.LOW, (), "Set HSTS", product="nginx",
    ))
    print_summary(files, findings, exposure=Exposure.INTERNAL, width=width)
    table = capsys.readouterr().out.split("Top findings\n", 1)[1].split("Reports\n", 1)[0]
    lines = table.splitlines()
    assert max(map(len, lines)) == width and "\x1b" not in table, table
    for value in ("dnsmasq 2.83", "10.0.0.1", "tcp/53", "6 CVEs", "Confirmed", "http.missing-hsts",
                  "10.0.0.244", "tcp/80 +2", "nginx", "Identity review", "Review"):
        assert any(value in line for line in lines), table
    if width == 70:
        assert any(all(value in line for value in ("10.0.0.1", "tcp/53", "dnsmasq 2.83", "6 CVEs", "High", "Confirmed"))
                   for line in lines), table
        assert any("10.0.0.244" in line and "http.missing-hsts" in line for line in lines), table
        assert any(all(value in line for value in ("10.0.0.244", "tcp/80 +2", "nginx", "Identity review", "Unrated", "Review"))
                   for line in lines), table
    assert "advisory.identity-review" not in table, table
