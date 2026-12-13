import csv
import json
from datetime import UTC, datetime
from html.parser import HTMLParser
from io import BytesIO
from ipaddress import ip_address
from pathlib import Path
from unittest.mock import Mock
from urllib.error import URLError

import pytest

from vulnscan import advisories, cli, kev, vulndb
from vulnscan.inventory import HostEvidence, Inventory, load_inventory
from vulnscan.report import ReportFinding, write_reports
from vulnscan.services import Severity

ASSET = ip_address("192.0.2.20")
CPE = "cpe:2.3:a:apache:http_server:2.4.59:*:*:*:*:*:*:*"
TEST_CVE = "CVE-2099-1942"


class ReportParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []
        self.text = []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)

    def handle_data(self, data):
        self.text.append(data)


def test_html_escapes_banners_hostnames_products_headers_and_evidence(tmp_path):
    banner = ' <script>alert("banner")</script>\n'
    hostname = '<img src=x onerror="alert(1)">'
    header = '<script>alert("header")</script>'
    product = '<svg onload="alert(1)">'
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps({"hosts": [{"ip": str(ASSET), "hostnames": [hostname], "services": [{
        "port": 443, "state": "open", "product": product, "banner": banner, "http": {"headers": {"X-Test": header}},
    }]}]}), encoding="utf-8")
    finding = ReportFinding(ASSET, 443, "tcp", "fixture.rule", product, Severity.LOW, (banner,), header)
    result = write_reports(load_inventory(path), [finding], output_dir=tmp_path / "reports")
    html = result.html.read_text(encoding="utf-8")
    parser = ReportParser()
    parser.feed(html)
    parsed_text = "".join(parser.text)
    assert not {"script", "img", "svg", "iframe", "link"}.intersection(parser.tags)
    assert banner in parsed_text and "&lt;script&gt;" in html
    assert hostname in parsed_text and product in parsed_text
    assert 'alert(\\"header\\")' in parsed_text
    assert header in parsed_text
    data = json.loads(result.json.read_text(encoding="utf-8"))
    service = data["hosts"][0]["services"][0]
    assert service["banner"] == banner
    assert service["product"] == product
    assert service["http"]["headers"]["X-Test"] == header


@pytest.mark.parametrize("value", ['=1+2', '+1', '-1', '@SUM(1)', ' \t=1+2', '＝1+2', '=1+2";=1+2\nnext'])
def test_csv_escapes_formula_prefixes_and_writes_exactly_one_row(tmp_path, value):
    inventory = Inventory(tmp_path / "inventory.json", (HostEvidence(ASSET),))
    finding = ReportFinding(ASSET, 443, "tcp", "fixture.rule", value, Severity.INFO, (value,), value)
    files = write_reports(inventory, [finding], output_dir=tmp_path / "reports")
    with files.csv.open(encoding="utf-8-sig", newline="") as stream:
        row, = csv.DictReader(stream)
    assert row["title"] == row["evidence"] == row["remediation"] == "'" + value


def test_reports_rank_hosts_limit_top_risks_and_separate_review(tmp_path):
    low_asset = ip_address("192.0.2.10")
    hosts = (HostEvidence(low_asset), HostEvidence(ASSET))
    low_findings = [ReportFinding(low_asset, port, "tcp", f"low.{port}", f"Low finding {port}",
                                  Severity.LOW, ("Explicit evidence",), "Apply remediation")
                    for port in range(1, 13)]
    critical = ReportFinding(ASSET, 443, "tcp", TEST_CVE, TEST_CVE, Severity.CRITICAL,
                             ("Candidate CPE",), "Check the vendor advisory", review_reason="Conditional match",
                             kev_status=kev.ACTIVELY_EXPLOITED, cvss_score=7.5)
    output = tmp_path / "reports"
    timestamp = datetime(2026, 12, 12, 23, 30, tzinfo=UTC)
    paths = write_reports(Inventory(tmp_path / "s.json", hosts), [*low_findings, critical],
                          output_dir=output, generated_at=timestamp)
    stems = {item.stem for item in (paths.json, paths.csv, paths.html)}
    assert stems == {f"vulnscan-{timestamp.astimezone():%Y-%m-%d-%H%M}"}
    data = json.loads(paths.json.read_text(encoding="utf-8"))
    assert data["summary"]["by_severity"]["Critical"] == {"confirmed": 0, "review": 1}
    assert data["summary"]["confirmed_count"] == 12
    assert data["summary"]["kev_count"] == 1
    assert data["findings"][0]["cvss_score"] == 7.5
    html = paths.html.read_text(encoding="utf-8")
    top = html.split("<h3>Top 10 risks</h3>", 1)[1].split("<h3>Hosts ranked by risk</h3>", 1)[0]
    assert top.count("<tr>") == 11  # Header plus ten risk rows
    assert top.index(TEST_CVE) < top.index("Low finding 1")
    assert "Needs review" in top and "ACTIVELY EXPLOITED" in top
    assert 'href="#host-1">192.0.2.20' in html
    assert "Findings needing review" in html and "Conditional match" in html


def test_html_groups_cves_by_host_and_version_without_collapsing_data_exports(tmp_path):
    other = ip_address("198.51.100.20")
    inventory = Inventory(tmp_path / "assets.json", (HostEvidence(ASSET), HostEvidence(other)))

    def cve(number, *, ip=ASSET, version="2.4.59", port=443, review=None):
        cve_id = f"CVE-2099-{number}"
        return ReportFinding(
            ip, port, "tcp", cve_id, cve_id, Severity.CRITICAL, ("Recorded build",), "Verify installed build",
            review_reason=review, cpe_name=f"cpe:2.3:a:apache:http_server:{version}:*:*:*:*:*:*:*",
            product="Apache httpd", version=version,
        )

    group = [cve(number, port=443 if number % 2 else 8443, review="Conditional match" if number == 1010 else None)
             for number in range(1000, 1012)]
    files = write_reports(inventory, [
        *group, cve(1020, version="2.4.60"), cve(1021, ip=other),
        ReportFinding(other, 23, "tcp", "service.telnet", "Telnet listener", Severity.HIGH, ("Open port",), "Use SSH"),
    ], output_dir=tmp_path / "reports")
    document = json.loads(files.json.read_text(encoding="utf-8"))
    assert document["summary"]["by_severity"]["Critical"] == {"confirmed": 13, "review": 1}
    assert len(document["findings"]) == 15
    with files.csv.open(encoding="utf-8-sig", newline="") as stream:
        assert len(list(csv.DictReader(stream))) == 15
    html = files.html.read_text(encoding="utf-8")
    top = html.split("<h3>Top 10 risks</h3>", 1)[1].split("<h3>Hosts ranked by risk</h3>", 1)[0]
    assert top.count("Apache httpd 2.4.59 · 12 CVEs") == 1
    assert "11 confirmed · 1 need review" in top
    assert "192.0.2.20 · 2 endpoints" in top
    assert "Telnet listener" in top and "CVE-2099-1020" in top and "CVE-2099-1021" in top
    assert "CVE-2099-1000" not in top and "CVE-2099-1010" not in top
    assert html.count("<summary><strong>Apache httpd 2.4.59</strong> · 12 CVEs") == 1
    assert "CVE-2099-1010" in html and "Conditional match" in html


@pytest.mark.parametrize("kev_online", [True, False])
def test_cli_runs_local_nvd_and_kev_checks_with_mocked_network(tmp_path, monkeypatch, capsys, kev_online):
    monkeypatch.chdir(tmp_path)
    inventory = tmp_path / "assets.json"
    entries = [
        {"port": 23, "state": "open", "name": "telnet"},
        {"port": 443, "state": "open", "product": "Apache httpd", "version": "2.4.59",
         "cpes": [CPE, "cpe:/o:example:operating_system"],
         "tls": {"protocols": ["TLS 1.0"]}},
        {"port": 8443, "state": "open", "product": "Apache httpd", "version": "2.4.59"},
        {"port": 9000, "state": "open", "product": "Unknown product", "version": "2.4.59"},
    ]
    inventory.write_text(json.dumps({"hosts": [{"ip": str(ASSET), "services": entries}]}), encoding="utf-8")
    nvd_result = {"startIndex": 0, "totalResults": 1, "vulnerabilities": [{"cve": {
        "id": TEST_CVE,
        "metrics": {"cvssMetricV31": [{"source": "nvd@nist.gov", "cvssData": {"baseScore": 7.5}}]},
        "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": CPE}]}]}],
    }}]}
    nvd_open = Mock(side_effect=[BytesIO(json.dumps(nvd_result).encode())])
    monkeypatch.setattr(vulndb, "build_opener", lambda _handler: Mock(open=nvd_open))
    monkeypatch.setattr(advisories, "NvdClient", lambda: vulndb.NvdClient(tmp_path / "nvd.sqlite3"))
    kev_result = {"catalogVersion": "2099.01.01", "dateReleased": "2099-01-01T12:00:00Z", "count": 1,
                  "vulnerabilities": [{"cveID": TEST_CVE}]}
    cisa_open = Mock(side_effect=[BytesIO(json.dumps(kev_result).encode())] if kev_online else [URLError("offline")])
    monkeypatch.setattr(kev, "open_catalog", cisa_open)
    monkeypatch.setattr(advisories, "load_kev", lambda: kev.load_kev(tmp_path / "kev.sqlite3"))

    assert cli.main([str(inventory), "--exposure", "external", "--json-stdout"]) == 0
    out = capsys.readouterr()
    written = json.loads(out.out)["reports"]
    assert all(Path(path).parent == Path("reports") and Path(path).is_file() for path in written.values())
    report = json.loads(Path(written["json"]).read_text(encoding="utf-8"))
    assert {item["rule_id"] for item in report["findings"]} == {
        "service.telnet", "tls.protocol.tls10", TEST_CVE, "advisory.identity-review",
    }
    matches = [item for item in report["findings"] if item["rule_id"] == TEST_CVE]
    assert {item["status"] for item in matches} == {"Confirmed match", "Needs review"}
    assert all(item["cvss_score"] == 7.5 for item in matches)
    assert {item["severity"] for item in matches} == {"Critical" if kev_online else "High"}
    assert report["summary"]["kev_count"] == (2 if kev_online else 0)
    if not kev_online:
        assert "KEV cross-check unavailable" in out.err
        assert any("KEV cross-check unavailable" in warning for warning in report["warnings"])
    nvd_open.assert_called_once()
    cisa_open.assert_called_once()


def test_cli_configuration_only_mode_skips_advisory_sources(tmp_path, monkeypatch, capsys):
    inventory = tmp_path / "assets.json"
    inventory.write_text(json.dumps({"hosts": [{"ip": str(ASSET), "services": [
        {"port": 443, "state": "open", "cpes": [CPE], "tls": {"self_signed": True}},
    ]}]}), encoding="utf-8")
    blocked = Mock(side_effect=AssertionError("No advisory lookup expected"))
    monkeypatch.setattr(advisories, "NvdClient", blocked)
    monkeypatch.setattr(advisories, "load_kev", blocked)
    output = tmp_path / "separate-output"
    assert cli.main([str(inventory), "--no-advisories", "--output", str(output), "--json-stdout"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert {finding["rule_id"] for finding in result["findings"]} == {"tls.certificate.self-signed"}
    assert all(Path(path).parent == output for path in result["reports"].values())
    blocked.assert_not_called()
