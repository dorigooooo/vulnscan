import json
from dataclasses import replace
from datetime import UTC, datetime
from ipaddress import ip_address
from unittest.mock import Mock

import pytest

from vulnscan import analysis, cli
from vulnscan.diff import DiffError, compare_reports
from vulnscan.inventory import HostEvidence, Inventory, ServiceEvidence
from vulnscan.report import ReportFinding, write_reports
from vulnscan.services import Exposure, Severity, configuration_findings
from vulnscan.tls_check import tls_findings

ASSET = ip_address("192.0.2.20")
OTHER_ASSET = ip_address("192.0.2.21")
NEW_ASSET = ip_address("192.0.2.22")
OLD_DATE = datetime(2026, 6, 1, tzinfo=UTC)
NEW_DATE = datetime(2026, 7, 1, tzinfo=UTC)


def report_path(tmp_path, date, hosts, findings=(), exposure=Exposure.INTERNAL, advisories=True):
    inventory = Inventory(tmp_path / "assets.json", tuple(hosts))
    return write_reports(inventory, findings, output_dir=tmp_path, generated_at=date,
                         exposure=exposure, advisory_lookup_enabled=advisories).json


def rule(port, rule_id="service.telnet", *, reason=None, severity=Severity.HIGH, kev_status=None):
    return ReportFinding(ASSET, port, "tcp", rule_id, "Test finding", severity, ("Fixture evidence",),
                         "Apply remediation", review_reason=reason, kev_status=kev_status)


def test_explicit_transitions_and_coverage_remain_separate(tmp_path):
    before = HostEvidence(ASSET, services=(
        ServiceEvidence(23, "open"), ServiceEvidence(80, "closed"), ServiceEvidence(443, "open"),
        ServiceEvidence(444, "open"), ServiceEvidence(445, "open"),
    ))
    after = HostEvidence(ASSET, services=(
        ServiceEvidence(23, "closed"), ServiceEvidence(80, "open"), ServiceEvidence(443, "filtered"),
        ServiceEvidence(445, "closed"), ServiceEvidence(445, "open"), ServiceEvidence(3389, "open"),
    ))
    old = report_path(tmp_path, OLD_DATE, [before, HostEvidence(OTHER_ASSET)],
                      [rule(23), rule(443), rule(444), rule(445)])
    new = report_path(tmp_path, NEW_DATE, [after, HostEvidence(NEW_ASSET)], [rule(80), rule(3389)])
    diff = compare_reports(old, new)
    assert [item["port"] for item in diff["closed_ports"]] == [23]
    assert [item["port"] for item in diff["new_ports"]] == [80]
    assert [item["port"] for item in diff["fixed_findings"]] == [23]
    assert [item["port"] for item in diff["new_findings"]] == [80]
    coverage = diff["coverage_changes"]
    assert coverage["hosts_added"] == [str(NEW_ASSET)]
    assert coverage["hosts_missing"] == [str(OTHER_ASSET)]
    assert {item["port"]: item["new_states"] for item in coverage["ports"]} == {
        443: ["filtered"], 444: [], 445: ["closed", "open"], 3389: ["open"],
    }
    assert {item["port"]: item["change"] for item in coverage["findings"]} == {
        443: "no_longer_reported", 444: "no_longer_reported", 445: "no_longer_reported", 3389: "newly_reported",
    }


def test_exposure_or_advisory_coverage_changes_do_not_claim_a_fix(tmp_path):
    before = HostEvidence(ASSET, services=(ServiceEvidence(23, "open"),))
    after = HostEvidence(ASSET, services=(ServiceEvidence(23, "closed"),))
    old = report_path(tmp_path, OLD_DATE, [before], [rule(23)])
    new = report_path(tmp_path, NEW_DATE, [after], exposure=Exposure.EXTERNAL, advisories=False)
    diff = compare_reports(old, new)
    assert not diff["closed_ports"] and not diff["fixed_findings"]
    assert len(diff["coverage_changes"]["notes"]) == 2
    assert diff["coverage_changes"]["ports"][0]["new_states"] == ["closed"]
    assert diff["coverage_changes"]["findings"][0]["change"] == "no_longer_reported"


def test_cve_disappearance_and_pending_review_are_unverified(tmp_path):
    cve = "CVE-2099-1000"
    before = HostEvidence(ASSET, services=(ServiceEvidence(443, "open"), ServiceEvidence(444, "open")))
    after = HostEvidence(ASSET, services=(ServiceEvidence(443, "open"), ServiceEvidence(444, "closed")))
    old = report_path(tmp_path, OLD_DATE, [before], [rule(443, cve), rule(444, cve, reason="Conditional applicability")])
    new = report_path(tmp_path, NEW_DATE, [after])
    diff = compare_reports(old, new)
    assert not diff["fixed_findings"]
    assert [item["port"] for item in diff["closed_ports"]] == [444]
    assert {item["port"] for item in diff["coverage_changes"]["findings"]} == {443, 444}


def test_existing_finding_can_change_status_and_severity_without_being_new(tmp_path):
    cve = "CVE-2099-1000"
    hosts = [HostEvidence(ASSET, services=(ServiceEvidence(443, "open"),))]
    old = report_path(tmp_path, OLD_DATE, hosts, [rule(443, cve, reason="Conditional applicability")])
    new = report_path(tmp_path, NEW_DATE, hosts, [rule(443, cve, severity=Severity.CRITICAL, kev_status="ACTIVELY EXPLOITED")])
    diff = compare_reports(old, new)
    change, = diff["changed_findings"]
    assert change["old"]["status"] == "Needs review"
    assert change["new"]["status"] == "Confirmed match"
    assert change["new"]["severity"] == "Critical"
    assert not diff["new_findings"] and not diff["fixed_findings"]


@pytest.mark.parametrize(("new_tls", "expected_fixes"), [
    ({"server_name": "api.example", "protocols": ["TLS 1.2"], "rejected_protocols": ["TLSv1"],
      "expires_at": "2027-01-01T00:00:00Z", "self_signed": False},
     {"tls.protocol.tls10", "tls.certificate.expired", "tls.certificate.self-signed"}),
    ({"server_name": "api.example", "protocols": ["TLS 1.2"]}, set()),
    ({"server_name": "other.example", "expires_at": "2027-01-01T00:00:00Z", "self_signed": False}, set()),
])
def test_open_endpoint_tls_resolution_requires_positive_comparable_evidence(tmp_path, new_tls, expected_fixes):
    before = HostEvidence(ASSET, services=(ServiceEvidence(443, "open", tls={
        "server_name": "api.example", "protocols": ["TLSv1"], "expires_at": "2026-05-01T00:00:00Z", "self_signed": True,
    }),))
    after = HostEvidence(ASSET, services=(ServiceEvidence(443, "open", tls=new_tls),))
    old = report_path(tmp_path, OLD_DATE, [before], map(ReportFinding.from_configuration, tls_findings(before, as_of=OLD_DATE)))
    new = report_path(tmp_path, NEW_DATE, [after], map(ReportFinding.from_configuration, tls_findings(after, as_of=NEW_DATE)))
    diff = compare_reports(old, new)
    assert not diff["closed_ports"]
    assert {item["rule_id"] for item in diff["fixed_findings"]} == expected_fixes
    assert len(diff["coverage_changes"]["findings"]) == 3 - len(expected_fixes)


@pytest.mark.parametrize(("url", "complete", "expected_fix"), [
    ("http://app.example/dashboard", True, True),
    ("http://app.example/about", True, False),
    ("http://app.example/dashboard", False, False),
])
def test_http_header_fix_requires_complete_evidence_for_same_url(tmp_path, url, complete, expected_fix):
    before = HostEvidence(ASSET, services=(ServiceEvidence(80, "open", http={
        "url": "http://app.example/dashboard", "method": "GET", "headers_complete": True, "headers": {},
    }),))
    after = HostEvidence(ASSET, services=(ServiceEvidence(80, "open", http={
        "url": url, "method": "GET", "headers_complete": complete,
        "headers": {"X-Content-Type-Options": "nosniff"},
    }),))
    old = report_path(tmp_path, OLD_DATE, [before], map(ReportFinding.from_configuration, configuration_findings(before)))
    new = report_path(tmp_path, NEW_DATE, [after], map(ReportFinding.from_configuration, configuration_findings(after)))
    result = compare_reports(old, new)
    if expected_fix:
        assert [item["rule_id"] for item in result["fixed_findings"]] == ["http.missing-nosniff"]
    else:
        assert not result["fixed_findings"]
        assert result["coverage_changes"]["findings"][0]["rule_id"] == "http.missing-nosniff"


def test_diff_cli_is_offline_and_handles_invalid_arguments(tmp_path, monkeypatch, capsys):
    old = report_path(tmp_path, OLD_DATE, [HostEvidence(ASSET, services=(ServiceEvidence(25, "closed"),))])
    new = report_path(tmp_path, NEW_DATE, [HostEvidence(ASSET, services=(ServiceEvidence(25, "open"),))])
    blocked = Mock(side_effect=AssertionError("Diff must only use the saved reports"))
    for name in ("assess_advisories", "load_inventory", "write_reports"):
        monkeypatch.setattr(analysis, name, blocked)
    assert cli.main(["--diff", str(old), str(new)]) == 0
    assert json.loads(capsys.readouterr().out)["new_ports"][0]["port"] == 25
    with pytest.raises(SystemExit) as error:
        cli.main(["--diff", str(old), str(new), "--exposure", "external"])
    assert error.value.code == 2
    assert "cannot be combined" in capsys.readouterr().err
    with pytest.raises(DiffError, match="predates"):
        compare_reports(new, old)
    old.write_text('{"schema_version": 99}', encoding="utf-8")
    with pytest.raises(SystemExit) as error:
        cli.main(["--diff", str(old), str(new)])
    assert error.value.code == 2
    assert "schema_version 1" in capsys.readouterr().err
    blocked.assert_not_called()


def test_host_wide_os_review_is_stable_across_port_changes(tmp_path):
    review = ReportFinding(ASSET, None, None, "advisory.os-identity-review", "OS identity review", Severity.INFO,
                           ("Observed endpoints: tcp/135",), "Verify OS version", review_reason="OS-level CPE")
    before = HostEvidence(ASSET, services=(ServiceEvidence(135, "open"), ServiceEvidence(445, "closed")))
    after = HostEvidence(ASSET, services=(ServiceEvidence(135, "closed"), ServiceEvidence(445, "open")))
    old = report_path(tmp_path, OLD_DATE, [before], [review, rule(135)])
    updated = replace(review, evidence=("Observed endpoints: tcp/445",))
    new = report_path(tmp_path, NEW_DATE, [after], [updated])
    changes = compare_reports(old, new)
    assert [item["port"] for item in changes["closed_ports"]] == [135]
    assert [item["port"] for item in changes["new_ports"]] == [445]
    assert [item["rule_id"] for item in changes["fixed_findings"]] == ["service.telnet"]
    assert not changes["new_findings"] and not changes["changed_findings"]
    assert not changes["coverage_changes"]["findings"]
