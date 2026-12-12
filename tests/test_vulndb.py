import json
from email.message import Message
from io import BytesIO
from ipaddress import ip_address
from unittest.mock import Mock
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

import pytest

from vulnscan import vulndb
from vulnscan.inventory import HostEvidence, ServiceEvidence
from vulnscan.report import ReportFinding
from vulnscan.services import Exposure, Severity

CPE = "cpe:2.3:a:apache:http_server:2.4.59:*:*:*:*:*:*:*"
SERVICE = ServiceEvidence(443, "open", product="Apache httpd", version="2.4.59", cpes=(CPE,))


@pytest.fixture(autouse=True)
def mocked_nvd(monkeypatch):
    opener = Mock()
    opener.open.side_effect = AssertionError("No HTTP request was expected")
    monkeypatch.setattr(vulndb, "build_opener", lambda _handler: opener)
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    return opener.open


@pytest.fixture
def clock(monkeypatch):
    current = [1_800_000_000.0]
    monkeypatch.setattr(vulndb, "time", lambda: current[0])

    def advance(seconds):
        current[0] += seconds

    monkeypatch.setattr(vulndb, "sleep", advance)
    return advance


def advisory(cve_id="CVE-2099-1000", *, conditional=False):
    matches = [{"vulnerable": True, "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"}]
    if conditional:
        matches.append({"vulnerable": False, "criteria": "cpe:2.3:o:example:os:*:*:*:*:*:*:*:*"})
    return {"cve": {
        "id": cve_id,
        "descriptions": [{"lang": "en", "value": "Synthetic test advisory."}],
        "metrics": {"cvssMetricV31": [
            {"source": "example.com", "type": "Primary", "cvssData": {"baseScore": 4.1}},
            {"source": "nvd@nist.gov", "type": "Primary", "cvssData": {"baseScore": 8.1}},
        ]},
        "configurations": [{"nodes": [{"operator": "AND" if conditional else "OR", "cpeMatch": matches}]}],
    }}


def page(*records, start=0, total=None):
    content = {"startIndex": start, "totalResults": len(records) if total is None else total,
               "vulnerabilities": records}
    return BytesIO(json.dumps(content).encode())


@pytest.mark.parametrize(("field", "expected"), [
    ("versionEndExcluding", "Upgrade to 2.4.60 or later"),
    ("versionEndIncluding", "release later than 2.4.60"),
])
def test_remediation_respects_the_mocked_nvd_boundary(tmp_path, mocked_nvd, field, expected):
    record = advisory()
    match = record["cve"]["configurations"][0]["nodes"][0]["cpeMatch"][0]
    match[field] = "2.4.60"
    mocked_nvd.side_effect = [page(record)]
    result = vulndb.NvdClient(tmp_path / "cache.sqlite3").lookup(SERVICE)
    finding = ReportFinding.from_advisory(HostEvidence(ip_address("192.0.2.1")), SERVICE,
                                         result.advisories[0], Exposure.INTERNAL)
    assert expected in finding.remediation
    assert any("2.4.60" in item for item in finding.evidence)


def test_conflicting_nvd_boundaries_remain_generic(tmp_path, mocked_nvd):
    record = advisory()
    matches = record["cve"]["configurations"][0]["nodes"][0]["cpeMatch"]
    matches[0]["versionEndExcluding"] = "2.4.60"
    matches.append({**matches[0], "versionEndExcluding": "2.4.61"})
    mocked_nvd.side_effect = [page(record)]
    result = vulndb.NvdClient(tmp_path / "cache.sqlite3").lookup(SERVICE)
    assert result.advisories[0].affected_until is None


def http_error(status, retry_after=None):
    headers = Message()
    if retry_after is not None:
        headers["Retry-After"] = retry_after
    return HTTPError("https://example.invalid", status, "test error", headers, BytesIO())


def test_product_resolution_requires_consistent_evidence():
    assert vulndb.match_product(SERVICE) == vulndb.ProductMatch(CPE)
    from_uri = ServiceEvidence(8443, "open", cpes=("cpe:/a:apache:http_server:2.4.59",))
    assert vulndb.match_product(from_uri) == vulndb.ProductMatch(CPE)
    inferred = ServiceEvidence(443, "open", product="Apache HTTP Server", version="2.4.59")
    assert vulndb.match_product(inferred).cpe_name == CPE
    assert vulndb.match_product(inferred).review_reason is not None
    conflicting_label = ServiceEvidence(443, "open", product="Apache Tomcat", version="2.4.59", cpes=(CPE,))
    assert vulndb.match_product(conflicting_label).review_reason is not None
    deprecated = ServiceEvidence(443, "open", cpes=("cpe:/a:nginx:nginx:1.21.4",))
    assert vulndb.match_product(deprecated).cpe_name.startswith("cpe:2.3:a:f5:nginx:")
    assert vulndb.match_product(deprecated).review_reason is not None


@pytest.mark.parametrize("service", [
    ServiceEvidence(443, "open", product="Apache", version="2.4.59"),
    ServiceEvidence(443, "open", product="Apache httpd", version="2.4.59-deb12u1"),
    ServiceEvidence(443, "open", product="PostgreSQL", version="2.4.59", cpes=(CPE,)),
    ServiceEvidence(443, "open", product="Apache httpd", version="2.4.60", cpes=(CPE,)),
    ServiceEvidence(443, "open", identification_method="table", cpes=(CPE,)),
    ServiceEvidence(443, "open", cpes=(CPE, "cpe:/a:nginx:nginx:1.21.4")),
    ServiceEvidence(443, "open", cpes=("cpe:/a:apache:http_server",)),
])
def test_ambiguous_and_weak_identities_are_not_queried(service, tmp_path, mocked_nvd):
    result = vulndb.NvdClient(tmp_path / "cache.sqlite3").lookup(service)
    assert result.product.cpe_name is None
    assert result.product.review_reason
    assert not result.advisories
    mocked_nvd.assert_not_called()


@pytest.mark.parametrize(("score", "severity"), [
    (0, Severity.INFO), (0.1, Severity.LOW), (3.9, Severity.LOW), (4.0, Severity.MEDIUM),
    (6.9, Severity.MEDIUM), (7.0, Severity.HIGH), (8.9, Severity.HIGH),
    (9.0, Severity.CRITICAL), (10.0, Severity.CRITICAL),
])
def test_cvss_v31_severity_boundaries(score, severity):
    assert vulndb.cvss_severity(score) == severity


def test_pages_conditional_applicability_and_cache_survive_a_new_client(tmp_path, mocked_nvd, clock):
    mocked_nvd.side_effect = [
        page(advisory(), total=2),
        page(advisory("CVE-2099-1001", conditional=True), start=1, total=2),
    ]
    cache_path = tmp_path / "cache.sqlite3"
    matched = vulndb.NvdClient(cache_path).lookup(SERVICE)
    exact, conditional = matched.advisories
    assert (exact.cve_id, exact.cvss_score, exact.severity, exact.cvss_source) == (
        "CVE-2099-1000", 8.1, Severity.HIGH, "nvd@nist.gov",
    )
    assert not exact.needs_review
    assert conditional.needs_review
    assert vulndb.NvdClient(cache_path).lookup(SERVICE) == matched
    assert mocked_nvd.call_count == 2
    params = [parse_qs(urlsplit(call.args[0].full_url).query, keep_blank_values=True)
              for call in mocked_nvd.call_args_list]
    assert [p["startIndex"] for p in params] == [["0"], ["1"]]
    assert all(p["cpeName"] == [CPE] and "isVulnerable" in p for p in params)


def test_cache_expiry_and_negative_cache(tmp_path, mocked_nvd, clock):
    mocked_nvd.side_effect = [page(), page(advisory())]
    client = vulndb.NvdClient(tmp_path / "cache.sqlite3", cache_ttl=30)
    assert client.lookup(SERVICE).advisories == ()
    clock(29)
    assert client.lookup(SERVICE).advisories == ()
    assert mocked_nvd.call_count == 1
    clock(1)
    assert client.lookup(SERVICE).advisories
    assert mocked_nvd.call_count == 2


def test_inferred_identity_marks_cached_advisory_for_review(tmp_path, mocked_nvd):
    mocked_nvd.side_effect = [page(advisory())]
    client = vulndb.NvdClient(tmp_path / "cache.sqlite3")
    client.lookup(SERVICE)
    inferred = ServiceEvidence(443, "open", product="Apache httpd", version="2.4.59")
    match, = client.lookup(inferred).advisories
    assert match.needs_review
    assert "inferred" in match.review_reason
    assert mocked_nvd.call_count == 1


@pytest.mark.parametrize(("key", "spacing"), [("", 6.1), ("test-api-key", 0.61)])
def test_request_pacing_and_key_header_across_clients(key, spacing, monkeypatch, tmp_path, mocked_nvd, clock):
    monkeypatch.setenv("NVD_API_KEY", key)
    sent_at = []

    def send(request, *, timeout):
        assert request.get_header("Apikey") == (key or None)
        assert "apiKey" not in request.full_url
        assert timeout == 15.0
        sent_at.append(vulndb.time())
        return page()

    mocked_nvd.side_effect = send
    cache_path = tmp_path / "cache.sqlite3"
    vulndb.NvdClient(cache_path).lookup(SERVICE)
    other = ServiceEvidence(443, "open", cpes=("cpe:/a:apache:http_server:2.4.60",))
    vulndb.NvdClient(cache_path).lookup(other)
    assert sent_at[1] - sent_at[0] == pytest.approx(spacing, abs=1e-6)


def test_retries_403_429_503_with_backoff_and_retry_after(monkeypatch, tmp_path, mocked_nvd, clock):
    monkeypatch.setenv("NVD_API_KEY", "test-api-key")
    replies = iter([http_error(403), http_error(429, "10"), http_error(503), page()])
    sent_at = []

    def send(_request, **_kwargs):
        sent_at.append(vulndb.time())
        reply = next(replies)
        if isinstance(reply, HTTPError):
            raise reply
        return reply

    mocked_nvd.side_effect = send
    assert vulndb.NvdClient(tmp_path / "cache.sqlite3").lookup(SERVICE).advisories == ()
    assert [later - earlier for earlier, later in zip(sent_at, sent_at[1:])] == [1, 10, 4]


def test_partial_failure_resumes_without_returning_incomplete_results(tmp_path, mocked_nvd, clock):
    mocked_nvd.side_effect = [
        page(advisory(), total=2), http_error(503), page(advisory("CVE-2099-1001"), start=1, total=2),
    ]
    cache = tmp_path / "cache.sqlite3"
    client = vulndb.NvdClient(cache, max_retries=0)
    with pytest.raises(vulndb.NvdError, match="HTTP 503"):
        client.lookup(SERVICE)
    assert len(vulndb.NvdClient(cache).lookup(SERVICE).advisories) == 2
    assert mocked_nvd.call_count == 3


def test_expired_checkpoint_restarts_at_page_zero(tmp_path, mocked_nvd, clock):
    mocked_nvd.side_effect = [page(advisory(), total=2), http_error(503), page()]
    cache = tmp_path / "cache.sqlite3"
    with pytest.raises(vulndb.NvdError):
        vulndb.NvdClient(cache, cache_ttl=20, max_retries=0).lookup(SERVICE)
    clock(30)
    assert vulndb.NvdClient(cache, cache_ttl=20).lookup(SERVICE).advisories == ()
    assert mocked_nvd.call_count == 3


def test_shifted_page_discards_checkpoint_and_retries_from_zero(tmp_path, mocked_nvd, clock):
    mocked_nvd.side_effect = [
        page(advisory(), total=2), page(advisory(), start=1, total=2), page(advisory("CVE-2099-1002")),
    ]
    cache = tmp_path / "cache.sqlite3"
    with pytest.raises(vulndb.NvdError, match="results changed"):
        vulndb.NvdClient(cache).lookup(SERVICE)
    assert len(vulndb.NvdClient(cache).lookup(SERVICE).advisories) == 1
    assert "startIndex=0" in mocked_nvd.call_args.args[0].full_url
