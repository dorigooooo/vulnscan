import json
import sqlite3
from datetime import UTC, datetime
from email.message import Message
from io import BytesIO
from unittest.mock import Mock
from urllib.error import HTTPError, URLError

import pytest

from vulnscan import kev
from vulnscan.services import Severity
from vulnscan.vulndb import CveMatch

DAY = 86_400
FIRST_CVE = "CVE-2099-1000"
SECOND_CVE = "CVE-2099-2000"


@pytest.fixture(autouse=True)
def cisa_download(monkeypatch):
    download = Mock(side_effect=AssertionError("No CISA download was expected"))
    monkeypatch.setattr(kev, "open_catalog", download)
    return download


@pytest.fixture
def clock(monkeypatch):
    current = 1_800_000_000.0
    monkeypatch.setattr(kev, "time", lambda: current)

    def advance(seconds):
        nonlocal current
        current += seconds

    return advance


def catalog_document(*cve_ids, version="2099.01.01"):
    return {
        "catalogVersion": version,
        "dateReleased": "2099-01-01T12:00:00.000Z",
        "count": len(cve_ids),
        "vulnerabilities": [{"cveID": cve_id} for cve_id in cve_ids],
    }


def response(document):
    return BytesIO(json.dumps(document).encode())


def advisory(cve_id, *, review=None, score=4.3):
    return CveMatch(
        cve_id=cve_id,
        cpe_name="cpe:2.3:a:example:application:1.2.3:*:*:*:*:*:*:*",
        description="Synthetic test advisory.",
        cvss_score=score,
        severity=Severity.MEDIUM if score is not None else None,
        cvss_source="test-source" if score is not None else None,
        review_reason=review,
    )


def test_annotations_preserve_cvss_and_match_review(tmp_path, cisa_download, clock):
    cisa_download.side_effect = [response(catalog_document(FIRST_CVE, SECOND_CVE))]
    catalog = kev.load_kev(tmp_path / "kev.sqlite3", timeout=8.5)
    original = advisory(FIRST_CVE, review="Product applicability needs review.")
    unscored = advisory(SECOND_CVE, score=None)
    absent = advisory("CVE-2099-3000")

    hit, missing_score, untouched = catalog.annotate_all([original, unscored, absent])
    assert hit.severity == missing_score.severity == Severity.CRITICAL
    assert hit.kev_status == missing_score.kev_status == "ACTIVELY EXPLOITED"
    assert (hit.cvss_score, hit.cvss_source, hit.review_reason) == (4.3, "test-source", original.review_reason)
    assert hit.needs_review
    assert missing_score.cvss_score is None
    assert original.severity == Severity.MEDIUM and original.kev_status is None
    assert untouched is absent
    assert catalog.released_at == datetime(2099, 1, 1, 12, tzinfo=UTC)
    assert not catalog.is_stale
    cisa_download.assert_called_once()
    assert cisa_download.call_args.args[0].full_url == kev.KEV_CATALOG_URL
    assert cisa_download.call_args.kwargs == {"timeout": 8.5}


def test_fresh_cache_is_reused_until_expiry(tmp_path, cisa_download, clock):
    cisa_download.side_effect = [
        response(catalog_document(FIRST_CVE)),
        response(catalog_document(FIRST_CVE, SECOND_CVE, version="2099.01.02")),
    ]
    path = tmp_path / "kev.sqlite3"
    original = kev.load_kev(path)
    clock(DAY - 1)
    assert kev.load_kev(path) == original
    assert cisa_download.call_count == 1
    clock(1)
    refreshed = kev.load_kev(path)
    assert refreshed.cve_ids == {FIRST_CVE, SECOND_CVE}
    assert refreshed.version == "2099.01.02"
    assert refreshed.fetched_at > original.fetched_at
    assert cisa_download.call_count == 2


def test_failed_refresh_uses_stale_cache_and_limits_attempts(tmp_path, cisa_download, clock):
    cisa_download.side_effect = [
        response(catalog_document(FIRST_CVE)),
        URLError("offline"),
        response(catalog_document(SECOND_CVE)),
    ]
    path = tmp_path / "kev.sqlite3"
    original = kev.load_kev(path)
    clock(DAY)
    stale = kev.load_kev(path)
    assert stale.is_stale and "Could not download" in stale.warning
    assert stale.fetched_at == original.fetched_at
    assert stale.annotate(advisory(FIRST_CVE)).severity == Severity.CRITICAL
    clock(DAY - 1)
    assert kev.load_kev(path).is_stale
    assert cisa_download.call_count == 2
    clock(1)
    recovered = kev.load_kev(path)
    assert recovered.cve_ids == {SECOND_CVE}
    assert not recovered.is_stale
    assert cisa_download.call_count == 3


@pytest.mark.parametrize("invalid", [
    b"not JSON",
    json.dumps({**catalog_document(FIRST_CVE), "count": 2}).encode(),
    json.dumps(catalog_document(FIRST_CVE, FIRST_CVE)).encode(),
    json.dumps(catalog_document("invalid-cve-id")).encode(),
    json.dumps({**catalog_document(FIRST_CVE), "dateReleased": "2099-01-01"}).encode(),
])
def test_invalid_update_preserves_old_catalog(tmp_path, cisa_download, clock, invalid):
    cisa_download.side_effect = [response(catalog_document(FIRST_CVE)), BytesIO(invalid)]
    path = tmp_path / "kev.sqlite3"
    original = kev.load_kev(path)
    clock(DAY)
    fallback = kev.load_kev(path)
    assert fallback.is_stale
    assert fallback.cve_ids == original.cve_ids
    assert fallback.fetched_at == original.fetched_at
    assert kev.load_kev(path).cve_ids == original.cve_ids
    assert cisa_download.call_count == 2


def test_initial_http_error_is_retried_only_after_the_daily_cooldown(tmp_path, cisa_download, clock):
    error = HTTPError(kev.KEV_CATALOG_URL, 503, "test error", Message(), BytesIO())
    cisa_download.side_effect = [error, response(catalog_document(FIRST_CVE))]
    path = tmp_path / "kev.sqlite3"
    with pytest.raises(kev.KevError, match="HTTP 503"):
        kev.load_kev(path)
    clock(DAY - 1)
    with pytest.raises(kev.KevError, match="No usable KEV catalog is cached"):
        kev.load_kev(path)
    assert cisa_download.call_count == 1
    clock(1)
    assert not kev.load_kev(path).is_stale
    assert cisa_download.call_count == 2


def test_refresh_attempt_is_reserved_before_network_io(tmp_path, cisa_download, clock):
    path = tmp_path / "kev.sqlite3"

    def during_download(*_args, **_kwargs):
        with pytest.raises(kev.KevError, match="within the last 24 hours"):
            kev.load_kev(path)
        return response(catalog_document(FIRST_CVE))

    cisa_download.side_effect = during_download
    assert kev.load_kev(path).cve_ids == {FIRST_CVE}
    cisa_download.assert_called_once()


def test_corrupt_local_payload_is_replaced_after_cooldown(tmp_path, cisa_download, clock):
    path = tmp_path / "kev.sqlite3"
    cisa_download.side_effect = [response(catalog_document(FIRST_CVE)), response(catalog_document(SECOND_CVE))]
    kev.load_kev(path)
    with sqlite3.connect(path) as db:
        db.execute("UPDATE kev_cache SET payload = ?", (b"corrupt",))
    db.close()
    clock(DAY)
    assert kev.load_kev(path).cve_ids == {SECOND_CVE}
