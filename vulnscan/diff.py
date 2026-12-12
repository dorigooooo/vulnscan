"""Compare saved reports without turning gaps in evidence into verified fixes."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import urlsplit

from .report_names import report_label
from .services import Exposure, recorded_http_headers
from .tls_check import certificate_expiry, recorded_legacy_protocols

_TRANSPORTS = ("tcp", "udp", "sctp")
_PORT_STATES = ("open", "closed", "filtered", "unfiltered", "open|filtered", "closed|filtered", "unknown")
_FINDING_FIELDS = ("title", "severity", "status", "kev_status", "cvss_score", "review_reason", "triage")
_TRACKED_FIELDS = ("severity", "status", "kev_status", "cvss_score", "triage")
_TLS_VERSIONS = {"tls.protocol.tls10": "TLS 1.0", "tls.protocol.tls11": "TLS 1.1"}
_HTTP_RULES = {"http.missing-hsts", "http.missing-nosniff", "http.missing-csp", "http.missing-frame-policy"}


class DiffError(ValueError):
    """A report could not be read or did not contain a supported schema."""


@dataclass(frozen=True, slots=True)
class _Endpoint:
    ip: str
    protocol: str | None
    port: int | None

    def sort_key(self) -> tuple[str, str, int]:
        return self.ip, self.protocol or "", self.port or 0


@dataclass(frozen=True, slots=True)
class _Snapshot:
    path: Path
    generated_at: datetime
    exposure: Exposure
    advisory_lookup_enabled: bool | None
    hosts: set[str]
    ports: dict[_Endpoint, list[dict]]
    findings: dict[tuple[_Endpoint, str], dict]
    collection: dict[str, object]

    def states(self, endpoint: _Endpoint) -> list[str]:
        return sorted({service["state"] for service in self.ports.get(endpoint, [])})


def compare_reports(old_path: str | Path, new_path: str | Path, *, friendly: bool = False) -> dict[str, object]:
    """Compare two version-1 assessment exports and return JSON-ready changes.

    An open/closed transition requires unambiguous states in both reports and
    the same recorded exposure setting. A fixed finding additionally requires
    positive evidence of closure or a rule-specific resolution. Inferred
    findings whose applicability was still under review remain coverage changes.
    """
    old = _load_snapshot(Path(old_path))
    new = _load_snapshot(Path(new_path))
    changes = _compare_snapshots(old, new)
    if friendly:
        changes["old_report"] = report_label(old.generated_at, old.collection)
        changes["new_report"] = report_label(new.generated_at, new.collection)
    return changes


def compare_documents(old: object, new: object, old_name: str, new_name: str) -> dict[str, object]:
    """Compare documents already read by a caller with its own access policy."""
    return _compare_snapshots(report_snapshot(old, Path(old_name)), report_snapshot(new, Path(new_name)))


def _compare_snapshots(old: _Snapshot, new: _Snapshot) -> dict[str, object]:
    if new.generated_at < old.generated_at:
        raise DiffError("The second report predates the first. Supply the older report first.")

    same_exposure = old.exposure == new.exposure
    notes = []
    if not same_exposure:
        notes.append(f"Exposure changed from {old.exposure} to {new.exposure}. Port and finding transitions are unverified.")
    if old.advisory_lookup_enabled != new.advisory_lookup_enabled:
        notes.append("Advisory lookup coverage differs between the reports.")
    context_changes = [
        label for key, label in (("vantage", "Collection vantage"), ("scope", "Collection scope"), ("nmap_options", "Recorded Nmap options"))
        if old.collection.get(key) != new.collection.get(key)
    ]
    notes.extend(f"{label} differs between the reports. Port and finding transitions are unverified." for label in context_changes)
    unknown_vantage = bool(old.collection or new.collection) and not (
        old.collection.get("vantage") and new.collection.get("vantage")
    )
    if unknown_vantage and "Collection vantage" not in context_changes:
        notes.append(
            'Collection vantage is missing. Transitions are unverified. '
            'Record the same known collection point with --vantage "Lab VLAN" on both assessments.'
        )
    comparable = same_exposure and not context_changes and not unknown_vantage
    new_ports, closed_ports, port_coverage = _compare_ports(old, new, comparable)
    new_findings, fixed_findings, finding_coverage, changed_findings = _compare_findings(old, new, comparable)
    return {
        "old_report": str(old.path),
        "new_report": str(new.path),
        "old_exposure": old.exposure,
        "new_exposure": new.exposure,
        "new_ports": new_ports,
        "closed_ports": closed_ports,
        "new_findings": new_findings,
        "fixed_findings": fixed_findings,
        "changed_findings": changed_findings,
        "coverage_changes": {
            "notes": notes,
            "hosts_added": sorted(new.hosts - old.hosts),
            "hosts_missing": sorted(old.hosts - new.hosts),
            "ports": port_coverage,
            "findings": finding_coverage,
        },
    }


def _load_snapshot(path: Path) -> _Snapshot:
    try:
        with path.open(encoding="utf-8-sig") as stream:
            report = json.load(stream)
    except (OSError, ValueError, RecursionError) as exc:
        raise DiffError(f"{path}: {exc}") from exc
    return report_snapshot(report, path)


def report_snapshot(report: object, path: Path) -> _Snapshot:
    """Validate the fields used for coverage-aware report comparisons."""
    try:
        if not isinstance(report, dict) or type(report.get("schema_version")) is not int or report["schema_version"] != 1:
            raise DiffError("expected a vulnscan JSON report with schema_version 1")
        generated_at = _report_time(report.get("generated_at"))
        reported_exposure = report.get("exposure")
        if not isinstance(reported_exposure, str):
            raise DiffError("exposure must be a string")
        exposure = Exposure(reported_exposure)
        hosts, ports = _read_ports(_object_array(report.get("hosts"), "hosts"))
        findings = _read_findings(_object_array(report.get("findings"), "findings"))
        advisory_enabled = report.get("advisory_lookup_enabled")
        if advisory_enabled is not None and type(advisory_enabled) is not bool:
            raise DiffError("advisory_lookup_enabled must be a boolean")
        collection = report.get("collection")
        if collection is not None and not isinstance(collection, dict):
            raise DiffError("collection must be an object")
    except (OSError, ValueError, RecursionError, OverflowError) as exc:
        raise DiffError(f"{path}: {exc}") from exc
    return _Snapshot(path, generated_at, exposure, advisory_enabled, hosts, ports, findings, collection or {})


def _report_time(value: object) -> datetime:
    if not isinstance(value, str):
        raise DiffError("generated_at must be a timezone-aware timestamp")
    timestamp = datetime.fromisoformat(value)
    if timestamp.utcoffset() is None:
        raise DiffError("generated_at must be a timezone-aware timestamp")
    return timestamp.astimezone(UTC)


def _object_array(value: object, name: str) -> list[dict]:
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise DiffError(f"{name} must be an array of objects")
    return value


def _address(value: object) -> str:
    if not isinstance(value, str) or "%" in value:
        raise DiffError("expected an IP address without a zone identifier")
    return str(ip_address(value))


def _endpoint(ip: str, record: dict, *, allow_host: bool = False) -> _Endpoint:
    port = record.get("port")
    protocol = record.get("protocol")
    if allow_host and port is None and protocol is None and "port" in record and "protocol" in record:
        return _Endpoint(ip, None, None)
    if type(port) is not int or not 1 <= port <= 65535 or protocol not in _TRANSPORTS:
        raise DiffError("expected an endpoint with a valid transport and port")
    return _Endpoint(ip, protocol, port)


def _read_ports(host_records: list[dict]) -> tuple[set[str], dict[_Endpoint, list[dict]]]:
    hosts = set()
    ports = defaultdict(list)
    for host in host_records:
        ip = _address(host.get("ip"))
        hosts.add(ip)
        for service in _object_array(host.get("services"), "services"):
            endpoint = _endpoint(ip, service)
            if service.get("state") not in _PORT_STATES:
                raise DiffError(f"expected an explicit port state for {ip} {endpoint.protocol}/{endpoint.port}")
            ports[endpoint].append(service)
    return hosts, ports


def _read_findings(records: list[dict]) -> dict[tuple[_Endpoint, str], dict]:
    findings: dict[tuple[_Endpoint, str], dict] = {}
    for record in records:
        endpoint = _endpoint(_address(record.get("ip")), record, allow_host=True)
        rule_id = record.get("rule_id")
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise DiffError("findings must have a nonempty rule_id")
        status = record.get("status")
        if status not in ("Confirmed match", "Needs review"):
            raise DiffError(f"unexpected finding status for {rule_id}")
        reason = record.get("review_reason")
        if reason is not None and not isinstance(reason, str):
            raise DiffError(f"unexpected review reason for {rule_id}")
        if bool(reason) != (status == "Needs review"):
            raise DiffError(f"inconsistent review status for {rule_id}")
        key = (endpoint, rule_id)
        previous = findings.get(key)
        if previous is None or (previous["status"] == "Needs review" and status == "Confirmed match"):
            findings[key] = {field: record.get(field) for field in _FINDING_FIELDS}
    return findings


def _compare_ports(old: _Snapshot, new: _Snapshot, same_exposure: bool) -> tuple[list, list, list]:
    opened, closed, coverage = [], [], []
    for endpoint in sorted(old.ports.keys() | new.ports.keys(), key=_Endpoint.sort_key):
        before, after = old.states(endpoint), new.states(endpoint)
        if before == after:
            continue
        row = {**asdict(endpoint), "old_states": before, "new_states": after}
        if same_exposure and before == ["closed"] and after == ["open"]:
            opened.append(row)
        elif same_exposure and before == ["open"] and after == ["closed"]:
            closed.append(row)
        else:
            coverage.append(row)
    return opened, closed, coverage


def _compare_findings(old: _Snapshot, new: _Snapshot, same_exposure: bool) -> tuple[list, list, list, list]:
    added, fixed, coverage, changed = [], [], [], []
    keys = old.findings.keys() | new.findings.keys()
    for endpoint, rule_id in sorted(keys, key=lambda pair: (*pair[0].sort_key(), pair[1])):
        previous = old.findings.get((endpoint, rule_id))
        current = new.findings.get((endpoint, rule_id))
        identity = {**asdict(endpoint), "rule_id": rule_id}
        if previous is not None and current is not None:
            if any(previous[field] != current[field] for field in _TRACKED_FIELDS):
                changed.append({**identity, "old": previous, "new": current})
            continue
        if current is not None:
            row = {**identity, **current}
            reason = _transition_proof(old, new, endpoint, rule_id, current, same_exposure)
            if reason:
                added.append({**row, "evidence": reason})
            else:
                coverage.append({
                    **row, "change": "newly_reported", "old_states": old.states(endpoint),
                    "new_states": new.states(endpoint), "reason": "Prior evidence cannot verify that the finding is new.",
                })
        elif previous is not None:
            row = {**identity, **previous}
            reason = _transition_proof(new, old, endpoint, rule_id, previous, same_exposure)
            if reason:
                fixed.append({**row, "evidence": reason})
            else:
                coverage.append({
                    **row, "change": "no_longer_reported", "old_states": old.states(endpoint),
                    "new_states": new.states(endpoint), "reason": "Current evidence cannot verify that the finding is resolved.",
                })
    return added, fixed, coverage, changed


def _transition_proof(
    absent: _Snapshot, present: _Snapshot, endpoint: _Endpoint, rule_id: str, finding: dict, same_exposure: bool
) -> str | None:
    if not same_exposure or finding["triage"] or finding["status"] != "Confirmed match" or present.states(endpoint) != ["open"]:
        return None
    states = absent.states(endpoint)
    if states == ["closed"]:
        return "The endpoint was explicitly recorded closed in the report without the finding."
    if states != ["open"]:
        return None

    identity_for: Callable[[dict], tuple[str | None, ...] | None]
    if rule_id in _HTTP_RULES:
        evidence_type = "http"
        identity_for = _http_identity
    elif rule_id in _TLS_VERSIONS or rule_id in {"tls.certificate.expired", "tls.certificate.self-signed"}:
        evidence_type = "tls"
        identity_for = _tls_identity
    else:
        return None

    absent_evidence = _observations(absent, endpoint, evidence_type)
    present_evidence = _observations(present, endpoint, evidence_type)
    identities = {identity_for(item) for item in (*absent_evidence, *present_evidence)}
    if not absent_evidence or not present_evidence or len(identities) != 1 or None in identities:
        return None
    for evidence in absent_evidence:
        proof = (_http_negative(rule_id, evidence) if evidence_type == "http"
                 else _tls_negative(rule_id, evidence, absent.generated_at))
        if proof is None:
            return None
    return proof


def _observations(snapshot: _Snapshot, endpoint: _Endpoint, kind: str) -> list[dict]:
    records: list[dict] = []
    for service in snapshot.ports[endpoint]:
        record = service.get(kind)
        if not isinstance(record, dict):
            return []
        records.append(record)
    return records


def _http_identity(http: dict) -> tuple[str, str | None] | None:
    url = http.get("url")
    method = http.get("method")
    if not isinstance(url, str) or (method is not None and not isinstance(method, str)):
        return None
    try:
        parsed = urlsplit(url)
        if parsed.scheme in {"http", "https"} and parsed.hostname:
            return url, method.upper() if method else None
    except ValueError:
        pass
    return None


def _tls_identity(tls: dict) -> tuple[str | None] | None:
    server_name = tls.get("server_name")
    if server_name is None or isinstance(server_name, str):
        return (server_name.casefold() if server_name else None,)
    return None


def _http_negative(rule_id: str, http: dict) -> str | None:
    headers = recorded_http_headers(http)
    if headers is None:
        return None
    if rule_id == "http.missing-hsts":
        policy = headers.get("strict-transport-security", "")
        url = _http_identity(http)
        if url and urlsplit(url[0]).scheme == "https" and re.match(r"^max-age\s*=\s*0*[1-9][0-9]*(?:\s*;|\s*$)", policy, re.IGNORECASE):
            return "A complete response for the same HTTPS URL records an HSTS policy with positive max-age."
    elif rule_id == "http.missing-nosniff" and headers.get("x-content-type-options", "").casefold() == "nosniff":
        return "A complete response for the same URL records X-Content-Type-Options: nosniff."
    elif rule_id == "http.missing-csp" and headers.get("content-security-policy"):
        return "A complete response for the same URL records a Content-Security-Policy header."
    elif rule_id == "http.missing-frame-policy":
        policy = headers.get("content-security-policy", "").replace(",", ";")
        framing = any(re.match(r"^frame-ancestors\s+\S", directive.strip(), re.IGNORECASE) for directive in policy.split(";"))
        if framing or headers.get("x-frame-options", "").casefold() in {"deny", "sameorigin"}:
            return "A complete response for the same URL records a framing policy."
    return None


def _tls_negative(rule_id: str, tls: dict, generated_at: datetime) -> str | None:
    if rule_id == "tls.certificate.expired":
        expiry = certificate_expiry(tls.get("expires_at"))
        if expiry is not None and expiry >= generated_at:
            return "The recorded certificate had not expired at the time of the assessment."
    elif rule_id == "tls.certificate.self-signed":
        if tls.get("self_signed") is False:
            return "The certificate was explicitly recorded as not self-signed."
    else:
        version = _TLS_VERSIONS[rule_id]
        if (version in recorded_legacy_protocols(tls.get("rejected_protocols"))
                and version not in recorded_legacy_protocols(tls.get("protocols"))):
            return f"The collector explicitly recorded rejection of {version}."
    return None
