"""Assessment findings and shared report ranking."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from pathlib import Path

from .fortigate_policy import Reachability
from .inventory import HostEvidence, ServiceEvidence, Transport
from .services import ConfigurationFinding, Exposure, Severity
from .targets import Address
from .triage import TriageDecision, finding_key
from .vulndb import CveMatch

_SEVERITIES = ("Critical", "High", "Medium", "Low", "Info", "Unrated")


@dataclass(frozen=True, slots=True)
class ReportFinding:
    """A configuration or advisory finding with its original evidence."""

    ip: Address
    port: int | None
    protocol: Transport | None
    rule_id: str
    title: str
    severity: Severity | None
    evidence: tuple[str, ...]
    remediation: str
    review_reason: str | None = None
    kev_status: str | None = None
    cvss_score: float | None = None
    cvss_source: str | None = None
    cpe_name: str | None = None
    description: str | None = None
    product: str | None = None
    version: str | None = None
    triage: TriageDecision | None = None
    original_severity: str | None = None
    firewall: Reachability | None = None
    firewall_priority: str | None = None

    @property
    def finding_key(self) -> str:
        """Identify the finding even when its severity or review status changes."""
        return finding_key(self.ip, self.protocol, self.port, self.rule_id)

    @classmethod
    def from_configuration(cls, finding: ConfigurationFinding) -> ReportFinding:
        """Convert a service or TLS rule result into a report finding."""
        return cls(
            finding.ip, finding.port, finding.protocol, finding.rule_id, finding.title,
            finding.severity, finding.evidence, finding.remediation,
            product=finding.product, version=finding.version,
        )

    @classmethod
    def from_advisory(
        cls, host: HostEvidence, service: ServiceEvidence, advisory: CveMatch, exposure: Exposure
    ) -> ReportFinding:
        """Attach an NVD advisory association to its imported endpoint."""
        cpe = _application_cpe(advisory.cpe_name)
        evidence = (*identity_evidence(service, exposure), f"NVD lookup CPE: {advisory.cpe_name}")
        remediation = ("Check the installed build and configuration against the vendor advisory. "
                       "Apply the supported update or mitigation if it is affected.")
        if advisory.affected_until:
            upper = advisory.affected_until
            if advisory.affected_end_inclusive:
                evidence += (f"NVD lists {upper} as the last affected version (inclusive).",)
                upgrade = f"Upgrade to a vendor-fixed release later than {upper}."
            else:
                evidence += (f"NVD lists {upper} as the exclusive affected-version upper bound.",)
                upgrade = f"Upgrade to {upper} or later if the vendor confirms the release fixes your package."
            remediation = f"Verify the installed package against the vendor advisory. {upgrade}"
        return cls(
            ip=host.ip,
            port=service.port,
            protocol=service.protocol,
            rule_id=advisory.cve_id,
            title=advisory.cve_id,
            severity=advisory.severity,
            evidence=evidence,
            remediation=remediation,
            review_reason=advisory.review_reason,
            kev_status=advisory.kev_status,
            cvss_score=advisory.cvss_score,
            cvss_source=advisory.cvss_source,
            cpe_name=advisory.cpe_name,
            description=advisory.description,
            product=service.product or (cpe[1].replace("_", " ") if cpe else None),
            version=service.version or (cpe[2] if cpe else None),
        )

    def as_dict(self) -> dict:
        """Return the JSON and HTML representation of the finding."""
        item = {
            **asdict(self),
            "ip": str(self.ip),
            "severity": self.severity or "Unrated",
            "status": "Needs review" if self.review_reason else "Confirmed match",
            "finding_key": self.finding_key,
        }
        if self.firewall is None:
            for field in ("firewall", "original_severity", "firewall_priority"):
                item.pop(field)
        return item


def identity_evidence(service: ServiceEvidence, exposure: Exposure) -> tuple[str, ...]:
    """Keep recorded identity observations together for advisory findings."""
    evidence = [f"Assessment exposure: {exposure.value}"]
    for label, value in (("Reported product", service.product), ("Reported version", service.version)):
        if value:
            evidence.append(f"{label}: {value}")
    evidence.extend(f"Imported CPE: {cpe}" for cpe in service.cpes)
    return tuple(evidence)


@dataclass(frozen=True, slots=True)
class ReportFiles:
    """Paths to the three reports written for an assessment."""

    json: Path
    csv: Path
    html: Path
    label: str = "Assessment report"

    def as_dict(self) -> dict[str, str]:
        """Return paths suitable for console output and JSON serialization."""
        return {"json": str(self.json), "csv": str(self.csv), "html": str(self.html)}


def _risk_order(item: dict) -> tuple:
    return (
        _SEVERITIES.index(item["severity"]), not bool(item["kev_status"]),
        {"Elevated": 0, "Review": 1, "Lower": 2}.get(item.get("firewall_priority") or "", 1),
        bool(item["review_reason"]), item["ip"], item["protocol"] or "", item["port"] or 0, item["rule_id"],
    )


def _counts(findings: Iterable[dict]) -> dict[str, dict[str, int]]:
    counts = {severity: {"confirmed": 0, "review": 0} for severity in _SEVERITIES}
    for finding in findings:
        status = "review" if finding["review_reason"] else "confirmed"
        counts[finding["severity"]][status] += 1
    return counts


def _application_cpe(value: str | None) -> tuple[str, str, str, str] | None:
    parts = value.split(":", 7) if value else []
    if len(parts) == 8 and parts[:3] == ["cpe", "2.3", "a"]:
        return parts[3], parts[4], parts[5], parts[6]
    return None


def _group_key(item: dict) -> tuple[str, ...] | None:
    if not item["rule_id"].startswith("CVE-"):
        return None
    cpe = _application_cpe(item["cpe_name"])
    if cpe:
        return item["ip"], "cpe", *cpe
    if item["product"] and item["version"]:
        return item["ip"], "label", item["product"].casefold(), item["version"].casefold()
    return None


def _product_caption(item: dict) -> str:
    cpe = _application_cpe(item["cpe_name"])
    product = item["product"] or (cpe[1].replace("_", " ") if cpe else "")
    version = item["version"] or (cpe[2] if cpe else "")
    return " ".join(value for value in (product, version) if value) or "-"


def _advisory_groups(items: list[dict]) -> dict[tuple[str, ...], dict]:
    by_product: dict[tuple[str, ...], list[dict]] = defaultdict(list)
    for item in items:
        key = _group_key(item)
        if key is not None:
            by_product[key].append(item)

    groups = {}
    for key, findings in by_product.items():
        if len(findings) < 2:
            continue
        first = findings[0]
        endpoints = {_endpoint_label(item) for item in findings}
        confirmed = [item for item in findings if not item["review_reason"]]
        review = [item for item in findings if item["review_reason"]]
        groups[key] = {
            "title": _product_caption(first),
            "cve_count": len({item["rule_id"] for item in findings}),
            "endpoint": next(iter(endpoints)) if len(endpoints) == 1 else f"{first['ip']} · {len(endpoints)} endpoints",
            "severity": first["severity"],
            "status": f"{len(confirmed)} confirmed · {len(review)} need review",
            "kev_status": next((item["kev_status"] for item in findings if item["kev_status"]), None),
            "confirmed": confirmed,
            "review": review,
        }
    return groups


def _endpoint_label(item: dict) -> str:
    if item["port"] is None:
        return f"{item['ip']} · host-wide"
    return f"{item['ip']} · {item['protocol']}/{item['port']}"


def _top_risks(items: list[dict], groups: dict[tuple[str, ...], dict]) -> list[dict]:
    rows = []
    shown = set()
    for item in items:
        key = _group_key(item)
        if key is not None and key in groups:
            if key in shown:
                continue
            rows.append(groups[key])
            shown.add(key)
        else:
            rows.append({**item, "endpoint": _endpoint_label(item), "cve_count": 0})
        if len(rows) == 10:
            break
    return rows


def report_views(hosts: list[dict], findings: list[dict]) -> tuple[list[dict], list[dict]]:
    """Build shared host sections and the ranked risks from saved observations."""
    active = sorted((item for item in findings if not item.get("triage")), key=_risk_order)
    groups = _advisory_groups(active)
    return _host_sections(hosts, findings, groups), _top_risks(active, groups)


def _host_sections(hosts: list[dict], findings: list[dict], groups: dict[tuple[str, ...], dict]) -> list[dict]:
    observations = defaultdict(list)
    by_host = defaultdict(list)
    for host in hosts:
        observations[host["ip"]].append(host)
    for finding in findings:
        by_host[finding["ip"]].append(finding)
    grouped_by_host = defaultdict(list)
    for key, group in groups.items():
        grouped_by_host[key[0]].append(group)
    sections = []
    for ip in observations.keys() | by_host.keys():
        items = [item for item in by_host[ip] if not item.get("triage")]
        records = observations[ip]
        device = next((host.get("device") for host in records if host.get("device")), None)
        ungrouped = [item for item in items if _group_key(item) not in groups]
        sections.append({
            "ip": ip,
            "hostnames": tuple(dict.fromkeys(name for host in records for name in host["hostnames"])),
            "records": records,
            "device": device,
            "confirmed": [item for item in ungrouped if not item["review_reason"]],
            "review": [item for item in ungrouped if item["review_reason"]],
            "suppressed": [item for item in by_host[ip] if item.get("triage")],
            "review_count": sum(bool(item["review_reason"]) for item in items),
            "advisory_groups": grouped_by_host[ip],
            "counts": _counts(items),
        })
    return sorted(sections, key=_host_order)


def _host_order(section: dict) -> tuple:
    counts = section["counts"]
    rank = tuple(-counts[severity][status] for severity in _SEVERITIES for status in ("confirmed", "review"))
    return (*rank, section["ip"])
