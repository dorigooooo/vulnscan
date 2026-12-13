"""Correlate imported endpoint evidence with NVD and KEV."""

from __future__ import annotations

import sqlite3
from collections import defaultdict
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field

from rich.console import Console
from rich.progress import Progress

from .coverage import AdvisoryCoverage
from .inventory import HostEvidence, Inventory, ServiceEvidence
from .kev import KevCatalog, KevError, load_kev
from .metrics import RunMetrics
from .report_model import ReportFinding, identity_evidence
from .services import Exposure, Severity
from .targets import Address
from .vulndb import AdvisoryLookup, CveMatch, NvdClient, NvdError, match_product


@dataclass
class _NvdAssessment:
    exposure: Exposure
    warnings: list[str]
    enabled: bool
    findings: list[ReportFinding] = field(default_factory=list)
    matches: list[tuple[HostEvidence, ServiceEvidence, CveMatch]] = field(default_factory=list)
    os_services: dict[Address, list[ServiceEvidence]] = field(default_factory=lambda: defaultdict(list))
    failed_cpes: dict[str, str] = field(default_factory=dict)
    client: NvdClient | None = None
    unavailable_reason: str | None = None

    def observe(self, host: HostEvidence, service: ServiceEvidence) -> AdvisoryCoverage:
        endpoint = str(host.ip), service.protocol, service.port
        reason = _skip_reason(service, self.enabled)
        if reason:
            return AdvisoryCoverage(*endpoint, "skipped", reason)
        match = match_product(service)
        if match.cpe_name is None:
            self._record_unresolved(host, service, match.review_reason)
            return AdvisoryCoverage(*endpoint, "skipped", match.review_reason or "Application identity is uncertain")
        result, failure = self._lookup(service, match.cpe_name)
        if result is None:
            return AdvisoryCoverage(*endpoint, "failed", failure or "NVD lookup incomplete")
        if result.advisories:
            self.matches.extend((host, service, advisory) for advisory in result.advisories)
            return AdvisoryCoverage(*endpoint, "matched", f"NVD returned {len(result.advisories)} advisories")
        if match.review_reason:
            self.findings.append(_identity_review(host, service, self.exposure, match.review_reason))
        return AdvisoryCoverage(*endpoint, "no_matches", "NVD lookup completed with no advisories")

    def _record_unresolved(self, host: HostEvidence, service: ServiceEvidence, reason: str | None) -> None:
        if service.cpes and all(cpe.casefold().startswith(("cpe:/o:", "cpe:2.3:o:")) for cpe in service.cpes):
            self.os_services[host.ip].append(service)
        else:
            self.findings.append(_identity_review(host, service, self.exposure, reason))

    def _lookup(self, service: ServiceEvidence, cpe_name: str) -> tuple[AdvisoryLookup | None, str | None]:
        failure = self.unavailable_reason or self.failed_cpes.get(cpe_name)
        if failure:
            return None, failure
        if self.client is None:
            try:
                self.client = NvdClient()
            except (OSError, sqlite3.Error) as exc:
                self.unavailable_reason = f"NVD lookups are unavailable: {exc}"
                self.warnings.append(self.unavailable_reason)
                return None, self.unavailable_reason
        try:
            return self.client.lookup(service), None
        except (NvdError, OSError, sqlite3.Error) as exc:
            failure = f"NVD lookup incomplete for {cpe_name}: {exc}"
            self.failed_cpes[cpe_name] = failure
            self.warnings.append(failure)
            return None, failure


def assess_advisories(
    inventory: Inventory, exposure: Exposure, warnings: list[str], *, enabled: bool,
    metrics: RunMetrics | None = None, progress: bool = False,
) -> tuple[list[ReportFinding], KevCatalog | None, list[AdvisoryCoverage]]:
    """Return advisory findings, a KEV snapshot, and endpoint lookup coverage."""
    assessment = _NvdAssessment(exposure, warnings, enabled)
    metrics = metrics if metrics is not None else RunMetrics()
    endpoints = metrics.track("NVD", _inventory_services(inventory))
    tasks = Progress(console=Console(stderr=True), disable=not progress)
    coverage = [assessment.observe(host, service) for host, service in tasks.track(
        endpoints, description="Checking NVD evidence", total=sum(len(host.services) for host in inventory.hosts),
    )]
    assessment.findings.extend(_os_identity_review(ip, services, exposure) for ip, services in assessment.os_services.items())
    for item in coverage:
        if item.status in {"skipped", "failed"}:
            metrics.stages["NVD"].errors[item.status] += 1
    with metrics.measure("KEV", len(assessment.matches)) as stage:
        catalog = _catalog(assessment, stage.errors)
        for host, service, advisory in assessment.matches:
            match = catalog.annotate(advisory) if catalog is not None else advisory
            assessment.findings.append(ReportFinding.from_advisory(host, service, match, exposure))
    return assessment.findings, catalog, coverage


def _catalog(assessment: _NvdAssessment, errors: dict[str, int]) -> KevCatalog | None:
    if not assessment.matches:
        return None
    try:
        catalog = load_kev()
    except (KevError, OSError, sqlite3.Error) as exc:
        errors[type(exc).__name__] = errors.get(type(exc).__name__, 0) + 1
        assessment.warnings.append(f"KEV cross-check unavailable: {exc}")
        return None
    if catalog.warning:
        errors["catalog warning"] = errors.get("catalog warning", 0) + 1
        assessment.warnings.append(catalog.warning)
    return catalog


def _skip_reason(service: ServiceEvidence, enabled: bool) -> str | None:
    if not enabled:
        return "Advisory lookups disabled"
    if service.state != "open":
        return "Port was not recorded open"
    if not (service.product or service.version or service.cpes):
        return "No versioned application identity recorded"
    return None


def _inventory_services(inventory: Inventory) -> Iterator[tuple[HostEvidence, ServiceEvidence]]:
    for host in inventory.hosts:
        for service in host.services:
            yield host, service


def _identity_review(
    host: HostEvidence, service: ServiceEvidence, exposure: Exposure, reason: str | None
) -> ReportFinding:
    return ReportFinding(
        ip=host.ip,
        port=service.port,
        protocol=service.protocol,
        rule_id="advisory.identity-review",
        title="Service identity needs review",
        severity=None,
        evidence=identity_evidence(service, exposure),
        remediation="Verify the installed product, version, and package build against authoritative inventory.",
        review_reason=reason or "The imported service could not be resolved to an exact CPE.",
        product=service.product,
        version=service.version,
    )


def _os_identity_review(ip: Address, services: Sequence[ServiceEvidence], exposure: Exposure) -> ReportFinding:
    endpoints = sorted({(service.protocol, service.port) for service in services})
    cpes = sorted({cpe for service in services for cpe in service.cpes})
    return ReportFinding(
        ip=ip,
        port=None,
        protocol=None,
        rule_id="advisory.os-identity-review",
        title="Operating system identity needs review",
        severity=Severity.INFO,
        evidence=(
            f"Assessment exposure: {exposure.value}",
            "Observed endpoints: " + ", ".join(f"{protocol}/{port}" for protocol, port in endpoints),
            *(f"Imported OS CPE: {cpe}" for cpe in cpes),
        ),
        remediation="Verify the operating system, build, and patch level against authoritative host inventory.",
        review_reason="The imported CPE identifies the host operating system. The application build remains unverified.",
    )
