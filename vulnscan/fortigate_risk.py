"""Apply offline firewall evidence to findings and flag configuration risks."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import asdict, dataclass, replace

from .fortigate_policy import (
    ExposureStatus,
    FortiGatePolicy,
    Reachability,
    includes_all,
    interface_ip,
    setting,
)
from .inventory import Inventory
from .report import ReportFinding
from .services import Severity
from .targets import Address

_STEP_UP = {
    Severity.INFO: Severity.LOW,
    Severity.LOW: Severity.MEDIUM,
    Severity.MEDIUM: Severity.HIGH,
    Severity.HIGH: Severity.CRITICAL,
    Severity.CRITICAL: Severity.CRITICAL,
}
_ADMIN = ("http", "https", "ssh", "telnet")


@dataclass(frozen=True, slots=True)
class _Issue:
    rule_id: str
    title: str
    severity: Severity
    ip: str | None
    evidence: tuple[str, ...]
    remediation: str
    interface: str | None = None
    policy_id: str | None = None
    vip_name: str | None = None


def apply_firewall(
    model: FortiGatePolicy, inventory: Inventory, findings: Iterable[ReportFinding],
) -> tuple[list[ReportFinding], dict]:
    """Enrich endpoint findings and produce a minimal configuration assessment."""
    endpoints: dict[tuple[Address, str, int], Reachability] = {}
    states: dict[tuple[Address, str, int], set[str]] = {}
    for host in inventory.hosts:
        for service in host.services:
            key = host.ip, service.protocol, service.port
            states.setdefault(key, set()).add(service.state)
            if key not in endpoints:
                endpoints[key] = model.evaluate(*key)

    updated = _apply_endpoint_risk(findings, endpoints)
    issues = [*_configuration_issues(model), *_vip_issues(model, updated, endpoints, states)]
    counts = Counter(item.status.value for item in endpoints.values())
    return updated, {
        "wan_interfaces": list(model.wan),
        "counts": {status.value: counts[status.value] for status in ExposureStatus},
        "endpoints": [
            {"ip": str(ip), "protocol": protocol, "port": port,
             "observed_states": sorted(states[ip, protocol, port]), **asdict(reach)}
            for (ip, protocol, port), reach in sorted(endpoints.items(), key=lambda item: (
                item[0][0].version, int(item[0][0]), item[0][1], item[0][2]
            ))
        ],
        "findings": [asdict(issue) for issue in issues],
        "warnings": model.warnings,
    }


def _apply_endpoint_risk(
    findings: Iterable[ReportFinding], endpoints: dict[tuple[Address, str, int], Reachability],
) -> list[ReportFinding]:
    updated = []
    for finding in findings:
        reach = endpoints.get((finding.ip, finding.protocol, finding.port)) if (
            finding.protocol is not None and finding.port is not None
        ) else None
        if reach is not None:
            boosted = _STEP_UP.get(finding.severity, finding.severity) if (
                reach.status == ExposureStatus.INTERNET and finding.severity is not None
            ) else finding.severity
            finding = replace(finding, severity=boosted, original_severity=finding.severity or "Unrated",
                              firewall=reach, firewall_priority="Lower" if reach.status == ExposureStatus.INTERNAL
                              else "Elevated" if reach.status == ExposureStatus.INTERNET else "Review")
        updated.append(finding)
    return updated


def _vip_issues(
    model: FortiGatePolicy, updated: list[ReportFinding], endpoints: dict[tuple[Address, str, int], Reachability],
    states: dict[tuple[Address, str, int], set[str]],
) -> list[_Issue]:
    high_hosts = {item.ip for item in updated if item.severity in {Severity.HIGH, Severity.CRITICAL} and item.triage is None}
    issues: list[_Issue] = []
    correlated: dict[Address, dict[str, Reachability]] = defaultdict(dict)
    for (ip, protocol, port), reach in endpoints.items():
        if ip in high_hosts and "open" in states[ip, protocol, port]:
            for vip in reach.vip_names:
                if vip not in correlated[ip] or reach.status == ExposureStatus.INTERNET:
                    correlated[ip][vip] = reach
    for ip in sorted(high_hosts, key=lambda address: (address.version, int(address))):
        candidates = set(correlated[ip]) | set(model.configured_vips(ip))
        for vip in sorted(candidates):
            matched = correlated[ip].get(vip)
            evidence = (matched.status.value, "Candidate policies " + ", ".join(matched.policy_ids)) if matched else (
                "Configured WAN VIP mapping. Verify whether an enabled policy permits the forward.",
            )
            issues.append(_Issue(
                "firewall.vip-risky-host", "VIP maps to a host with High or Critical findings",
                Severity.HIGH if matched else Severity.MEDIUM, str(ip), (f"VIP {vip}", *evidence),
                "Review the port forward and restrict its source scope. Address the host findings before retaining WAN access.",
                vip_name=vip,
            ))
    return issues


def _configuration_issues(model: FortiGatePolicy) -> Iterable[_Issue]:
    for name in model.wan:
        fields = model.interfaces[name]
        protocols = [service for service in _ADMIN if service in fields.get("allowaccess", ())]
        if protocols:
            ip = interface_ip(fields)
            yield _Issue(
                "firewall.wan-admin-access", "Administrative access enabled on a WAN interface",
                Severity.HIGH, str(ip) if ip else None,
                (f"Interface {name}", "Configured protocols " + ", ".join(protocols),
                 "Local-in policies, trusted hosts and management port settings may restrict access."),
                "Move management access to a dedicated management network and review local-in restrictions.",
                interface=name,
            )
    for policy_id, fields in model.policies.items():
        if not re.fullmatch(r"[0-9]{1,10}", policy_id) or setting(fields, "action") != "accept":
            continue
        if not any(model.ingress(fields.get("srcintf", ()), wan) is True for wan in model.wan):
            continue
        if setting(fields, "srcaddr-negate") == "enable" or not includes_all(fields.get("srcaddr", ()), model.groups):
            continue
        disabled = setting(fields, "status") == "disable"
        all_services = setting(fields, "service-negate") != "enable" and includes_all(
            fields.get("service", ()), model.service_groups,
        )
        opens_vip = disabled and _references_vip(model, fields.get("dstaddr", ()))
        if all_services or opens_vip:
            yield _Issue(
                "firewall.disabled-risky-policy" if disabled else "firewall.wan-any-service",
                "Disabled risky WAN accept policy" if disabled else "WAN accept policy allows all sources and services",
                Severity.INFO if disabled else Severity.HIGH, None,
                (f"Policy {policy_id}", "Source all", "Service ALL" if all_services else "Destination contains a VIP",
                 "Configured selectors may narrow actual access."),
                "Remove the unused policy or limit its sources, destinations and services before enabling it."
                if disabled else "Restrict WAN source addresses and enumerate the required destination services.",
                policy_id=policy_id,
            )


def _references_vip(model: FortiGatePolicy, destinations: tuple[str, ...]) -> bool:
    pending = list(destinations)
    seen: set[str] = set()
    while pending:
        name = pending.pop()
        if name in model.vips:
            return True
        if name not in seen:
            seen.add(name)
            group = model.vip_groups.get(name, model.groups.get(name, {}))
            pending.extend(group.get("member", ()))
    return False
