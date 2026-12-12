"""Evaluate TLS configuration from previously collected service evidence."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from datetime import UTC, datetime

from .inventory import HostEvidence, Transport
from .services import ConfigurationFinding, ConfigurationRule, Exposure, Severity

_TLS_REMEDIATION = "Disable the deprecated protocol version and require TLS 1.2 or later."
_LEGACY_PROTOCOLS = {
    "TLS 1.0": ConfigurationRule(
        "tls.protocol.tls10", "TLS 1.0 supported", Severity.MEDIUM, _TLS_REMEDIATION
    ),
    "TLS 1.1": ConfigurationRule(
        "tls.protocol.tls11", "TLS 1.1 supported", Severity.MEDIUM, _TLS_REMEDIATION
    ),
}
_PROTOCOL_LABELS = {
    "tls1": "TLS 1.0",
    "tlsv1": "TLS 1.0",
    "tls1.0": "TLS 1.0",
    "tlsv1.0": "TLS 1.0",
    "1.0": "TLS 1.0",
    "tls1.1": "TLS 1.1",
    "tlsv1.1": "TLS 1.1",
    "1.1": "TLS 1.1",
}
_EXPIRED = ConfigurationRule(
    "tls.certificate.expired",
    "Recorded server certificate is expired",
    Severity.MEDIUM,
    "Renew and deploy the server certificate and its chain. Verify the certificate served to clients.",
)
_SELF_SIGNED = ConfigurationRule(
    "tls.certificate.self-signed",
    "Self-signed server certificate recorded",
    Severity.LOW,
    "Confirm that clients intentionally trust this certificate or replace it with one issued by "
    "an appropriate trusted CA.",
)


def tls_findings(
    host: HostEvidence,
    *,
    exposure: Exposure | str = Exposure.INTERNAL,
    as_of: datetime | None = None,
) -> tuple[ConfigurationFinding, ...]:
    """Evaluate TLS evidence attached to explicitly open service endpoints.

    ``protocols`` lists versions observed to work. ``expires_at`` is the server
    certificate's ISO 8601 expiry timestamp with a time zone. ``self_signed``
    records an explicit boolean determination for the server certificate.
    Optional ``subject`` and ``issuer`` text provide context. Missing or invalid
    input fields are skipped independently. Expiry uses the supplied aware
    ``as_of`` time or the current UTC time.
    """
    context = Exposure(exposure)
    if as_of is None:
        as_of = datetime.now(UTC)
    if as_of.utcoffset() is None:
        raise ValueError("as_of must include a time zone")
    evaluation_time = as_of.astimezone(UTC)

    findings: dict[tuple[Transport, int, str], ConfigurationFinding] = {}
    for service in host.services:
        if service.state != "open" or service.tls is None:
            continue
        for rule, evidence in _observations(service.tls, evaluation_time):
            key = (service.protocol, service.port, rule.rule_id)
            if key not in findings:
                findings[key] = rule.observe(host, service, *evidence, exposure=context)
    return tuple(findings.values())


def _observations(
    tls: Mapping[str, object], evaluation_time: datetime
) -> Iterator[tuple[ConfigurationRule, tuple[str, ...]]]:
    supported = recorded_legacy_protocols(tls.get("protocols"))
    for protocol, rule in _LEGACY_PROTOCOLS.items():
        if protocol in supported:
            yield rule, (f"Recorded supported protocol: {protocol}",)

    certificate = _certificate_identity(tls)
    expiry = certificate_expiry(tls.get("expires_at"))
    if expiry is not None and evaluation_time > expiry:
        yield _EXPIRED, (
            f"Recorded certificate expiry: {expiry.isoformat()}",
            f"Assessment time: {evaluation_time.isoformat()}",
            *certificate,
        )
    if tls.get("self_signed") is True:
        yield _SELF_SIGNED, ("Imported evidence marks the server certificate as self-signed.", *certificate)


def recorded_legacy_protocols(value: object) -> set[str]:
    """Read recognized TLS 1.0 and 1.1 labels from an observation list."""
    supported: set[str] = set()
    if isinstance(value, (list, tuple)):
        for item in value:
            if isinstance(item, str):
                protocol = _PROTOCOL_LABELS.get("".join(item.casefold().split()))
                if protocol is not None:
                    supported.add(protocol)
    return supported


def certificate_expiry(value: object) -> datetime | None:
    """Parse an explicit timezone-aware expiry timestamp and normalize it to UTC."""
    if not isinstance(value, str):
        return None
    try:
        timestamp = datetime.fromisoformat(value.strip())
        if timestamp.utcoffset() is not None:
            return timestamp.astimezone(UTC)
    except (ValueError, OverflowError):
        return None
    return None


def _certificate_identity(tls: Mapping[str, object]) -> tuple[str, ...]:
    evidence: list[str] = []
    for field in ("subject", "issuer"):
        value = tls.get(field)
        if isinstance(value, str) and value.strip():
            evidence.append(f"Certificate {field}: {value.strip()}")
    return tuple(evidence)
