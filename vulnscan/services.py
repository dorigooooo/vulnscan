"""Normalize imported services and assess recorded configuration evidence."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from enum import StrEnum

from .inventory import HostEvidence, ServiceEvidence, Transport
from .targets import Address


class Severity(StrEnum):
    """Severity labels shared by assessment reports."""

    INFO = "Info"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


class Exposure(StrEnum):
    """Assessment context selected by the operator."""

    INTERNAL = "internal"
    EXTERNAL = "external"


@dataclass(frozen=True, slots=True)
class ConfigurationFinding:
    """A configuration observation tied to a single service endpoint."""

    ip: Address
    port: int
    protocol: Transport
    rule_id: str
    title: str
    severity: Severity
    evidence: tuple[str, ...]
    remediation: str
    product: str | None = None
    version: str | None = None


@dataclass(frozen=True, slots=True)
class NormalizedService:
    """Service identity derived from identification evidence, independent of port."""

    name: str | None
    application: str | None
    product: str | None
    version: str | None
    cpes: tuple[str, ...]
    identification_method: str | None
    confidence: int | None
    tls_recorded: bool


_ALIASES = {
    "https": "http",
    "http-proxy": "http",
    "ftps": "ftp",
    "ms-wbt-server": "rdp",
    "ms-sql-s": "mssql",
    "ms-sql": "mssql",
    "mariadb": "mysql",
    "postgres": "postgresql",
    "mongod": "mongodb",
    "microsoft-ds": "smb",
    "smb1": "smbv1",
    "smb 1.0": "smbv1",
    "snmp v1": "snmpv1",
    "snmp v2": "snmpv2c",
    "snmp v2c": "snmpv2c",
    "snmpv2": "snmpv2c",
}

_PRODUCT_APPLICATIONS = {
    "elasticsearch": "elasticsearch",
    "mariadb": "mysql",
    "microsoft sql server": "mssql",
    "mongodb": "mongodb",
    "mysql": "mysql",
    "postgresql": "postgresql",
    "redis": "redis",
    "redis key-value store": "redis",
}


def normalize_service(service: ServiceEvidence) -> NormalizedService:
    """Normalize recognized aliases and preserve reported product and version text.

    An identification method of ``table`` denotes a label derived from the port
    number. Such labels are kept for display and excluded from identity matching.
    The imports may also supply identities with no recorded method.
    """
    name = _normalized_text(service.name)
    method = _normalized_text(service.identification_method)
    tunnel = _normalized_text(service.tunnel)
    tls_recorded = tunnel in {"ssl", "tls"}
    if method == "table":
        return NormalizedService(name, None, None, None, (), method, service.confidence, tls_recorded)

    label = name or ""
    if label.startswith(("ssl/", "tls/")):
        tls_recorded = True
        label = label.split("/", 1)[1]
    tls_recorded = tls_recorded or label in {"https", "ftps"}
    canonical = _ALIASES.get(label, label)
    if canonical in {"", "unknown", "tcpwrapped", "http"}:
        canonical = _PRODUCT_APPLICATIONS.get(_normalized_text(service.product) or "", canonical)
    application = None if canonical in {"", "unknown", "tcpwrapped"} else canonical

    return NormalizedService(
        name=name,
        application=application,
        product=service.product,
        version=service.version,
        cpes=tuple(dict.fromkeys(service.cpes)),
        identification_method=method,
        confidence=service.confidence,
        tls_recorded=tls_recorded,
    )


def _normalized_text(value: str | None) -> str | None:
    if value is None:
        return None
    return " ".join(value.casefold().split()) or None


@dataclass(frozen=True, slots=True)
class ConfigurationRule:
    """Metadata and finding construction for an evidence-based rule."""

    rule_id: str
    title: str
    severity: Severity
    remediation: str
    external_severity: Severity | None = None

    def observe(
        self, host: HostEvidence, service: ServiceEvidence, *evidence: str, exposure: Exposure
    ) -> ConfigurationFinding:
        severity = self.severity
        if exposure == Exposure.EXTERNAL and self.external_severity is not None:
            severity = self.external_severity
        return ConfigurationFinding(
            ip=host.ip,
            port=service.port,
            protocol=service.protocol,
            rule_id=self.rule_id,
            title=self.title,
            severity=severity,
            evidence=(*evidence, f"Assessment exposure: {exposure.value}"),
            remediation=self.remediation,
            product=service.product,
            version=service.version,
        )


_TELNET = ConfigurationRule(
    "service.telnet", "Telnet listener observed", Severity.HIGH,
    "Disable Telnet and use SSH from an authorized management network.",
)
_FTP = ConfigurationRule(
    "service.ftp", "FTP listener without a recorded TLS tunnel", Severity.MEDIUM,
    "Replace FTP with SFTP or require TLS for authentication and transfers.",
)
_LEGACY_SNMP = ConfigurationRule(
    "service.legacy-snmp", "Legacy SNMP version observed", Severity.MEDIUM,
    "Disable SNMPv1 and SNMPv2c. Use SNMPv3 with authentication and privacy.",
)
_SMB1 = ConfigurationRule(
    "service.smbv1", "SMBv1 observed", Severity.HIGH,
    "Disable SMBv1 after migrating dependent systems to a supported SMB version.",
)
_SERVICE_RULES = {
    "telnet": _TELNET,
    "ftp": _FTP,
    "snmpv1": _LEGACY_SNMP,
    "snmpv2c": _LEGACY_SNMP,
    "smbv1": _SMB1,
}

_DATABASES = {
    "mysql": "MySQL-compatible",
    "postgresql": "PostgreSQL",
    "mssql": "Microsoft SQL Server",
    "mongodb": "MongoDB",
    "redis": "Redis",
    "elasticsearch": "Elasticsearch",
}
_REMOTE_ACCESS = {"rdp": "RDP", "vnc": "VNC"}
_MEDIUM_LISTENERS = {"redis", "elasticsearch", "mongodb", "vnc"}
_LISTENER_RULES = {
    **{
        application: ConfigurationRule(
            f"service.listener.{application}", f"{name} listener observed",
            Severity.MEDIUM if application in _MEDIUM_LISTENERS else Severity.LOW,
            "Restrict the listener to approved application or management networks and verify "
            "authentication and transport encryption.",
            external_severity=Severity.HIGH,
        )
        for application, name in _DATABASES.items()
    },
    **{
        application: ConfigurationRule(
            f"service.listener.{application}", f"{name} listener observed",
            Severity.MEDIUM if application in _MEDIUM_LISTENERS else Severity.LOW,
            "Restrict access to approved management networks or an authenticated remote access "
            "gateway. Disable the service where it is unused.",
            external_severity=Severity.HIGH,
        )
        for application, name in _REMOTE_ACCESS.items()
    },
}

_HTTP_ADMIN = ConfigurationRule(
    "http.admin-over-http", "Administration interface served over HTTP", Severity.HIGH,
    "Serve the administration interface over HTTPS and restrict access to approved management networks.",
)
_HSTS = ConfigurationRule(
    "http.missing-hsts", "HTTPS response missing Strict-Transport-Security", Severity.LOW,
    "Configure Strict-Transport-Security after confirming the affected hostname supports HTTPS.",
)
_NOSNIFF = ConfigurationRule(
    "http.missing-nosniff", "HTTP response missing X-Content-Type-Options", Severity.INFO,
    "Set X-Content-Type-Options to nosniff and serve accurate Content-Type values.",
)
_CSP = ConfigurationRule(
    "http.missing-csp", "HTML response missing Content-Security-Policy", Severity.LOW,
    "Develop and test a Content-Security-Policy appropriate for the application.",
)
_FRAME_POLICY = ConfigurationRule(
    "http.missing-frame-policy", "HTML response missing a framing policy", Severity.INFO,
    "Set a Content-Security-Policy frame-ancestors directive appropriate for allowed embedders.",
)


def configuration_findings(
    host: HostEvidence, *, exposure: Exposure | str = Exposure.INTERNAL
) -> tuple[ConfigurationFinding, ...]:
    """Report configuration observations once per endpoint and rule.

    Listener findings describe visibility from the collection point. External
    exposure rates the supported database and remote-access listeners High.
    Only ports explicitly recorded open qualify. HTTP checks accept the recorded ``http``
    object with an optional ``scheme`` of ``http`` or ``https``. ``admin_panel``
    set to true records that the management interface was actually served.
    Missing-header checks require ``headers_complete`` set to true and a
    ``headers`` object containing response header names and string values.
    """
    context = Exposure(exposure)
    findings: dict[tuple[Transport, int, str], ConfigurationFinding] = {}
    for service in host.services:
        if service.state != "open":
            continue
        identity = normalize_service(service)
        for finding in _service_findings(host, service, identity, context):
            findings.setdefault((service.protocol, service.port, finding.rule_id), finding)
    return tuple(findings.values())


def _service_findings(
    host: HostEvidence, service: ServiceEvidence, identity: NormalizedService, exposure: Exposure
) -> Iterator[ConfigurationFinding]:
    application = identity.application
    if application is not None:
        rule = _LISTENER_RULES.get(application) or _SERVICE_RULES.get(application)
        tunneled_plaintext = identity.tls_recorded and application in {"telnet", "ftp"}
        if rule is not None and not tunneled_plaintext:
            yield rule.observe(
                host, service, "Port state: open", f"Service identity: {application}", exposure=exposure
            )

    if service.http is not None and service.protocol == "tcp":
        for rule, evidence in _http_observations(service.http, identity):
            yield rule.observe(host, service, evidence, exposure=exposure)


def _http_observations(
    http: Mapping[str, object], identity: NormalizedService
) -> Iterator[tuple[ConfigurationRule, str]]:
    scheme = http.get("scheme")
    if isinstance(scheme, str):
        scheme = scheme.strip().casefold()
    if scheme is None and identity.tls_recorded:
        scheme = "https"

    if scheme == "http" and http.get("admin_panel") is True:
        yield _HTTP_ADMIN, "Imported evidence records an administration interface served over HTTP."

    headers = recorded_http_headers(http)
    if headers is None:
        return
    if scheme == "https" and "strict-transport-security" not in headers:
        yield _HSTS, "The recorded HTTPS response headers did not include Strict-Transport-Security."
    if "x-content-type-options" not in headers:
        yield _NOSNIFF, "The recorded response headers did not include X-Content-Type-Options."

    media_type = headers.get("content-type", "").split(";", 1)[0].strip().casefold()
    if media_type not in {"text/html", "application/xhtml+xml"}:
        return
    if "content-security-policy" not in headers:
        yield _CSP, "The recorded HTML response headers did not include Content-Security-Policy."
    policy = headers.get("content-security-policy", "")
    has_frame_ancestors = any(
        directive.strip().casefold().split()[:1] == ["frame-ancestors"]
        for directive in policy.replace(",", ";").split(";")
    )
    if "x-frame-options" not in headers and not has_frame_ancestors:
        yield _FRAME_POLICY, "The recorded HTML response had no X-Frame-Options or frame-ancestors directive."


def recorded_http_headers(http: Mapping[str, object]) -> dict[str, str] | None:
    """Return normalized headers when evidence explicitly records a complete response."""
    headers = http.get("headers")
    if http.get("headers_complete") is not True or not isinstance(headers, Mapping):
        return None
    normalized: dict[str, str] = {}
    for name, value in headers.items():
        if not isinstance(name, str) or not name.strip() or not isinstance(value, str):
            return None
        key = name.strip().casefold()
        if key in normalized:
            return None
        normalized[key] = value.strip()
    return normalized
