"""Import previously collected asset and service evidence from local files.

JSON uses an object with a ``hosts`` array. Each host has an ``ip`` and may
include ``status``, ``hostnames``, and ``services``. Each service has a numeric
``port`` and a ``state``. The optional fields follow the evidence classes below.
Nmap XML supplies explicitly listed port states and service identification.
Absent observations remain unknown, including ports omitted from Nmap XML.
"""

from __future__ import annotations

import json
import re
import shlex
from codecs import iterdecode
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, replace
from ipaddress import ip_address
from math import isfinite
from pathlib import Path
from typing import BinaryIO, Literal, TypeAlias, cast

# Element is used for annotations only.
from xml.etree.ElementTree import Element  # nosec B405

from .nmap_evidence import port_observations
from .targets import Address, TargetScope
from .xml_input import parse_scan_xml

HostStatus: TypeAlias = Literal["up", "down", "unknown", "skipped"]
Transport: TypeAlias = Literal["tcp", "udp", "sctp"]
PortState: TypeAlias = Literal[
    "open", "closed", "filtered", "unfiltered", "open|filtered", "closed|filtered", "unknown"
]

_HOST_STATES = {"up", "down", "unknown", "skipped"}
_TRANSPORTS = {"tcp", "udp", "sctp"}
_PORT_STATES = {
    "open", "closed", "filtered", "unfiltered", "open|filtered", "closed|filtered", "unknown"
}
_MAX_INPUT_BYTES = 64 * 1024 * 1024
_MAC = re.compile(r"(?:[0-9a-f]{12}|[0-9a-f]{2}(?::[0-9a-f]{2}){5}|[0-9a-f]{2}(?:-[0-9a-f]{2}){5})", re.IGNORECASE)
_NMAP_FLAGS = {"-sS", "-sT", "-sU", "-sV", "-sC", "-Pn", "-sn", "-n", "-6", "--open", "--version-light", "--version-all"}
_PORT_SPEC = re.compile(r"(?:[TUSP]:)?\d+(?:-\d+)?(?:,(?:[TUSP]:)?\d+(?:-\d+)?)*")
_SCRIPTS = {"ssl-cert", "ssl-enum-ciphers", "http-headers", "http-title"}


class InventoryError(ValueError):
    """The inventory file could not be read or has an invalid document structure."""


@dataclass(frozen=True, slots=True)
class ServiceEvidence:
    """One explicit port observation and its available service metadata.

    Confidence uses Nmap's 0–10 scale. HTTP and TLS objects carry observations
    from JSON producers or supported Nmap script output.
    """

    port: int
    state: PortState
    protocol: Transport = "tcp"
    name: str | None = None
    product: str | None = None
    version: str | None = None
    extra_info: str | None = None
    tunnel: str | None = None
    identification_method: str | None = None
    confidence: int | None = None
    cpes: tuple[str, ...] = ()
    http: Mapping[str, object] | None = None
    tls: Mapping[str, object] | None = None
    banner: str | None = None


@dataclass(frozen=True, slots=True)
class DeviceEvidence:
    """Offline identifiers and any device label supported by those observations."""

    mac: str | None = None
    vendor: str | None = None
    locally_administered: bool = False
    label: str | None = None
    reasons: tuple[str, ...] = ()


def recorded_device(mac: str | None, vendor: str | None) -> DeviceEvidence | None:
    """Read a MAC and its supplied vendor, avoiding attribution for local MACs."""
    vendor = vendor.strip() if vendor else ""
    if mac is None or not _MAC.fullmatch(mac.strip()):
        return DeviceEvidence(vendor=vendor) if vendor and not mac else None
    digits = mac.strip().replace(":", "").replace("-", "").upper()
    octets = [digits[index:index + 2] for index in range(0, 12, 2)]
    if int(octets[0], 16) & 1 or not int(digits, 16):
        return None
    local = bool(int(octets[0], 16) & 2)
    return DeviceEvidence(":".join(octets), vendor or None if not local else None, local)


@dataclass(frozen=True, slots=True)
class HostEvidence:
    """Observations associated with one primary IP address."""

    ip: Address
    status: HostStatus = "unknown"
    hostnames: tuple[str, ...] = ()
    services: tuple[ServiceEvidence, ...] = ()
    device: DeviceEvidence | None = None


@dataclass(frozen=True, slots=True)
class Inventory:
    """Imported hosts and diagnostic messages in input order."""

    source: Path
    hosts: tuple[HostEvidence, ...]
    warnings: tuple[str, ...] = ()
    nmap_options: tuple[str, ...] = ()

    def in_scope(self, scope: TargetScope) -> Inventory:
        """Select host observations by primary IP while retaining import warnings."""
        return replace(self, hosts=tuple(host for host in self.hosts if scope.contains(host.ip)))


def load_inventory(path: str | Path) -> Inventory:
    """Load a UTF-8 JSON inventory or Nmap XML file by its extension."""
    source = Path(path)
    suffix = source.suffix.lower()
    if suffix not in {".json", ".xml"}:
        raise InventoryError(f"{source}: expected a .json or .xml inventory file")
    try:
        with source.open("rb") as stream:
            if suffix == ".xml":
                attributes: dict[str, str] = {}
                xml_hosts = parse_scan_xml(iterdecode(_bounded_chunks(stream), "utf-8-sig"), attributes.update)
                inventory = _import_records(source, (_nmap_record(host) for host in xml_hosts))
                return replace(inventory, nmap_options=_nmap_options(attributes))
            data = stream.read(_MAX_INPUT_BYTES + 1)
        if len(data) > _MAX_INPUT_BYTES:
            raise InventoryError(f"{source}: inventory files are limited to 64 MiB")
        content = data.decode("utf-8-sig")
    except (OSError, UnicodeError) as exc:
        raise InventoryError(f"{source}: cannot read inventory: {exc}") from exc

    except (ValueError, RecursionError) as exc:
        raise InventoryError(f"{source}: invalid inventory document: {exc}") from exc
    try:
        return _import_records(source, _json_records(content))
    except (ValueError, RecursionError) as exc:
        raise InventoryError(f"{source}: invalid inventory document: {exc}") from exc


def _bounded_chunks(stream: BinaryIO) -> Iterator[bytes]:
    total = 0
    while chunk := stream.read(64 * 1024):
        total += len(chunk)
        if total > _MAX_INPUT_BYTES:
            raise InventoryError("inventory files are limited to 64 MiB")
        yield chunk


def _json_records(content: str) -> Iterable[object]:
    document = _object(json.loads(content, parse_float=_finite_float, parse_constant=_finite_float), "document")
    return _array(document.get("hosts"), "hosts")


def _finite_float(value: str) -> float:
    parsed = float(value)
    if not isfinite(parsed):
        raise InventoryError("JSON numbers must be finite")
    return parsed


def _nmap_record(host: Element) -> dict:
    status = host.find("status")
    mac = host.find("address[@addrtype='mac']")
    address = next(
        (node.get("addr") for node in host.findall("address") if node.get("addrtype") in {"ipv4", "ipv6"}),
        None,
    )
    return {
        "ip": address,
        "status": status.get("state", "unknown") if status is not None else "unknown",
        "hostnames": [node.get("name") for node in host.findall("hostnames/hostname")],
        "services": [_nmap_service(port) for port in host.findall("ports/port")],
        "device": recorded_device(mac.get("addr"), mac.get("vendor")) if mac is not None else None,
    }


def _nmap_options(attributes: Mapping[str, str]) -> tuple[str, ...]:
    """Keep coverage-relevant options and omit raw arguments and credentials."""
    try:
        tokens = shlex.split(attributes.get("args", ""))
    except ValueError:
        tokens = []
    options = {token for token in tokens if token in _NMAP_FLAGS}
    for index, option in enumerate(tokens):
        following = tokens[index + 1] if index + 1 < len(tokens) else ""
        if option.startswith("-p") and not option.startswith("--"):
            ports = option[2:] or following
            if len(ports) <= 512 and _PORT_SPEC.fullmatch(ports):
                options.add(f"-p {ports}")
        if option == "--top-ports" or option.startswith("--top-ports="):
            count = option.partition("=")[2] or following
            if re.fullmatch(r"[0-9]{1,5}", count):
                options.add(f"--top-ports {count}")
        if option == "--script" or option.startswith("--script="):
            names = (option.partition("=")[2] or following).split(",")
            options.update(f"--script {name}" for name in names if name in _SCRIPTS)
    return tuple(sorted(options))


def _nmap_service(port: Element) -> dict[str, object]:
    state = port.find("state")
    record: dict[str, object] = {
        "port": _xml_integer(port.get("portid"), max_digits=5),
        "protocol": port.get("protocol"),
        "state": state.get("state") if state is not None else None,
    }
    service = port.find("service")
    if service is not None:
        record.update(
            name=service.get("name"),
            product=service.get("product"),
            version=service.get("version"),
            extra_info=service.get("extrainfo"),
            tunnel=service.get("tunnel"),
            identification_method=service.get("method"),
            confidence=_xml_integer(service.get("conf"), max_digits=2),
            cpes=[cpe.text for cpe in service.findall("cpe") if cpe.text],
        )
    record.update(port_observations(port, service))
    return record


def _xml_integer(value: str | None, *, max_digits: int) -> int | str | None:
    if value is not None and len(value) <= max_digits and value.isascii() and value.isdecimal():
        return int(value)
    return value


def _import_records(source: Path, records: Iterable[object]) -> Inventory:
    hosts: list[HostEvidence] = []
    warnings: list[str] = []
    for index, record in enumerate(records):
        location = f"hosts[{index}]"
        try:
            host = _object(record, "host")
            ip_text = _required_text(host.get("ip"), "ip")
            if "%" in ip_text:
                raise InventoryError("ip must be an address without an IPv6 zone identifier")
            address = ip_address(ip_text)
            status = _choice(host.get("status", "unknown"), _HOST_STATES, "status")
            hostnames = _text_array(host.get("hostnames", []), "hostnames")
        except ValueError as exc:
            warnings.append(f"{location}: {exc}")
            continue

        services = _import_services(host.get("services", []), location, warnings)
        device = host.get("device")
        hosts.append(HostEvidence(address, cast(HostStatus, status), hostnames, services,
                                  device if isinstance(device, DeviceEvidence) else None))
    return Inventory(source, tuple(hosts), tuple(warnings))


def _import_services(
    records: object, location: str, warnings: list[str]
) -> tuple[ServiceEvidence, ...]:
    try:
        entries = _array(records, "services")
    except InventoryError as exc:
        warnings.append(f"{location}: {exc}")
        return ()

    services: list[ServiceEvidence] = []
    for index, entry in enumerate(entries):
        try:
            services.append(_parse_service(entry))
        except InventoryError as exc:
            warnings.append(f"{location}.services[{index}]: {exc}")
    return tuple(services)


def _parse_service(entry: object) -> ServiceEvidence:
    service = _object(entry, "service")
    protocol = _choice(service.get("protocol", "tcp"), _TRANSPORTS, "protocol")
    state = _choice(service.get("state"), _PORT_STATES, "state")
    confidence = service.get("confidence")
    http = service.get("http")
    tls = service.get("tls")
    return ServiceEvidence(
        port=_bounded_int(service.get("port"), "port", 1, 65535),
        state=cast(PortState, state),
        protocol=cast(Transport, protocol),
        name=_optional_text(service.get("name"), "name"),
        product=_optional_text(service.get("product"), "product"),
        version=_optional_text(service.get("version"), "version"),
        extra_info=_optional_text(service.get("extra_info"), "extra_info"),
        tunnel=_optional_text(service.get("tunnel"), "tunnel"),
        identification_method=_optional_text(
            service.get("identification_method"), "identification_method"
        ),
        confidence=_bounded_int(confidence, "confidence", 0, 10) if confidence is not None else None,
        cpes=_text_array(service.get("cpes", []), "cpes"),
        http=_object(http, "http") if http is not None else None,
        tls=_object(tls, "tls") if tls is not None else None,
        banner=_optional_text(service.get("banner"), "banner", preserve_whitespace=True),
    )


def _object(value: object, name: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise InventoryError(f"{name} must be an object")
    return value


def _array(value: object, name: str) -> list[object]:
    if not isinstance(value, list):
        raise InventoryError(f"{name} must be an array")
    return value


def _required_text(value: object, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise InventoryError(f"{name} must be a nonempty string")
    return value.strip()


def _optional_text(value: object, name: str, *, preserve_whitespace: bool = False) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise InventoryError(f"{name} must be a string")
    if preserve_whitespace:
        return value
    return value.strip() or None


def _text_array(value: object, name: str) -> tuple[str, ...]:
    return tuple(_required_text(entry, name) for entry in _array(value, name))


def _choice(value: object, choices: set[str], name: str) -> str:
    if not isinstance(value, str) or value not in choices:
        raise InventoryError(f"{name} must be one of {', '.join(sorted(choices))}")
    return value


def _bounded_int(value: object, name: str, minimum: int, maximum: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not minimum <= value <= maximum:
        raise InventoryError(f"{name} must be an integer between {minimum} and {maximum}")
    return value
