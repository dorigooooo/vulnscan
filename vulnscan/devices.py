"""Join local device observations and infer cautious labels from recorded signals."""

from __future__ import annotations

import csv
from io import StringIO
from dataclasses import replace
from ipaddress import ip_address
from pathlib import Path

from .inventory import DeviceEvidence, HostEvidence, Inventory, recorded_device
from .targets import Address

_DEVICE_RULES = (
    ("Printer", ("hewlett packard", "hewlett-packard", "brother", "epson", "canon"), {"ipp", "printer", "jetdirect"}),
    ("NAS", ("synology", "qnap"), {"smb", "microsoft-ds", "nfs", "afp"}),
    ("network device", ("cisco", "mikrotik", "ubiquiti", "netgear", "tp-link"), {"http", "https", "ssh"}),
)


def enrich_devices(inventory: Inventory, path: str | Path | None = None) -> Inventory:
    """Merge an Advanced IP Scanner CSV by IP and annotate recorded devices."""
    imported, csv_warnings = _read_csv(Path(path)) if path is not None else ({}, [])
    warnings = [*inventory.warnings, *csv_warnings]
    hosts = []
    present = set()
    for host in inventory.hosts:
        present.add(host.ip)
        supplemental = imported.get(host.ip)
        if supplemental is not None:
            device = _merge(host.device, supplemental.device, host.ip, warnings)
            host = replace(host, device=device, hostnames=tuple(dict.fromkeys((*host.hostnames, *supplemental.hostnames))))
        hosts.append(_label(host))
    hosts.extend(_label(host) for address, host in imported.items() if address not in present)
    return replace(inventory, hosts=tuple(hosts), warnings=tuple(warnings))


def _read_csv(path: Path) -> tuple[dict[Address, HostEvidence], list[str]]:
    try:
        with path.open("rb") as stream:
            raw = stream.read(16 * 1024 * 1024 + 1)
        if len(raw) > 16 * 1024 * 1024:
            raise ValueError("device export exceeds 16 MiB")
        encoding = "utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
        content = raw.decode(encoding).lstrip("\r\n")
        header = content.partition("\n")[0]
        dialect = csv.Sniffer().sniff(header, delimiters=",;\t")
        reader = csv.DictReader(StringIO(content, newline=""), dialect=dialect)
        columns = {name.strip().casefold(): name for name in (reader.fieldnames or [])}
        if not ({"ip", "ip address"} & columns.keys()):
            raise ValueError("device export requires an IP column")
        return _read_rows(reader, columns)
    except (OSError, ValueError, csv.Error) as exc:
        raise ValueError(f"Invalid device export {path}: {exc}") from exc


def _read_rows(reader: csv.DictReader, columns: dict[str, str]) -> tuple[dict[Address, HostEvidence], list[str]]:
    ip_column = columns.get("ip") or columns["ip address"]
    mac_column = columns.get("mac address") or columns.get("mac", "")
    vendor_column = columns.get("manufacturer") or columns.get("vendor", "")
    name_column = columns.get("name") or columns.get("hostname", "")
    hosts: dict[Address, HostEvidence] = {}
    warnings = []
    for row in reader:
        address = (row.get(ip_column) or "").strip()
        try:
            if "%" in address:
                raise ValueError("scoped address")
            ip = ip_address(address)
        except ValueError:
            warnings.append(f"Device CSV row {reader.line_num}: invalid IP address")
            continue
        name = (row.get(name_column) or "").strip()
        device = recorded_device((row.get(mac_column) or "").strip() or None, row.get(vendor_column))
        if ip in hosts:
            warnings.append(f"Device CSV row {reader.line_num}: duplicate IP ignored")
            continue
        hosts[ip] = HostEvidence(ip, hostnames=(name,) if name else (), device=device)
    return hosts, warnings


def _merge(
    first: DeviceEvidence | None, second: DeviceEvidence | None, ip: Address, warnings: list[str]
) -> DeviceEvidence | None:
    if first is None or second is None:
        return first or second
    if first.mac and second.mac and first.mac != second.mac:
        warnings.append(f"Conflicting MAC observations for {ip}; kept the inventory MAC.")
        return first
    return recorded_device(first.mac or second.mac, first.vendor or second.vendor)


def _label(host: HostEvidence) -> HostEvidence:
    device = host.device
    if device is None:
        return host
    if device.locally_administered:
        return replace(host, device=replace(device, reasons=("Locally administered MAC; possibly randomized.",)))
    if not device.vendor:
        return host
    services = {
        service.name.casefold() for service in host.services
        if service.state == "open" and service.name and service.identification_method != "table"
    }
    for label, vendors, signals in _DEVICE_RULES:
        evidence = sorted(services & signals)
        if evidence and any(vendor in device.vendor.casefold() for vendor in vendors):
            return replace(host, device=replace(device, label=f"Likely {label}", reasons=(
                f"Recorded vendor: {device.vendor}", f"Recorded open services: {', '.join(evidence)}",
            )))
    return host
