"""Evaluate recorded FortiOS policy intent without probing an endpoint."""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from enum import StrEnum
from ipaddress import ip_address, ip_network

from .fortigate import Fields, FortiGateConfig, FortiGateError
from .targets import Address

_WAN = re.compile(r"wan[0-9]*", re.IGNORECASE)
_PORT = re.compile(r"[0-9]{1,5}(?:-[0-9]{1,5})?")
_BUILTIN_TCP = {"HTTP": 80, "HTTPS": 443, "SSH": 22, "TELNET": 23, "FTP": 21, "RDP": 3389}
_POLICY_CONDITIONS = ("users", "groups", "fsso-groups", "__uncertain__")
_POLICY_NEGATION = ("srcaddr-negate", "dstaddr-negate", "service-negate")
_DYNAMIC_SELECTOR = (*_POLICY_NEGATION, "internet-service", "internet-service6", "match-vip-only")
_DOC_NETWORKS = tuple(ip_network(value) for value in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"))


class ExposureStatus(StrEnum):
    INTERNET = "Internet-exposed"
    POSSIBLE = "Possibly reachable"
    INTERNAL = "Internal only per firewall policy"


@dataclass(frozen=True, slots=True)
class Reachability:
    """Minimal, serializable evidence for a recorded endpoint."""

    status: ExposureStatus
    policy_ids: tuple[str, ...] = ()
    vip_names: tuple[str, ...] = ()
    reasons: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class _Route:
    ip: Address
    port: int
    vip: str | None = None
    uncertainty: str | None = None


def setting(fields: Fields, key: str, default: str = "") -> str:
    values = fields.get(key, ())
    return values[0] if len(values) == 1 else default


def interface_ip(fields: Fields) -> Address | None:
    values = fields.get("ip", ())
    try:
        address = ip_address(values[0]) if values else None
        return address if address is not None and not address.is_unspecified else None
    except ValueError:
        return None


def _span(value: str) -> tuple[Address, Address] | None:
    try:
        first, _, last = value.partition("-")
        low, high = ip_address(first), ip_address(last or first)
    except ValueError:
        return None
    return (low, high) if low.version == high.version and int(low) <= int(high) else None


def _contains(bounds: tuple[Address, Address] | None, ip: Address) -> bool | None:
    if bounds is None:
        return None
    low, high = bounds
    return low.version == ip.version and int(low) <= int(ip) <= int(high)


def _ports(value: str) -> tuple[int, int] | None:
    if not _PORT.fullmatch(value):
        return None
    start, _, end = value.partition("-")
    low, high = int(start), int(end or start)
    return (low, high) if 0 <= low <= high <= 65535 else None


def _network_contains(values: tuple[str, ...], ip: Address) -> bool | None:
    try:
        if not 1 <= len(values) <= 2:
            return None
        return ip in ip_network("/".join(values), strict=False)
    except ValueError:
        return None


def _public_candidate(address: Address) -> bool:
    return (address.is_global and not address.is_multicast) or any(address in network for network in _DOC_NETWORKS)


def includes_all(names: tuple[str, ...], groups: dict[str, Fields]) -> bool:
    """Identify an unconditional ALL member in a chain of simple groups."""
    pending = list(names)
    seen: set[str] = set()
    while pending:
        name = pending.pop()
        if name.casefold() == "all":
            return True
        group = groups.get(name)
        if group and name not in seen and "__uncertain__" not in group and setting(group, "exclude") != "enable":
            seen.add(name)
            pending.extend(group.get("member", ()))
    return False


class FortiGatePolicy:
    """Conservative model of a single export's ingress policies and static VIPs."""

    def __init__(self, config: FortiGateConfig, override: Sequence[str] = ()) -> None:
        self.config = config
        self.interfaces = config.table("system interface")
        self.zones = config.table("system zone")
        self.addresses = config.table("firewall address")
        self.groups = config.table("firewall addrgrp")
        self.vip_groups = config.table("firewall vipgrp")
        self.vips = config.table("firewall vip")
        self.services = config.table("firewall service custom")
        self.service_groups = config.table("firewall service group")
        self.policies = config.table("firewall policy")
        self._overlaps: dict[tuple[str, str], bool] = {}
        if any(name not in self.interfaces for name in override):
            raise FortiGateError("A WAN override was not recorded as an interface in this backup.")
        self.wan = tuple(dict.fromkeys(override)) if override else tuple(
            name for name, fields in self.interfaces.items()
            if setting(fields, "role").casefold() == "wan" or _WAN.fullmatch(name)
        )
        self.warnings = list(config.warnings)
        if any(setting(fields, "type") in {"fqdn", "wildcard-fqdn"} for fields in self.addresses.values()):
            self.warnings.append("FQDN address objects are evaluated without DNS and may leave reachability uncertain.")
        if not self.wan:
            self.warnings.append("No WAN interface could be identified. Specify recorded interface names with --wan-interfaces.")
        self.invalid_policies = any(not re.fullmatch(r"[0-9]{1,10}", name) for name in self.policies)
        if self.invalid_policies:
            self.warnings.append("Some policies have invalid IDs. Policy coverage needs review.")
        self.incomplete = config.unsupported_path or self.invalid_policies or not self.wan

    def ingress(self, names: tuple[str, ...], wan: str) -> bool | None:
        if wan in names or "any" in names:
            return True
        unknown = not names
        for name in names:
            if name in self.zones:
                members = self.zones[name].get("interface", ())
                if wan in members:
                    return None if "__uncertain__" in self.zones[name] else True
                unknown |= not members or "__uncertain__" in self.zones[name]
            elif name not in self.interfaces:
                unknown = True
        return None if unknown else False

    def configured_vips(self, ip: Address) -> tuple[str, ...]:
        """Identify recorded WAN VIP mappings for a host independently of coverage."""
        return tuple(name for name, fields in self.vips.items()
                     if setting(fields, "status") != "disable"
                     and _contains(_span(setting(fields, "mappedip")), ip) is True
                     and any(self.ingress(fields.get("extintf", ("any",)), wan) is not False for wan in self.wan))

    def evaluate(self, ip: Address, protocol: str, port: int) -> Reachability:
        """Classify a single endpoint against enabled policies in file order."""
        confirmed = False
        policy_ids: set[str] = set()
        vip_names: set[str] = set()
        reasons = set(self.warnings) if self.incomplete else set()
        for wan in self.wan:
            for policy_id, route, uncertainty in self._accepted_routes((ip, protocol, port), wan):
                policy_ids.add(policy_id)
                if route.vip:
                    vip_names.add(route.vip)
                reasons.update(uncertainty)
                confirmed |= not uncertainty
        if confirmed and not self.incomplete:
            status = ExposureStatus.INTERNET
        elif policy_ids or self.incomplete:
            status = ExposureStatus.POSSIBLE
        else:
            status = ExposureStatus.INTERNAL
            reasons.add("No matching enabled WAN accept path was found in the modeled policies.")
        return Reachability(status, tuple(sorted(policy_ids, key=int)), tuple(sorted(vip_names)), tuple(sorted(reasons)))

    def _accepted_routes(
        self, endpoint: tuple[Address, str, int], wan: str,
    ) -> Iterator[tuple[str, _Route, set[str]]]:
        ip, protocol, port = endpoint
        preceding_denies: list[tuple[bool | None, Fields]] = []
        for policy_id, policy in self.policies.items():
            if setting(policy, "status") == "disable" or not re.fullmatch(r"[0-9]{1,10}", policy_id):
                continue
            ingress = self.ingress(policy.get("srcintf", ()), wan)
            if ingress is False:
                continue
            if setting(policy, "action", "deny") == "deny":
                preceding_denies.append((ingress, policy))
                continue
            for route in self._destinations(policy, ip, port, protocol, wan):
                service = self._service(policy.get("service", ()), protocol, route.port)
                if service is False and route.uncertainty is None and not self._dynamic(policy):
                    continue
                denied, uncertainty = self._prior_denial(endpoint, wan, route, preceding_denies)
                if denied:
                    continue
                uncertainty.update(self._conditions(policy, route, ingress, service, wan))
                if not route.vip and not _public_candidate(route.ip):
                    uncertainty.add("Non-public destination requires verification of upstream routing or NAT.")
                yield policy_id, route, uncertainty

    def _prior_denial(
        self, endpoint: tuple[Address, str, int], wan: str, route: _Route,
        preceding_denies: list[tuple[bool | None, Fields]],
    ) -> tuple[bool, set[str]]:
        ip, protocol, port = endpoint
        uncertainty: set[str] = set()
        for ingress, earlier in preceding_denies:
            if route.vip:
                if setting(earlier, "match-vip") != "disable":
                    uncertainty.add("An earlier deny policy may affect the VIP path.")
                continue
            for target in self._destinations(earlier, ip, port, protocol, wan):
                service = self._service(earlier.get("service", ()), protocol, target.port)
                if service is False and not self._dynamic(earlier):
                    continue
                if target.vip is None and not self._conditions(earlier, target, ingress, service, wan):
                    return True, uncertainty
                uncertainty.add("An earlier deny policy may affect this path.")
        return False, uncertainty

    def _dynamic(self, fields: Fields) -> bool:
        return any(setting(fields, key) == "enable" for key in _DYNAMIC_SELECTOR)

    def _conditions(self, fields: Fields, route: _Route, ingress: bool | None, service: bool | None, wan: str) -> set[str]:
        reasons = set()
        if route.uncertainty:
            reasons.add(route.uncertainty)
        if ingress is None or "__uncertain__" in self.interfaces.get(wan, {}):
            reasons.add("Ingress interface or zone membership is uncertain.")
        if setting(self.interfaces.get(wan, {}), "status") == "down":
            reasons.add("The WAN interface is recorded administratively down.")
        if setting(fields, "schedule") != "always":
            reasons.add("Policy schedule is conditional or missing.")
        if not includes_all(fields.get("srcaddr", ()), self.groups):
            reasons.add("Source addresses may restrict internet traffic.")
        if self._dynamic(fields) or any(setting(fields, key) == "enable" for key in (
            "internet-service-src", "internet-service6-src", "ztna-status",
        )) or any(
            key in fields for key in _POLICY_CONDITIONS
        ) or setting(fields, "action", "deny") not in {"accept", "deny"}:
            reasons.add("Policy has unsupported selectors or identity restrictions.")
        if service is not True:
            reasons.add("Service or source-port matching is uncertain.")
        if not self._connected(fields.get("dstintf", ()), route.ip):
            reasons.add("The egress path is not established by a recorded destination subnet.")
        return reasons

    def _connected(self, names: tuple[str, ...], ip: Address) -> bool:
        interfaces = [member for name in names for member in self.zones.get(name, {}).get("interface", (name,))]
        return any(
            "__uncertain__" not in fields and setting(fields, "status") != "down"
            and _network_contains(fields.get("ip", ()), ip) is True
            for interface in interfaces if (fields := self.interfaces.get(interface))
        )

    def _destinations(self, fields: Fields, ip: Address, port: int, protocol: str, wan: str) -> list[_Route]:
        if self._dynamic(fields):
            return [_Route(ip, port, uncertainty="Policy destination or service selectors require manual review.")]
        routes = []
        names = fields.get("dstaddr", ())
        pending: list[tuple[str, frozenset[str]]] = [(name, frozenset()) for name in names]
        if not names:
            return [_Route(ip, port, uncertainty="No destination objects were recorded.")]
        visited = 0
        while pending:
            name, trail = pending.pop()
            visited += 1
            if name in trail or visited > 4096:
                routes.append(_Route(ip, port, uncertainty="Destination group could not be fully resolved."))
                if visited > 4096:
                    break
                continue
            group = self.groups.get(name, self.vip_groups.get(name))
            if group is not None:
                members, uncertainty = self._destination_group(name, group, wan)
                if uncertainty:
                    routes.append(_Route(ip, port, uncertainty=uncertainty))
                pending.extend((member, trail | {name}) for member in members)
            else:
                route = self._vip(name, ip, port, protocol, wan) if name in self.vips else self._direct_route(name, ip, port)
                if route is not None:
                    routes.append(route)
        return routes

    def _direct_route(self, name: str, ip: Address, port: int) -> _Route | None:
        matched = self._address(name, ip)
        if matched is False:
            return None
        return _Route(ip, port, uncertainty=None if matched else "Destination address is dynamic, unsupported, or missing.")

    def _destination_group(self, name: str, group: Fields, wan: str) -> tuple[tuple[str, ...], str | None]:
        binding = self.ingress(group.get("interface", ("any",)), wan) if name in self.vip_groups else True
        if binding is False:
            return (), None
        members = group.get("member", ())
        if not members or "__uncertain__" in group or setting(group, "exclude") == "enable":
            return (), "Destination group has exclusions or missing members."
        if binding is None:
            return (), "VIP group interface binding is uncertain."
        return members, None

    def _address(self, name: str, ip: Address) -> bool | None:
        if name.casefold() == "all":
            return True
        fields = self.addresses.get(name)
        if fields is None or "__uncertain__" in fields:
            return None
        kind = setting(fields, "type", "ipmask")
        if kind == "ipmask":
            return _network_contains(fields.get("subnet", ()), ip)
        if kind == "iprange":
            return _contains(_span(setting(fields, "start-ip") + "-" + setting(fields, "end-ip")), ip)
        return None

    def _vip(self, name: str, ip: Address, port: int, protocol: str, wan: str) -> _Route | None:
        fields = self.vips[name]
        binding = self.ingress(fields.get("extintf", ("any",)), wan)
        if binding is False or setting(fields, "status") == "disable":
            return None
        if setting(fields, "type", "static-nat") != "static-nat":
            return _Route(ip, port, name, "VIP mapping type requires manual review.")
        mapped = _span(setting(fields, "mappedip"))
        external = self._external_span(fields, wan)
        inward = _contains(mapped, ip)
        outward = _contains(external, ip)
        if inward is False and outward is False:
            return None
        uncertainty = _vip_address_uncertainty(fields, binding, mapped, external)
        translated = mapped[0] if mapped and outward else ip
        if setting(fields, "portforward") == "enable":
            translation = _translate_port(fields, protocol, port, bool(outward), uncertainty)
            if translation is None:
                return None
            port, uncertainty, invalid = translation
            if invalid:
                return _Route(translated, port, name, uncertainty)
        if self._vip_overlap(name, wan):
            uncertainty = "VIP has an overlapping external mapping."
        return _Route(translated, port, name, uncertainty)

    def _external_span(self, fields: Fields, wan: str) -> tuple[Address, Address] | None:
        external = _span(setting(fields, "extip"))
        if external and external[0] == external[1] and external[0].is_unspecified:
            wan_address = interface_ip(self.interfaces[wan])
            return (wan_address, wan_address) if wan_address and wan_address.version == external[0].version else None
        return external

    def _vip_overlap(self, name: str, wan: str) -> bool:
        key = name, wan
        if key not in self._overlaps:
            fields = self.vips[name]
            bounds = _span(setting(fields, "extip"))
            self._overlaps[key] = bool(bounds and any(
                other_name != name
                and setting(other, "status") != "disable"
                and self.ingress(other.get("extintf", ("any",)), wan) is not False
                and _overlapping_vips(fields, bounds, other)
                for other_name, other in self.vips.items()
            ))
        return self._overlaps[key]

    def _service(self, names: tuple[str, ...], protocol: str, port: int) -> bool | None:
        pending: list[tuple[str, frozenset[str]]] = [(name, frozenset()) for name in names]
        unknown = not names
        visited = 0
        while pending:
            name, trail = pending.pop()
            visited += 1
            if visited > 4096:
                return None
            if name in trail:
                unknown = True
            elif name.casefold() == "all":
                return True
            elif (group := self.service_groups.get(name)) is not None:
                if not group.get("member") or "__uncertain__" in group:
                    unknown = True
                else:
                    pending.extend((member, trail | {name}) for member in group["member"])
            elif (fields := self.services.get(name)) is not None:
                match = _custom_service(fields, protocol, port)
                if match is True:
                    return True
                unknown |= match is None
            else:
                builtin_port = _BUILTIN_TCP.get(name.upper())
                if protocol == "tcp" and builtin_port == port:
                    return True
                unknown |= builtin_port is None
        return None if unknown else False


def _custom_service(fields: Fields, protocol: str, port: int) -> bool | None:
    if any(key in fields for key in ("__uncertain__", "iprange", "fqdn", "protocol-number")):
        return None
    if setting(fields, "protocol", "TCP/UDP/SCTP") != "TCP/UDP/SCTP":
        return None
    unknown = False
    for value in fields.get(f"{protocol}-portrange", ()):
        destination, colon, _source = value.partition(":")
        bounds = _ports(destination)
        if bounds is None:
            unknown = True
        elif bounds[0] <= port <= bounds[1]:
            if not colon:
                return True
            unknown = True
    return None if unknown else False


def _vip_address_uncertainty(
    fields: Fields, binding: bool | None, mapped: tuple[Address, Address] | None, external: tuple[Address, Address] | None,
) -> str | None:
    if mapped and mapped[0] != mapped[1]:
        return "VIP has a mapped address range requiring manual review."
    if external and not _public_candidate(external[0]):
        return "VIP external address requires verification of upstream routing or NAT."
    if (binding is None or not mapped or not external or "__uncertain__" in fields
            or fields.get("src-filter") or fields.get("service")):
        return "VIP uses an unsupported mapping, filter, or interface binding."
    return None


def _translate_port(
    fields: Fields, protocol: str, port: int, outward: bool, uncertainty: str | None,
) -> tuple[int, str | None, bool] | None:
    vip_protocol = setting(fields, "protocol", "tcp")
    if vip_protocol not in {"tcp", "udp", "sctp"}:
        uncertainty = "VIP protocol requires manual review."
    elif vip_protocol != protocol:
        return None
    incoming = _ports(setting(fields, "extport"))
    outgoing = _ports(setting(fields, "mappedport"))
    if not incoming or not outgoing:
        return port, "VIP port translation requires manual review.", False
    length = incoming[1] - incoming[0]
    if outgoing[0] == outgoing[1]:
        outgoing = (outgoing[0], outgoing[0] + length)
    span = incoming if outward else outgoing
    if not span[0] <= port <= span[1] and uncertainty is None:
        return None
    if length != outgoing[1] - outgoing[0]:
        uncertainty = "VIP port ranges require manual review."
    elif outward:
        port = outgoing[0] + port - incoming[0]
    if not 1 <= port <= 65535 or outgoing[1] > 65535:
        return min(max(port, 1), 65535), "VIP has an invalid translated port range.", True
    return port, uncertainty, False


def _overlapping_vips(fields: Fields, bounds: tuple[Address, Address], other: Fields) -> bool:
    outside = _span(setting(other, "extip"))
    if outside and int(outside[0]) and int(bounds[0]) and (
        outside[0].version != bounds[0].version or int(outside[0]) > int(bounds[1]) or int(bounds[0]) > int(outside[1])
    ):
        return False
    if setting(other, "portforward") != "enable" or setting(fields, "portforward") != "enable":
        return True
    if setting(other, "protocol", "tcp") != setting(fields, "protocol", "tcp"):
        return False
    left, right = _ports(setting(fields, "extport")), _ports(setting(other, "extport"))
    return not left or not right or max(left[0], right[0]) <= min(left[1], right[1])
