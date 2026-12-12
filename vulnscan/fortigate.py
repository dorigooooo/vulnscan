"""Read a bounded, allowlisted view of a FortiOS text backup."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path

Fields = dict[str, tuple[str, ...]]
_LIMIT = 32 * 1024 * 1024
_LINE_LIMIT = 1024 * 1024
_EXPORT = "Export a FortiOS-format text backup with Encryption disabled and Password masking enabled if available."
_SECRET = re.compile(r'(?i)(?:^|[\s"\'])ENC(?:\s|$)|-----BEGIN [^-]*(?:PRIVATE KEY|CERTIFICATE)-----')
_FIELDS = {
    "system interface": "ip role allowaccess status type interface vdom",
    "system zone": "interface",
    "firewall address": "type subnet start-ip end-ip fqdn",
    "firewall addrgrp": "member exclude exclude-member",
    "firewall service custom": "protocol protocol-number tcp-portrange udp-portrange sctp-portrange iprange fqdn",
    "firewall service group": "member",
    "firewall vip": "extintf extip mappedip portforward extport mappedport protocol type src-filter service status",
    "firewall vipgrp": "interface member",
    "firewall policy": (
        "name srcintf dstintf srcaddr dstaddr service action status schedule "
        "internet-service internet-service-src srcaddr-negate dstaddr-negate service-negate "
        "users groups fsso-groups match-vip match-vip-only ztna-status internet-service6 internet-service6-src"
    ),
}
_UNSUPPORTED = {
    "vdom": "Multiple VDOMs require a single-VDOM export.",
    "global": "Full multi-VDOM exports require a single-VDOM export.",
    "firewall policy6": "Separate IPv6 policies are unsupported.",
    "firewall vip6": "IPv6 virtual IPs are unsupported.",
    "firewall address6": "Separate IPv6 address objects are unsupported.",
    "firewall addrgrp6": "Separate IPv6 address groups are unsupported.",
    "firewall central-dnat-map": "Central destination NAT requires manual review.",
    "firewall proxy-policy": "Proxy policies require manual review.",
    "firewall local-in-policy": "Local-in policies can restrict firewall administration.",
    "firewall local-in-policy6": "IPv6 local-in policies can restrict firewall administration.",
    "firewall interface-policy": "Interface policies require manual review.",
    "system sdwan": "SD-WAN path selection requires manual review.",
    "system virtual-wan-link": "SD-WAN path selection requires manual review.",
}


class FortiGateError(ValueError):
    """The backup is unreadable, encrypted, or malformed."""


@dataclass(frozen=True, slots=True)
class FortiGateConfig:
    """Approved object fields and generic warnings with no source text."""

    objects: dict[str, dict[str, Fields]]
    warnings: tuple[str, ...]
    unsupported_path: bool

    def table(self, section: str) -> dict[str, Fields]:
        """Return the retained objects for one supported CLI section."""
        return self.objects.get(section, {})


@dataclass(slots=True)
class _Block:
    section: str
    retained: bool = False
    active: str | None = None
    fields: Fields = field(default_factory=dict)


def _quote_state(line: str, quote: str) -> str:
    escaped = False
    for char in line:
        if escaped:
            escaped = False
        elif char == "\\" and quote != "'":
            escaped = True
        elif quote:
            if char == quote:
                quote = ""
        elif char in ('"', "'"):
            quote = char
    return quote


def load_fortigate(path: str | Path) -> FortiGateConfig:
    """Read only allowed fields. Sensitive lines are never tokenized or retained."""
    objects: dict[str, dict[str, Fields]] = {}
    warnings: set[str] = set()
    unsupported = False
    blocks: list[_Block] = []
    quote = ""
    pem = False
    total = 0
    number = 0
    saw_config = False
    try:
        with Path(path).open("rb") as stream:
            while raw := stream.readline(_LINE_LIMIT + 1):
                number += 1
                total += len(raw)
                if total > _LIMIT or len(raw) > _LINE_LIMIT:
                    raise FortiGateError("FortiGate backup exceeds the supported size limit.")
                if b"\0" in raw:
                    raise FortiGateError(f"FortiGate backup looks encrypted or binary. {_EXPORT}")
                line = raw.decode("utf-8-sig" if number == 1 else "utf-8").strip()
                if quote:
                    quote = _quote_state(line, quote)
                    continue
                if pem or line.startswith("-----BEGIN "):
                    pem = not line.startswith("-----END ")
                    continue
                if not line or line.startswith("#"):
                    header = line.casefold()
                    if not saw_config and (header.startswith(("#encrypted", "#config-encrypted"))
                                           or re.search(r":(?:enc|encrypted)(?:[:=]|$)", header)):
                        raise FortiGateError(f"FortiGate backup is encrypted. {_EXPORT}")
                    continue
                command, *rest = line.split(None, 1)
                tail = rest[0] if rest else ""
                if not saw_config and command != "config":
                    raise FortiGateError(f"FortiGate backup is encrypted or is not FortiOS text. {_EXPORT}")
                if command == "config":
                    if not tail or len(blocks) >= 64:
                        raise _syntax(number)
                    saw_config = True
                    section = " ".join(tail.split())
                    if section in _UNSUPPORTED:
                        warnings.add(_UNSUPPORTED[section])
                        unsupported |= section not in {"firewall local-in-policy", "firewall local-in-policy6"}
                    if blocks and blocks[-1].retained and blocks[-1].active is not None:
                        blocks[-1].fields["__uncertain__"] = ("yes",)
                        warnings.add("Nested settings inside supported objects require manual review.")
                    blocks.append(_Block(section, not blocks and section in _FIELDS))
                elif command == "edit" and blocks and blocks[-1].active is None and tail:
                    block = blocks[-1]
                    if not block.retained:
                        quote = _quote_state(tail, "")
                        block.active = ""
                        continue
                    if _SECRET.search(tail) or _quote_state(tail, ""):
                        raise _syntax(number)
                    names = shlex.split(tail)
                    if len(names) != 1 or not names[0] or len(names[0]) > 255 or not names[0].isprintable():
                        raise _syntax(number)
                    block.active = names[0]
                elif command == "next" and blocks and blocks[-1].active is not None and not tail:
                    block = blocks[-1]
                    if block.retained and block.active is not None:
                        records = objects.setdefault(block.section, {})
                        if block.active in records:
                            unsupported = True
                            warnings.add("Duplicate object definitions require manual review.")
                        records[block.active] = block.fields
                    block.active, block.fields = None, {}
                elif command == "end" and blocks and blocks[-1].active is None and not tail:
                    blocks.pop()
                elif command in {"edit", "end", "next"} or not blocks:
                    raise _syntax(number)
                else:
                    block = blocks[-1]
                    fields = tail.split(None, 1)
                    key = fields[0] if fields else ""
                    value = fields[1] if len(fields) == 2 else ""
                    quote = _quote_state(value, "")
                    if command == "set" and block.section == "system settings" and key == "central-nat" and value == "enable":
                        warnings.add("Central NAT requires manual review.")
                        unsupported = True
                    if block.retained and block.active is not None and key in _FIELDS[block.section].split():
                        if command != "set" or not value or quote or _SECRET.search(value):
                            block.fields.pop(key, None)
                            block.fields["__uncertain__"] = ("yes",)
                            warnings.add("An unsupported or redacted object setting requires manual review.")
                        else:
                            block.fields[key] = tuple(shlex.split(value))
    except UnicodeError:
        raise FortiGateError(f"FortiGate backup looks encrypted or is not UTF-8 text. {_EXPORT}") from None
    except OSError:
        raise FortiGateError("Could not read the FortiGate backup. Check the local file and its permissions.") from None
    except FortiGateError:
        raise
    except ValueError:
        raise _syntax(number) from None
    if blocks or quote or pem:
        raise _syntax(number)
    if not saw_config:
        raise FortiGateError(f"No FortiOS configuration blocks found. {_EXPORT}")
    if not objects:
        unsupported = True
        warnings.add("No supported policy or interface objects were recorded.")
    return FortiGateConfig(objects, tuple(sorted(warnings)), unsupported)


def _syntax(number: int) -> FortiGateError:
    return FortiGateError(f"Malformed FortiGate backup near line {number}. Re-export the complete text backup.")
