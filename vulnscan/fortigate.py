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


@dataclass(slots=True)
class _BackupReader:
    objects: dict[str, dict[str, Fields]] = field(default_factory=dict)
    warnings: set[str] = field(default_factory=set)
    blocks: list[_Block] = field(default_factory=list)
    unsupported: bool = False
    quote: str = ""
    pem: bool = False
    saw_config: bool = False

    def feed(self, line: str, number: int) -> None:
        if self._skip_line(line):
            return
        command, *rest = line.split(None, 1)
        tail = rest[0] if rest else ""
        if command == "config":
            self._enter(tail, number)
            return
        if not self.saw_config:
            raise FortiGateError(f"FortiGate backup is encrypted or is not FortiOS text. {_EXPORT}")
        if not self.blocks:
            raise _syntax(number)
        block = self.blocks[-1]
        if command == "edit":
            self._edit(block, tail, number)
        elif command == "next":
            self._next(block, tail, number)
        elif command == "end":
            if block.active is not None or tail:
                raise _syntax(number)
            self.blocks.pop()
        else:
            self._setting(block, command, tail)

    def _skip_line(self, line: str) -> bool:
        if self.quote:
            self.quote = _quote_state(line, self.quote)
            return True
        if self.pem or line.startswith("-----BEGIN "):
            self.pem = not line.startswith("-----END ")
            return True
        if not line or line.startswith("#"):
            header = line.casefold()
            if not self.saw_config and (header.startswith(("#encrypted", "#config-encrypted"))
                                        or re.search(r":(?:enc|encrypted)(?:[:=]|$)", header)):
                raise FortiGateError(f"FortiGate backup is encrypted. {_EXPORT}")
            return True
        return False

    def _enter(self, tail: str, number: int) -> None:
        if not tail or len(self.blocks) >= 64:
            raise _syntax(number)
        self.saw_config = True
        section = " ".join(tail.split())
        if section in _UNSUPPORTED:
            self.warnings.add(_UNSUPPORTED[section])
            self.unsupported |= section not in {"firewall local-in-policy", "firewall local-in-policy6"}
        if self.blocks and self.blocks[-1].retained and self.blocks[-1].active is not None:
            self.blocks[-1].fields["__uncertain__"] = ("yes",)
            self.warnings.add("Nested settings inside supported objects require manual review.")
        self.blocks.append(_Block(section, not self.blocks and section in _FIELDS))

    def _edit(self, block: _Block, tail: str, number: int) -> None:
        if block.active is not None or not tail:
            raise _syntax(number)
        quote = _quote_state(tail, "")
        if not block.retained:
            self.quote = quote
            block.active = ""
            return
        if _SECRET.search(tail) or quote:
            raise _syntax(number)
        names = shlex.split(tail)
        if len(names) != 1 or not names[0] or len(names[0]) > 255 or not names[0].isprintable():
            raise _syntax(number)
        block.active = names[0]

    def _next(self, block: _Block, tail: str, number: int) -> None:
        if block.active is None or tail:
            raise _syntax(number)
        if block.retained:
            records = self.objects.setdefault(block.section, {})
            if block.active in records:
                self.unsupported = True
                self.warnings.add("Duplicate object definitions require manual review.")
            records[block.active] = block.fields
        block.active, block.fields = None, {}

    def _setting(self, block: _Block, command: str, tail: str) -> None:
        key, value = (tail.split(None, 1) + ["", ""])[:2]
        self.quote = _quote_state(value, "")
        if (command, block.section, key, value) == ("set", "system settings", "central-nat", "enable"):
            self.warnings.add("Central NAT requires manual review.")
            self.unsupported = True
        if not block.retained or block.active is None or key not in _FIELDS[block.section].split():
            return
        if command != "set" or not value or self.quote or _SECRET.search(value):
            block.fields.pop(key, None)
            block.fields["__uncertain__"] = ("yes",)
            self.warnings.add("An unsupported or redacted object setting requires manual review.")
        else:
            block.fields[key] = tuple(shlex.split(value))

    def finish(self, number: int) -> FortiGateConfig:
        if self.blocks or self.quote or self.pem:
            raise _syntax(number)
        if not self.saw_config:
            raise FortiGateError(f"No FortiOS configuration blocks found. {_EXPORT}")
        if not self.objects:
            self.unsupported = True
            self.warnings.add("No supported policy or interface objects were recorded.")
        return FortiGateConfig(self.objects, tuple(sorted(self.warnings)), self.unsupported)


def load_fortigate(path: str | Path) -> FortiGateConfig:
    """Read only allowed fields. Sensitive lines are never tokenized or retained."""
    reader = _BackupReader()
    total = number = 0
    try:
        with Path(path).open("rb") as stream:
            while raw := stream.readline(_LINE_LIMIT + 1):
                number += 1
                total += len(raw)
                if total > _LIMIT or len(raw) > _LINE_LIMIT:
                    raise FortiGateError("FortiGate backup exceeds the supported size limit.")
                if b"\0" in raw:
                    raise FortiGateError(f"FortiGate backup looks encrypted or binary. {_EXPORT}")
                reader.feed(raw.decode("utf-8-sig" if number == 1 else "utf-8").strip(), number)
    except UnicodeError:
        raise FortiGateError(f"FortiGate backup looks encrypted or is not UTF-8 text. {_EXPORT}") from None
    except OSError:
        raise FortiGateError("Could not read the FortiGate backup. Check the local file and its permissions.") from None
    except FortiGateError:
        raise
    except ValueError:
        raise _syntax(number) from None
    return reader.finish(number)


def _syntax(number: int) -> FortiGateError:
    return FortiGateError(f"Malformed FortiGate backup near line {number}. Re-export the complete text backup.")
