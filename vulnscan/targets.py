"""Parse address scopes and filter imported assets without expanding ranges."""

from __future__ import annotations

from bisect import bisect_right
from collections.abc import Iterable
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network
from pathlib import Path
from typing import TypeAlias

Address: TypeAlias = IPv4Address | IPv6Address
_FamilyRanges: TypeAlias = tuple[tuple[int, int], ...]
DEFAULT_ADDRESS_LIMIT = 1 << 16


class ScopeError(ValueError):
    """An invalid address expression or scope."""


@dataclass(frozen=True, slots=True)
class TargetScope:
    """Inclusive, sorted, disjoint address intervals for each IP family."""

    _ipv4: _FamilyRanges
    _ipv6: _FamilyRanges

    @property
    def address_ranges(self) -> tuple[str, ...]:
        """Return canonical inclusive ranges without enumerating addresses."""
        return tuple(
            str(address(start)) if start == end else f"{address(start)}-{address(end)}"
            for address, ranges in ((IPv4Address, self._ipv4), (IPv6Address, self._ipv6))
            for start, end in ranges
        )

    @property
    def address_count(self) -> int:
        """Return the number of distinct addresses after exclusions."""
        return sum(
            end - start + 1
            for ranges in (self._ipv4, self._ipv6)
            for start, end in ranges
        )

    def contains(self, address: str | Address) -> bool:
        """Return whether an imported asset address falls within the scope.

        Raise ScopeError for malformed addresses so callers can report rejected
        inventory rows separately from assets outside the selected scope.
        """
        if isinstance(address, str):
            parsed = _parse_address(address.strip())
        else:
            if isinstance(address, IPv6Address) and address.scope_id is not None:
                raise ScopeError(f"IPv6 zone identifiers are unsupported: {address!s}")
            parsed = address
        value = int(parsed)
        ranges = self._ipv4 if parsed.version == 4 else self._ipv6
        index = bisect_right(ranges, value, key=lambda interval: interval[0]) - 1
        return index >= 0 and value <= ranges[index][1]


def _parse_address(text: str) -> Address:
    if "%" in text:
        raise ScopeError(f"IPv6 zone identifiers are unsupported: {text!r}")
    try:
        return ip_address(text)
    except ValueError as exc:
        raise ScopeError(f"Invalid IP address: {text!r}") from exc


def _parse_expression(expression: str) -> tuple[int, int, int]:
    text = expression.strip()
    if "%" in text:
        raise ScopeError(f"IPv6 zone identifiers are unsupported: {text!r}")
    if "/" in text:
        try:
            network = ip_network(text, strict=False)
        except ValueError as exc:
            raise ScopeError(f"Invalid network: {text!r}") from exc
        return network.version, int(network.network_address), int(network.broadcast_address)
    if "-" in text:
        first, last = text.split("-", 1)
        start, end = _parse_address(first.strip()), _parse_address(last.strip())
        if start.version != end.version or int(start) > int(end):
            raise ScopeError(f"Range must use one IP family and ascend: {text!r}")
        return start.version, int(start), int(end)
    address = _parse_address(text)
    return address.version, int(address), int(address)


def _file_expressions(path: Path) -> Iterable[tuple[int, str]]:
    try:
        with path.open(encoding="utf-8-sig") as source:
            for line_number, line in enumerate(source, start=1):
                expression = line.split("#", 1)[0].strip()
                if expression:
                    yield line_number, expression
    except (OSError, UnicodeError) as exc:
        raise ScopeError(f"Cannot read target file {path}: {exc}") from exc


def _merge(intervals: Iterable[tuple[int, int]]) -> _FamilyRanges:
    merged: list[tuple[int, int]] = []
    for start, end in sorted(intervals):
        if merged and start <= merged[-1][1] + 1:
            previous_start, previous_end = merged[-1]
            merged[-1] = (previous_start, max(previous_end, end))
        else:
            merged.append((start, end))
    return tuple(merged)


def _subtract(included: _FamilyRanges, excluded: _FamilyRanges) -> _FamilyRanges:
    remaining: list[tuple[int, int]] = []
    index = 0
    for start, end in included:
        cursor = start
        while index < len(excluded) and excluded[index][0] <= end:
            cut_start, cut_end = excluded[index]
            if cut_start > cursor:
                remaining.append((cursor, cut_start - 1))
            cursor = max(cursor, cut_end + 1)
            if cut_end >= end:
                break
            index += 1
        if cursor <= end:
            remaining.append((cursor, end))
    return tuple(remaining)


def parse_scope(
    targets: Iterable[str] = (),
    *,
    targets_file: str | Path | None = None,
    exclude: Iterable[str] = (),
    force: bool = False,
) -> TargetScope:
    """Build an offline scope from individual IPs, CIDRs, and dash ranges.

    File entries are UTF-8 with one expression per line and optional # comments.
    CIDRs are normalized and include their endpoints. IPv4 and IPv6 are distinct.
    The default 65,536-address limit applies to the deduplicated included scope
    before exclusions. Force bypasses that limit. Empty results after exclusions
    are valid.
    """
    included: dict[int, list[tuple[int, int]]] = {4: [], 6: []}
    excluded: dict[int, list[tuple[int, int]]] = {4: [], 6: []}
    for expression in targets:
        family, start, end = _parse_expression(expression)
        included[family].append((start, end))
    if targets_file is not None:
        path = Path(targets_file)
        for line_number, expression in _file_expressions(path):
            try:
                family, start, end = _parse_expression(expression)
            except ScopeError as exc:
                raise ScopeError(f"{path}:{line_number}: {exc}") from exc
            included[family].append((start, end))

    scope = TargetScope(_merge(included[4]), _merge(included[6]))
    count = scope.address_count
    if count == 0:
        raise ScopeError("Supply at least one target or a nonempty target file")
    if not force and count > DEFAULT_ADDRESS_LIMIT:
        raise ScopeError(
            f"Scope contains {count:,} addresses. Use --force to exceed "
            f"the {DEFAULT_ADDRESS_LIMIT:,}-address limit."
        )

    for expression in exclude:
        family, start, end = _parse_expression(expression)
        excluded[family].append((start, end))
    return TargetScope(
        _subtract(scope._ipv4, _merge(excluded[4])),
        _subtract(scope._ipv6, _merge(excluded[6])),
    )
