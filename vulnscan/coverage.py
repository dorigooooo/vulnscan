"""Per-endpoint outcomes for imported advisory lookups."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal

from .inventory import Transport

CoverageStatus = Literal["matched", "no_matches", "skipped", "failed"]
COVERAGE_STATES: tuple[CoverageStatus, ...] = ("no_matches", "matched", "skipped", "failed")


@dataclass(frozen=True, slots=True)
class AdvisoryCoverage:
    """The result of attempting advisory correlation for a service observation."""

    ip: str
    protocol: Transport
    port: int
    status: CoverageStatus
    reason: str


def endpoint_coverage(observations: Iterable[AdvisoryCoverage]) -> list[AdvisoryCoverage]:
    """Keep the least conclusive outcome when an endpoint appears more than once."""
    endpoints: dict[tuple[str, Transport, int], AdvisoryCoverage] = {}
    for item in observations:
        key = item.ip, item.protocol, item.port
        existing = endpoints.get(key)
        if existing is None or COVERAGE_STATES.index(item.status) > COVERAGE_STATES.index(existing.status):
            endpoints[key] = item
    return [endpoints[key] for key in sorted(endpoints)]
