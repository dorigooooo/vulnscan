"""Collection context recorded with an assessment for later comparisons."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class CollectionContext:
    scope: str
    vantage: str | None = None
    nmap_options: tuple[str, ...] = ()
