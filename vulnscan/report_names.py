"""Display and order saved assessments independently of their file IDs."""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path

_LEGACY = re.compile(r"vulnscan-(\d{8}T\d{12}Z)-[a-f0-9]{12}")
_SHORT = re.compile(r"vulnscan-(\d{4}-\d{2}-\d{2}-\d{4})(?:-([2-9]|[1-9][0-9]+))?")
_TIMESTAMP_FIELD = re.compile(rb'^\s*"generated_at"\s*:\s*"([0-9T:.+Z-]+)"', re.MULTILINE)
_MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


def time_from_value(value: object) -> datetime | None:
    """Normalize a timezone-aware timestamp into UTC."""
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value)
            if parsed.utcoffset() is not None:
                return parsed.astimezone(UTC)
        except (OverflowError, ValueError):
            pass
    return None


def report_label(generated_at: datetime, collection: object = None) -> str:
    """Format the assessment time locally and include a recorded vantage."""
    local = generated_at.astimezone()
    hour = local.hour % 12 or 12
    period = "AM" if local.hour < 12 else "PM"
    time_label = f"{_MONTHS[local.month - 1]} {local.day}, {local.year} · {hour}:{local.minute:02} {period}"
    vantage = collection.get("vantage") if isinstance(collection, Mapping) else None
    return f"{time_label} · {vantage.strip()}" if isinstance(vantage, str) and vantage.strip() else time_label


def saved_report_order(path: Path) -> tuple[datetime, int, str] | None:
    """Sort both filename generations, preferring the saved UTC assessment time."""
    legacy = _LEGACY.fullmatch(path.stem)
    short = _SHORT.fullmatch(path.stem)
    try:
        if legacy:
            return datetime.strptime(legacy[1], "%Y%m%dT%H%M%S%fZ").replace(tzinfo=UTC), 1, path.name
        if not short:
            return None
        minute = datetime.strptime(short[1], "%Y-%m-%d-%H%M").astimezone(UTC)
        try:
            with path.with_suffix(".json").open("rb") as stream:
                match = _TIMESTAMP_FIELD.search(stream.read(4096))
        except OSError:
            match = None
        recorded = time_from_value(match[1].decode("ascii")) if match else None
        return recorded or minute, int(short[2] or "1"), path.name
    except (OverflowError, ValueError):
        return None
