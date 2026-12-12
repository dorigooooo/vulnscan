"""Load local, time-limited triage decisions without changing the observations."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import date
from pathlib import Path


@dataclass(frozen=True, slots=True)
class TriageDecision:
    """An analyst's disposition of a finding until the UTC expiry date."""

    status: str
    reason: str
    owner: str
    expires: str


def finding_key(ip: object, protocol: str | None, port: int | None, rule_id: str) -> str:
    """Return the stable key shared by assessment reports and triage files."""
    return f"{ip}|{protocol or 'host'}|{port if port is not None else '-'}|{rule_id}"


def load_triage(path: str | Path | None = None) -> dict[str, TriageDecision]:
    """Load a JSON mapping of finding keys to triage decisions."""
    file = Path(path) if path is not None else Path.home() / ".vulnscan" / "triage.json"
    try:
        with file.open(encoding="utf-8-sig") as stream:
            content = stream.read(1_048_577)
        if len(content) > 1_048_576:
            raise ValueError("the triage file exceeds the size limit")
        document = json.loads(content, object_pairs_hook=_unique_keys)
        if not isinstance(document, dict):
            raise TypeError("expected a JSON object keyed by finding_key")
        return {key: _decision(value) for key, value in document.items()}
    except FileNotFoundError as exc:
        if path is None:
            return {}
        raise ValueError(f"Triage file not found: {file}") from exc
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        raise ValueError(f"Invalid triage file {file}: {exc}") from exc


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate triage key {key!r}")
        result[key] = value
    return result


def _decision(value: object) -> TriageDecision:
    if not isinstance(value, dict):
        raise TypeError("each triage entry must be an object")
    status = _field(value, "status")
    if status not in {"false_positive", "risk_accepted"}:
        raise ValueError("triage status must be false_positive or risk_accepted")
    expires = _field(value, "expires")
    if date.fromisoformat(expires).isoformat() != expires:
        raise ValueError("expires must use YYYY-MM-DD")
    return TriageDecision(status, _field(value, "reason"), _field(value, "owner"), expires)


def _field(value: dict, name: str) -> str:
    field = value.get(name)
    if not isinstance(field, str) or not field.strip():
        raise ValueError(f"triage {name} must be a nonempty string")
    return field.strip()
