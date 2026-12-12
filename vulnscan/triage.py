"""Load local, time-limited triage decisions without changing the observations."""

from __future__ import annotations

import json
import os
from contextlib import suppress
from dataclasses import asdict, dataclass
from datetime import UTC, date, datetime, timedelta
from ipaddress import ip_address
from pathlib import Path
from tempfile import NamedTemporaryFile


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


def record_decision(
    path: str | Path | None, key: str, status: str, reason: str, owner: str, days: int,
) -> Path:
    """Atomically update the local triage file under a single-writer lock."""
    fields = key.split("|")
    if len(fields) != 4 or not fields[3] or any(not char.isprintable() for char in key):
        raise ValueError("Copy a finding_key from the JSON report.")
    ip, protocol, port, rule = fields
    try:
        address = ip_address(ip)
        numeric_port = None if port == "-" else int(port)
        if protocol == "host":
            valid = numeric_port is None
        else:
            valid = protocol in {"tcp", "udp", "sctp"} and numeric_port is not None and 1 <= numeric_port <= 65535
        if not valid or key != finding_key(address, None if protocol == "host" else protocol, numeric_port, rule):
            raise ValueError
    except ValueError:
        raise ValueError("Copy a finding_key from the JSON report.") from None
    if not 1 <= days <= 36500:
        raise ValueError("Use --days with a value from 1 to 36500.")
    expires = (datetime.now(UTC).date() + timedelta(days=days)).isoformat()
    decision = _decision({"status": status, "reason": reason, "owner": owner, "expires": expires})
    file = Path(path) if path is not None else Path.home() / ".vulnscan" / "triage.json"
    file.parent.mkdir(parents=True, exist_ok=True)
    lock = file.with_name(file.name + ".lock")
    try:
        with lock.open("x", encoding="ascii") as stream:
            stream.write(str(os.getpid()))
    except FileExistsError:
        raise ValueError(f"Triage is locked by {lock}. Retry after the other writer exits.") from None
    pending = None
    try:
        decisions = load_triage(file) if file.exists() else {}
        decisions[key] = decision
        content = json.dumps({entry: asdict(value) for entry, value in decisions.items()}, indent=2) + "\n"
        if len(content) > 1_048_576:
            raise ValueError("The updated triage file would exceed the 1 MiB limit.")
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=file.parent, delete=False) as stream:
            pending = Path(stream.name)
            stream.write(content)
        pending.replace(file)
        return file
    finally:
        if pending is not None:
            with suppress(FileNotFoundError):
                pending.unlink()
        lock.unlink()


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
