"""Optional working-directory defaults for local commands."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path

from .services import Exposure


@dataclass(frozen=True)
class Settings:
    scope: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()
    exposure: Exposure = Exposure.INTERNAL
    scans_dir: str = "scans"
    reports_dir: str = "reports"
    triage_file: str | None = None
    fortigate: str | None = None
    wan_interfaces: tuple[str, ...] = ()


def load_settings(path: str | None = None) -> Settings:
    """Validate known keys and leave relative paths relative to the current directory."""
    filename = Path(path or "vulnscan.toml")
    try:
        with filename.open("rb") as stream:
            raw = stream.read(65537)
        if len(raw) > 65536:
            raise ValueError("settings exceed 64 KiB")
        data = tomllib.loads(raw.decode("utf-8-sig"))
        known = {"scope", "exclude", "exposure", "scans_dir", "reports_dir", "triage_file", "fortigate", "wan_interfaces"}
        if unknown := data.keys() - known:
            raise ValueError("unknown setting: " + ", ".join(sorted(unknown)))

        def ranges(key: str) -> tuple[str, ...]:
            value = data.get(key, [])
            if not isinstance(value, list) or any(not isinstance(entry, str) or not entry.strip() for entry in value):
                raise ValueError(f"{key} must be an array of nonempty strings")
            return tuple(value)

        def value(key: str, default: str) -> str:
            item = data.get(key, default)
            if not isinstance(item, str) or (key in data and not item.strip()) or "\x00" in item:
                raise ValueError(f"{key} must be a nonempty string")
            return item

        return Settings(ranges("scope"), ranges("exclude"), Exposure(value("exposure", "internal")),
                        value("scans_dir", "scans"), value("reports_dir", "reports"), value("triage_file", "") or None,
                        value("fortigate", "") or None, ranges("wan_interfaces"))
    except FileNotFoundError:
        if path is None:
            return Settings()
        raise ValueError(f"No settings file at {filename}. Run without --config or supply an existing file.") from None
    except (OSError, ValueError) as exc:
        raise ValueError(f"Settings file {filename}: {exc}") from exc
