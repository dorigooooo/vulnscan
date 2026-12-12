"""Command-line entry point for assessing imported inventory."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import asdict
from datetime import UTC, datetime

from .inventory import InventoryError, load_inventory
from .services import Exposure, configuration_findings
from .tls_check import tls_findings


def main(argv: Sequence[str] | None = None) -> int:
    """Read a local inventory and print its configuration findings as JSON."""
    parser = argparse.ArgumentParser(prog="vulnscan", description=__doc__)
    parser.add_argument("inventory", help="Local JSON or Nmap XML inventory file")
    parser.add_argument(
        "--exposure",
        type=Exposure,
        choices=tuple(Exposure),
        default=Exposure.INTERNAL,
        help="Assessment context (default: internal)",
    )
    args = parser.parse_args(argv)
    try:
        inventory = load_inventory(args.inventory)
    except InventoryError as exc:
        parser.error(str(exc))

    for warning in inventory.warnings:
        print(f"{inventory.source}: {warning}", file=sys.stderr)
    assessment_time = datetime.now(UTC)
    findings = [
        {**asdict(finding), "ip": str(finding.ip)}
        for host in inventory.hosts
        for finding in (
            *configuration_findings(host, exposure=args.exposure),
            *tls_findings(host, exposure=args.exposure, as_of=assessment_time),
        )
    ]
    print(json.dumps({"exposure": args.exposure, "findings": findings}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
