"""Time the offline assessment path with repeatable synthetic evidence."""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median, quantiles
from tempfile import TemporaryDirectory
from time import perf_counter
from unittest.mock import patch

from vulnscan import cli
from vulnscan.devices import enrich_devices
from vulnscan.diff import compare_reports
from vulnscan.inventory import load_inventory
from vulnscan.report import ReportFinding, write_reports
from vulnscan.services import Exposure, configuration_findings
from vulnscan.tls_check import tls_findings
from vulnscan.vulndb import NvdClient


def build_inventory(path: Path, hosts: int) -> None:
    """Generate ten recorded endpoints per host in dedicated benchmark space."""
    ports = [
        '<port protocol="tcp" portid="%d"><state state="open"/><service name="http" '
        'product="Apache httpd" version="2.4.59" method="probed" conf="10">'
        '<cpe>cpe:/a:apache:http_server:2.4.59</cpe></service></port>' % port
        for port in range(8000, 8008)
    ]
    ports.append('<port protocol="tcp" portid="23"><state state="open"/><service name="telnet"/></port>')
    ports.append('<port protocol="tcp" portid="443"><state state="open"/><service name="https"/>'
                 '<script id="ssl-enum-ciphers"><table key="TLSv1.0"/></script></port>')
    services = "".join(ports)
    with path.open("w", encoding="utf-8") as stream:
        stream.write("<nmaprun>")
        for index in range(hosts):
            ip = f"198.{18 + index // 65536}.{(index // 256) % 256}.{index % 256}"
            stream.write(f'<host><address addrtype="ipv4" addr="{ip}"/><ports>{services}</ports></host>')
        stream.write("</nmaprun>")


def main() -> None:
    """Run a cold temporary cache for each measurement and replace NVD fetches."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hosts", type=int, default=5000)
    parser.add_argument("--runs", type=int, default=3)
    args = parser.parse_args()
    if not 1 <= args.hosts <= 131_072 or args.runs < 2:
        parser.error("Use 1 to 131072 hosts and at least 2 runs.")
    duration: dict[str, list[float]] = defaultdict(list)
    errors: dict[str, Counter[str]] = defaultdict(Counter)
    for _ in range(args.runs):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            path = root / "synthetic.xml"
            build_inventory(path, args.hosts)
            start = perf_counter()
            inventory = load_inventory(path)
            duration["import"].append(perf_counter() - start)
            errors["import"].update({"warning": len(inventory.warnings)})
            start = perf_counter()
            inventory = enrich_devices(inventory, None)
            duration["devices"].append(perf_counter() - start)
            start = perf_counter()
            inventory, _ = cli._filter_inventory(inventory, ["198.18.0.0/15"], None, [], True)
            duration["scope"].append(perf_counter() - start)
            start = perf_counter()
            findings = [ReportFinding.from_configuration(item)
                        for host in inventory.hosts for item in configuration_findings(host)]
            duration["configuration"].append(perf_counter() - start)
            start = perf_counter()
            findings.extend(ReportFinding.from_configuration(item)
                            for host in inventory.hosts for item in tls_findings(host))
            duration["tls"].append(perf_counter() - start)
            start = perf_counter()
            warnings: list[str] = []
            with patch.object(cli, "NvdClient", return_value=NvdClient(root / "nvd.sqlite3")), patch.object(
                NvdClient, "_get_page", return_value={"startIndex": 0, "totalResults": 0, "vulnerabilities": []}
            ), patch.object(cli, "load_kev", side_effect=AssertionError("Unexpected KEV request")):
                advisories, catalog, coverage = cli._advisories(inventory, Exposure.INTERNAL, warnings, enabled=True)
            duration["advisories"].append(perf_counter() - start)
            errors["advisories"].update(item.status for item in coverage if item.status in {"failed", "skipped"})
            findings.extend(advisories)
            start = perf_counter()
            files = write_reports(inventory, findings, output_dir=root, advisory_coverage=coverage, kev_catalog=catalog)
            duration["reports"].append(perf_counter() - start)
            start = perf_counter()
            compare_reports(files.json, files.json)
            duration["diff"].append(perf_counter() - start)
    output = {}
    for stage, samples in duration.items():
        p50 = median(samples)
        items = args.hosts * (10 if stage == "advisories" else 1)
        output[stage] = {
            "items_per_second": round(items / p50), "errors": errors[stage],
            "total_seconds": round(sum(samples), 4), "p50_seconds": round(p50, 4),
            "p95_seconds": round(quantiles(samples, n=20, method="inclusive")[-1], 4),
        }
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
