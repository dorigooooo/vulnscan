"""Write an assessment as JSON, spreadsheet-safe CSV, and standalone HTML."""

from __future__ import annotations

import csv
import json
from collections import defaultdict
from collections.abc import Iterable
from contextlib import suppress
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from jinja2 import Environment, StrictUndefined

from .inventory import HostEvidence, Inventory, ServiceEvidence, Transport
from .kev import KevCatalog
from .services import ConfigurationFinding, Exposure, Severity
from .targets import Address
from .vulndb import NVD_ATTRIBUTION, CveMatch

_SEVERITIES = ("Critical", "High", "Medium", "Low", "Info", "Unrated")
_CSV_COLUMNS = (
    "ip", "protocol", "port", "rule_id", "title", "severity", "status", "kev_status",
    "cvss_score", "cvss_source", "cpe_name", "description", "review_reason", "evidence", "remediation",
)


@dataclass(frozen=True, slots=True)
class ReportFinding:
    """A configuration or advisory finding with its original evidence."""

    ip: Address
    port: int
    protocol: Transport
    rule_id: str
    title: str
    severity: Severity | None
    evidence: tuple[str, ...]
    remediation: str
    review_reason: str | None = None
    kev_status: str | None = None
    cvss_score: float | None = None
    cvss_source: str | None = None
    cpe_name: str | None = None
    description: str | None = None

    @classmethod
    def from_configuration(cls, finding: ConfigurationFinding) -> ReportFinding:
        """Convert a service or TLS rule result into a report finding."""
        return cls(
            finding.ip, finding.port, finding.protocol, finding.rule_id, finding.title,
            finding.severity, finding.evidence, finding.remediation,
        )

    @classmethod
    def from_advisory(
        cls, host: HostEvidence, service: ServiceEvidence, advisory: CveMatch, exposure: Exposure
    ) -> ReportFinding:
        """Attach an NVD advisory association to its imported endpoint."""
        return cls(
            ip=host.ip,
            port=service.port,
            protocol=service.protocol,
            rule_id=advisory.cve_id,
            title=advisory.cve_id,
            severity=advisory.severity,
            evidence=(*identity_evidence(service, exposure), f"NVD lookup CPE: {advisory.cpe_name}"),
            remediation="Check the installed build and configuration against the vendor advisory. "
                        "Apply the supported update or mitigation if it is affected.",
            review_reason=advisory.review_reason,
            kev_status=advisory.kev_status,
            cvss_score=advisory.cvss_score,
            cvss_source=advisory.cvss_source,
            cpe_name=advisory.cpe_name,
            description=advisory.description,
        )

    def as_dict(self) -> dict:
        """Return the JSON and HTML representation of the finding."""
        return {
            **asdict(self),
            "ip": str(self.ip),
            "severity": self.severity or "Unrated",
            "status": "Needs review" if self.review_reason else "Confirmed match",
        }


def identity_evidence(service: ServiceEvidence, exposure: Exposure) -> tuple[str, ...]:
    """Keep recorded identity observations together for advisory findings."""
    evidence = [f"Assessment exposure: {exposure.value}"]
    for label, value in (("Reported product", service.product), ("Reported version", service.version)):
        if value:
            evidence.append(f"{label}: {value}")
    evidence.extend(f"Imported CPE: {cpe}" for cpe in service.cpes)
    return tuple(evidence)


@dataclass(frozen=True, slots=True)
class ReportFiles:
    """Paths to the three reports written for an assessment."""

    json: Path
    csv: Path
    html: Path


def write_reports(
    inventory: Inventory,
    findings: Iterable[ReportFinding],
    *,
    exposure: Exposure = Exposure.INTERNAL,
    output_dir: str | Path = "reports",
    generated_at: datetime | None = None,
    advisory_lookup_enabled: bool = False,
    kev_catalog: KevCatalog | None = None,
    warnings: Iterable[str] = (),
) -> ReportFiles:
    """Write all three formats with the same UTC timestamp and return their paths."""
    generated_at = generated_at if generated_at is not None else datetime.now(UTC)
    if generated_at.utcoffset() is None:
        raise ValueError("Report timestamp must include a time zone")
    generated_at = generated_at.astimezone(UTC)
    items = sorted((finding.as_dict() for finding in findings), key=_risk_order)
    hosts = [{**asdict(host), "ip": str(host.ip)} for host in inventory.hosts]
    report = {
        "schema_version": 1,
        "generated_at": generated_at.isoformat(),
        "inventory_source": str(inventory.source),
        "exposure": exposure,
        "warnings": [*inventory.warnings, *warnings],
        "advisory_lookup_enabled": advisory_lookup_enabled,
        "nvd_attribution": NVD_ATTRIBUTION if advisory_lookup_enabled else None,
        "kev_catalog": _catalog_metadata(kev_catalog),
        "hosts": hosts,
        "findings": items,
    }
    sections = _host_sections(hosts, items)
    summary = _counts(items)
    report["summary"] = {
        "host_count": len(sections),
        "confirmed_count": sum(bucket["confirmed"] for bucket in summary.values()),
        "review_count": sum(bucket["review"] for bucket in summary.values()),
        "kev_count": sum(bool(item["kev_status"]) for item in items),
        "by_severity": summary,
    }

    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    prefix = f"vulnscan-{generated_at:%Y%m%dT%H%M%S%fZ}-{uuid4().hex[:12]}"
    paths = ReportFiles(*(directory / f"{prefix}.{extension}" for extension in ("json", "csv", "html")))
    published: list[Path] = []
    with TemporaryDirectory(prefix=".vulnscan-", dir=directory) as staging:
        staging_dir = Path(staging)
        json_path = staging_dir / paths.json.name
        csv_path = staging_dir / paths.csv.name
        html_path = staging_dir / paths.html.name
        json_path.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n", encoding="utf-8")
        _write_csv(csv_path, items)
        html_path.write_text(
            _HTML.render(report=report, sections=sections, top_risks=items[:10]),
            encoding="utf-8", errors="backslashreplace",
        )
        try:
            for pending, destination in ((json_path, paths.json), (csv_path, paths.csv), (html_path, paths.html)):
                pending.replace(destination)
                published.append(destination)
        except OSError:
            for destination in published:
                with suppress(OSError):
                    destination.unlink()
            raise
    return paths


def _catalog_metadata(catalog: KevCatalog | None) -> dict | None:
    if catalog is None:
        return None
    return {
        "version": catalog.version,
        "released_at": catalog.released_at.isoformat(),
        "fetched_at": catalog.fetched_at.isoformat(),
        "stale": catalog.is_stale,
        "warning": catalog.warning,
    }


def _risk_order(item: dict) -> tuple:
    return (
        _SEVERITIES.index(item["severity"]), not bool(item["kev_status"]),
        bool(item["review_reason"]), item["ip"], item["protocol"], item["port"], item["rule_id"],
    )


def _counts(findings: Iterable[dict]) -> dict[str, dict[str, int]]:
    counts = {severity: {"confirmed": 0, "review": 0} for severity in _SEVERITIES}
    for finding in findings:
        status = "review" if finding["review_reason"] else "confirmed"
        counts[finding["severity"]][status] += 1
    return counts


def _host_sections(hosts: list[dict], findings: list[dict]) -> list[dict]:
    observations = defaultdict(list)
    by_host = defaultdict(list)
    for host in hosts:
        observations[host["ip"]].append(host)
    for finding in findings:
        by_host[finding["ip"]].append(finding)
    sections = []
    for ip in observations.keys() | by_host.keys():
        items = by_host[ip]
        records = observations[ip]
        sections.append({
            "ip": ip,
            "hostnames": tuple(dict.fromkeys(name for host in records for name in host["hostnames"])),
            "records": records,
            "confirmed": [item for item in items if not item["review_reason"]],
            "review": [item for item in items if item["review_reason"]],
            "counts": _counts(items),
        })
    return sorted(sections, key=_host_order)


def _host_order(section: dict) -> tuple:
    counts = section["counts"]
    rank = tuple(-counts[severity][status] for severity in _SEVERITIES for status in ("confirmed", "review"))
    return (*rank, section["ip"])


def _write_csv(path: Path, findings: Iterable[dict]) -> None:
    with path.open("w", encoding="utf-8-sig", errors="backslashreplace", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=_CSV_COLUMNS, quoting=csv.QUOTE_ALL)
        writer.writeheader()
        for item in findings:
            row = {key: item.get(key) for key in _CSV_COLUMNS}
            row["evidence"] = "\n".join(item["evidence"])
            writer.writerow({key: _csv_cell(value) for key, value in row.items()})


def _csv_cell(value: object) -> object:
    if isinstance(value, str):
        trimmed = value.lstrip(" \t\r\n\v\f\ufeff")
        if value.startswith(("\t", "\r", "\n")) or trimmed.startswith(tuple("=+-@＝＋－＠")):
            return "'" + value
    return value


_JINJA = Environment(autoescape=True, undefined=StrictUndefined, trim_blocks=True, lstrip_blocks=True)
_JINJA.filters["pretty_json"] = lambda value: json.dumps(value, indent=2, allow_nan=False)
_HTML = _JINJA.from_string("""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
  <title>vulnscan assessment report</title>
  <style>
    :root { color-scheme: light; font-family: system-ui, sans-serif; color: #172d3e; background: #f1f5f8; }
    body { max-width: 75rem; margin: auto; padding: clamp(1rem, 4vw, 3rem); }
    header { border-bottom: .25rem solid #236d78; padding-bottom: 1.25rem; }
    main > section, .host { margin-block: 1.5rem; }
    .panel, .host { background: #fff; border: 1px solid #d7e1e7; border-radius: .75rem; padding: clamp(1rem, 3vw, 1.75rem); }
    h1, h2, h3, h4 { line-height: 1.2; }
    h2 { margin-top: 0; }
    .metrics { display: grid; grid-template-columns: repeat(auto-fit, minmax(8rem, 1fr)); gap: .8rem; }
    .metrics div { background: #eaf3f6; padding: .8rem; border-radius: .5rem; }
    dd { margin: 0; }
    .metrics dd { font-size: 1.5rem; font-weight: 700; }
    .table-wrap { overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; }
    th, td { text-align: left; vertical-align: top; padding: .55rem; border-bottom: 1px solid #d7e1e7; }
    thead { background: #eef3f5; }
    .critical { color: #942042; } .high { color: #922f20; } .medium { color: #805400; }
    .review { border-left: .25rem solid #ae7a19; }
    .finding { border-bottom: 1px solid #d7e1e7; padding: .5rem 1rem; margin-bottom: .5rem; }
    .tag { color: #942042; font-weight: 700; }
    code, pre, p, li, td { overflow-wrap: anywhere; }
    pre { white-space: pre-wrap; background: #eef3f5; padding: .75rem; }
    a { color: #075f70; }
    summary { cursor: pointer; margin-block: .5rem; }
    @media print { :root, .panel, .host { background: #fff; } body { max-width: none; padding: 0; } }
  </style>
</head>
<body>
{% macro finding(item, review=false) %}
  <div class="finding{% if review %} review{% endif %}">
    <h4>{{ item.title }}{% if item.title != item.rule_id %} <code>{{ item.rule_id }}</code>{% endif %}</h4>
    <p><strong class="{{ item.severity | lower }}">{{ item.severity }}</strong> · {{ item.protocol }}/{{ item.port }}
      {% if item.kev_status %} · <strong class="tag">{{ item.kev_status }}</strong>{% endif %}
      {% if item.cvss_score is not none %} · CVSS v3.1 {{ item.cvss_score }}{% if item.cvss_source %} ({{ item.cvss_source }}){% endif %}{% endif %}</p>
    {% if item.description %}<p>{{ item.description }}</p>{% endif %}
    {% if item.review_reason %}<p><strong>Review reason</strong> {{ item.review_reason }}</p>{% endif %}
    <p><strong>Evidence</strong></p>
    <ul>{% for entry in item.evidence %}<li>{{ entry }}</li>{% endfor %}</ul>
    <p><strong>Remediation</strong> {{ item.remediation }}</p>
  </div>
{% endmacro %}
<header>
  <h1>Vulnerability assessment</h1>
  <p>{{ report.generated_at }} · {{ report.exposure | capitalize }} exposure</p>
  <p>Inventory <code>{{ report.inventory_source }}</code></p>
</header>
<main>
  <section class="panel" aria-labelledby="executive-summary">
    <h2 id="executive-summary">Executive summary</h2>
    <dl class="metrics">
      <div><dt>Hosts</dt><dd>{{ report.summary.host_count }}</dd></div>
      <div><dt>Confirmed matches</dt><dd>{{ report.summary.confirmed_count }}</dd></div>
      <div><dt>Needs review</dt><dd>{{ report.summary.review_count }}</dd></div>
      <div><dt>KEV findings</dt><dd>{{ report.summary.kev_count }}</dd></div>
    </dl>
    <p>Confirmed matches are supported by imported evidence. For CVEs, verify the installed build and configuration against the vendor advisory.</p>
    {% if not report.advisory_lookup_enabled %}<p>Advisory lookups were disabled for this assessment.</p>{% endif %}
    {% if report.kev_catalog %}<p>KEV catalog {{ report.kev_catalog.version }} · downloaded {{ report.kev_catalog.fetched_at }}{% if report.kev_catalog.stale %} · cached snapshot{% endif %}</p>{% endif %}
    {% if report.warnings %}<details><summary>Assessment warnings ({{ report.warnings | length }})</summary>
      <ul>{% for warning in report.warnings %}<li>{{ warning }}</li>{% endfor %}</ul>
    </details>{% endif %}
    <h3>Findings by severity</h3>
    <div class="table-wrap"><table>
      <thead><tr><th scope="col">Severity</th><th scope="col">Confirmed matches</th><th scope="col">Needs review</th></tr></thead>
      <tbody>{% for severity, count in report.summary.by_severity.items() %}
        <tr><th scope="row">{{ severity }}</th><td>{{ count.confirmed }}</td><td>{{ count.review }}</td></tr>
      {% endfor %}</tbody>
    </table></div>
    <h3>Top 10 risks</h3>
    {% if top_risks %}<div class="table-wrap"><table>
      <thead><tr><th scope="col">Finding</th><th scope="col">Endpoint</th><th scope="col">Severity</th><th scope="col">Status</th></tr></thead>
      <tbody>{% for item in top_risks %}
        <tr><td>{{ item.title }}</td><td>{{ item.ip }} · {{ item.protocol }}/{{ item.port }}</td>
          <td class="{{ item.severity | lower }}">{{ item.severity }}</td>
          <td>{{ item.status }}{% if item.kev_status %} · <strong class="tag">{{ item.kev_status }}</strong>{% endif %}</td></tr>
      {% endfor %}</tbody>
    </table></div>{% else %}<p>No findings were generated.</p>{% endif %}
    <h3>Hosts ranked by risk</h3>
    {% if sections %}<div class="table-wrap"><table>
      <thead><tr><th scope="col">Host</th>{% for severity in report.summary.by_severity %}<th scope="col">{{ severity }}</th>{% endfor %}<th scope="col">Needs review</th></tr></thead>
      <tbody>{% for host in sections %}
        <tr><th scope="row"><a href="#host-{{ loop.index }}">{{ host.ip }}</a></th>
          {% for count in host.counts.values() %}<td>{{ count.confirmed + count.review }}</td>{% endfor %}
          <td>{{ host.review | length }}</td></tr>
      {% endfor %}</tbody>
    </table></div>{% else %}<p>No hosts were imported.</p>{% endif %}
  </section>
  <section aria-labelledby="host-details">
    <h2 id="host-details">Host details</h2>
    {% for host in sections %}<article class="host" id="host-{{ loop.index }}">
      <h3>{{ host.ip }}</h3>
      {% if host.hostnames %}<p>Hostnames {{ host.hostnames | join(", ") }}</p>{% endif %}
      <h4>Confirmed findings</h4>
      {% for item in host.confirmed %}{{ finding(item) }}{% else %}<p>None recorded.</p>{% endfor %}
      <h4>Findings needing review</h4>
      {% for item in host.review %}{{ finding(item, true) }}{% else %}<p>None recorded.</p>{% endfor %}
      {% for record in host.records %}
        <details><summary>Imported service evidence · host status {{ record.status }}</summary>
        {% for service in record.services %}
          <p><strong>{{ service.protocol }}/{{ service.port }}</strong> · {{ service.state }}{% if service.name %} · {{ service.name }}{% endif %}
            {% if service.product %} · {{ service.product }}{% endif %}{% if service.version %} {{ service.version }}{% endif %}</p>
          {% if service.extra_info %}<p>{{ service.extra_info }}</p>{% endif %}
          {% if service.banner %}<pre>{{ service.banner }}</pre>{% endif %}
          {% if service.cpes %}<ul>{% for cpe in service.cpes %}<li><code>{{ cpe }}</code></li>{% endfor %}</ul>{% endif %}
          {% if service.http is not none %}<p>HTTP evidence</p><pre>{{ service.http | pretty_json }}</pre>{% endif %}
          {% if service.tls is not none %}<p>TLS evidence</p><pre>{{ service.tls | pretty_json }}</pre>{% endif %}
        {% else %}<p>No service observations.</p>{% endfor %}
        </details>
      {% endfor %}
    </article>{% endfor %}
  </section>
</main>
{% if report.nvd_attribution %}<footer><p>{{ report.nvd_attribution }}</p></footer>{% endif %}
</body>
</html>
""")
