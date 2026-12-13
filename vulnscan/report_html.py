"""Shared autoescaped HTML report templates."""

from __future__ import annotations

import json
from pathlib import Path

from jinja2 import Environment, StrictUndefined

from .metrics import HEALTH_TABLE

_JINJA = Environment(autoescape=True, undefined=StrictUndefined, trim_blocks=True, lstrip_blocks=True)
_JINJA.filters["pretty_json"] = lambda value: json.dumps(value, indent=2, allow_nan=False)
_THEME = (Path(__file__).parent / "assets" / "theme.css").read_text(encoding="utf-8")

FIREWALL_SECTION = """
{% if firewall %}
<section class="panel" aria-labelledby="firewall-exposure">
  <h2 id="firewall-exposure">Firewall exposure</h2>
  <p>Reachability reflects the imported FortiGate policy snapshot. Listener states come from the inventory.</p>
  {% if firewall.wan_interfaces %}<p>WAN interfaces {{ firewall.wan_interfaces | join(', ') }}</p>{% endif %}
  <dl class="metrics">{% for status, count in firewall.counts.items() %}<div><dt>{{ status }}</dt><dd>{{ count }}</dd></div>{% endfor %}</dl>
  {% if firewall.warnings %}<ul>{% for warning in firewall.warnings %}<li>{{ warning }}</li>{% endfor %}</ul>{% endif %}
  <h3>Firewall configuration findings</h3>
  {% for issue in firewall.findings %}
    <article><h4>{{ issue.title }}</h4><p><strong class="{{ issue.severity | lower }}">{{ issue.severity }}</strong>
      · <code>{{ issue.rule_id }}</code>{% if issue.ip %} · {{ issue.ip }}{% endif %}</p>
      <ul>{% for line in issue.evidence %}<li>{{ line }}</li>{% endfor %}</ul>
      <p><strong>Remediation</strong> {{ issue.remediation }}</p></article>
  {% else %}<p>No firewall configuration rules matched.</p>{% endfor %}
  {% if firewall.get('more_findings') %}<p>See the exported report for the remaining firewall findings.</p>{% endif %}
  {% if firewall.endpoints %}<details><summary>Recorded endpoint paths</summary>
    <div class="table-wrap"><table><thead><tr><th scope="col">Endpoint</th><th scope="col">Recorded state</th><th scope="col">Exposure</th>
      <th scope="col">Policy and VIP evidence</th></tr></thead><tbody>
    {% for endpoint in firewall.endpoints %}<tr><td>{{ endpoint.ip }} · {{ endpoint.protocol }}/{{ endpoint.port }}</td>
      <td>{{ endpoint.observed_states | join(', ') }}</td>
      <td>{{ endpoint.status }}</td><td>
      {% if endpoint.policy_ids %}<div>Policies {{ endpoint.policy_ids | join(', ') }}</div>{% endif %}
      {% if endpoint.vip_names %}<div>VIPs {{ endpoint.vip_names | join(', ') }}</div>{% endif %}
      {% for reason in endpoint.reasons %}<div>{{ reason }}</div>{% endfor %}
    </td></tr>{% endfor %}</tbody></table></div>
    {% if firewall.get('more_endpoints') %}<p>Showing the first {{ firewall.endpoints | length }} paths. See the JSON or HTML export for all endpoints.</p>{% endif %}
  </details>{% endif %}
</section>
{% endif %}
"""

FIREWALL_FINDING = """
{% if item.get('firewall') %}
  <p><strong>{{ item.firewall.status }}</strong> · Original severity {{ item.original_severity }}
    · {{ item.firewall_priority }} priority
  {% if item.firewall.policy_ids %} · Policies {{ item.firewall.policy_ids | join(', ') }}{% endif %}
  {% if item.firewall.vip_names %} · VIPs {{ item.firewall.vip_names | join(', ') }}{% endif %}</p>
  {% for reason in item.firewall.reasons %}<p>{{ reason }}</p>{% endfor %}
{% endif %}
"""

_HTML = _JINJA.from_string("""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
  <title>{{ label }} · vulnscan</title>
  <style>""" + _THEME + """</style>
</head>
<body class="snapshot">
{% macro finding(item, review=false) %}
  <div class="finding{% if review %} review{% endif %}">
    <h4>{{ item.title }}{% if item.title != item.rule_id %} <code>{{ item.rule_id }}</code>{% endif %}</h4>
    <p><strong class="{{ item.severity | lower }}">{{ item.severity }}</strong> · {% if item.port is none %}Host-wide{% else %}{{ item.protocol }}/{{ item.port }}{% endif %}
      {% if item.kev_status %} · <strong class="tag">{{ item.kev_status }}</strong>{% endif %}
      {% if item.cvss_score is not none %} · CVSS v3.1 {{ item.cvss_score }}{% if item.cvss_source %} ({{ item.cvss_source }}){% endif %}{% endif %}</p>
""" + FIREWALL_FINDING + """
    {% if item.description %}<p>{{ item.description }}</p>{% endif %}
    {% if item.triage %}<p><strong>{{ item.triage.status | replace('_', ' ') | capitalize }}</strong> · {{ item.triage.owner }} · expires {{ item.triage.expires }}</p>
    <p>{{ item.triage.reason }}</p>{% endif %}
    {% if item.review_reason %}<p><strong>Review reason</strong> {{ item.review_reason }}</p>{% endif %}
    <p><strong>Evidence</strong></p>
    <ul>{% for entry in item.evidence %}<li>{{ entry }}</li>{% endfor %}</ul>
    <p><strong>Remediation</strong> {{ item.remediation }}</p>
  </div>
{% endmacro %}
<header>
  <h1>Vulnerability assessment</h1>
  <p><span title="{{ report_id }}">{{ label }}</span> · {{ report.exposure | capitalize }} exposure</p>
  <p>Inventory <code>{{ report.inventory_source }}</code></p>
  {% if report.collection %}<p>Scope {{ report.collection.scope }}{% if report.collection.vantage %} · Vantage {{ report.collection.vantage }}{% endif %}</p>
    {% if report.collection.nmap_options %}<p>Recorded Nmap options <code>{{ report.collection.nmap_options | join(' ') }}</code></p>{% endif %}
  {% endif %}
</header>
<main>
  <section class="panel" aria-labelledby="executive-summary">
    <h2 id="executive-summary">Executive summary</h2>
    <dl class="metrics">
      <div><dt>Hosts</dt><dd>{{ report.summary.host_count }}</dd></div>
      <div><dt>Confirmed matches</dt><dd>{{ report.summary.confirmed_count }}</dd></div>
      <div><dt>Needs review</dt><dd>{{ report.summary.review_count }}</dd></div>
      <div><dt>KEV findings</dt><dd>{{ report.summary.kev_count }}</dd></div>
      {% if report.summary.suppressed_count %}<div><dt>Suppressed</dt><dd>{{ report.summary.suppressed_count }}</dd></div>{% endif %}
    </dl>
    <p>Confirmed matches are supported by imported evidence. For CVEs, verify the installed build and configuration against the vendor advisory.</p>
    {% if not report.advisory_lookup_enabled %}<p>Advisory lookups were disabled for this assessment.</p>{% endif %}
    {% if report.kev_catalog %}<p>KEV catalog {{ report.kev_catalog.version }} · downloaded {{ report.kev_catalog.fetched_at }}{% if report.kev_catalog.stale %} · cached snapshot{% endif %}</p>{% endif %}
    {% if report.warnings %}<details><summary>Assessment warnings ({{ report.warnings | length }})</summary>
      <ul>{% for warning in report.warnings %}<li>{{ warning }}</li>{% endfor %}</ul>
    </details>{% endif %}
    {% if report.advisory_coverage %}<details><summary>Advisory coverage ({{ report.advisory_coverage | length }} endpoints)</summary>
      <p>{% for status, count in report.summary.advisory_coverage.items() %}{{ status | replace('_', ' ') | capitalize }} {{ count }}{% if not loop.last %} · {% endif %}{% endfor %}</p>
      <ul>{% for item in report.advisory_coverage %}<li>{{ item.ip }} · {{ item.protocol }}/{{ item.port }} · {{ item.reason }}</li>{% endfor %}</ul>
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
        <tr><td>{{ item.title }}{% if item.cve_count %} · {{ item.cve_count }} CVE{% if item.cve_count != 1 %}s{% endif %}{% endif %}</td><td>{{ item.endpoint }}</td>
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
          <td>{{ host.review_count }}</td></tr>
      {% endfor %}</tbody>
    </table></div>{% else %}<p>No hosts were imported.</p>{% endif %}
  </section>
  {% set firewall = report.get('firewall_exposure') %}
""" + FIREWALL_SECTION + """
  <section aria-labelledby="host-details">
    <h2 id="host-details">Host details</h2>
    {% for host in sections %}<article class="host" id="host-{{ loop.index }}">
      <h3>{{ host.ip }}</h3>
      {% if host.hostnames %}<p>Hostnames {{ host.hostnames | join(", ") }}</p>{% endif %}
      {% if host.device %}<p>Device{% if host.device.label %} · {{ host.device.label }}{% endif %}{% if host.device.mac %} · {{ host.device.mac }}{% endif %}{% if host.device.vendor %} · {{ host.device.vendor }}{% endif %}</p>
        {% if host.device.reasons %}<ul>{% for reason in host.device.reasons %}<li>{{ reason }}</li>{% endfor %}</ul>{% endif %}
      {% endif %}
      {% if host.confirmed or not host.advisory_groups %}<h4>Confirmed findings</h4>
      {% for item in host.confirmed %}{{ finding(item) }}{% else %}<p>None recorded.</p>{% endfor %}{% endif %}
      {% if host.review or not host.advisory_groups %}<h4>Findings needing review</h4>
      {% for item in host.review %}{{ finding(item, true) }}{% else %}<p>None recorded.</p>{% endfor %}{% endif %}
      {% if host.advisory_groups %}<h4>Product advisories</h4>
        {% for group in host.advisory_groups %}<details>
          <summary><strong>{{ group.title }}</strong> · {{ group.cve_count }} CVE{% if group.cve_count != 1 %}s{% endif %}
            · <strong class="{{ group.severity | lower }}">{{ group.severity }}</strong>
            {% if group.kev_status %} · <strong class="tag">{{ group.kev_status }}</strong>{% endif %}</summary>
          {% if group.confirmed %}<p><strong>Confirmed matches</strong></p>
          {% for item in group.confirmed %}{{ finding(item) }}{% endfor %}{% endif %}
          {% if group.review %}<p><strong>Needs review</strong></p>
          {% for item in group.review %}{{ finding(item, true) }}{% endfor %}{% endif %}
        </details>{% endfor %}
      {% endif %}
      {% if host.suppressed %}<details><summary>Suppressed findings ({{ host.suppressed | length }})</summary>
        {% for item in host.suppressed %}{{ finding(item) }}{% endfor %}
      </details>{% endif %}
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
""")
_HTML_END = _JINJA.from_string(HEALTH_TABLE + """
</main>
{% if report.nvd_attribution %}<footer><p>{{ report.nvd_attribution }}</p></footer>{% endif %}
</body>
</html>
""")
