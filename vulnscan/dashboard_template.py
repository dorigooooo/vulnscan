"""Bundled dashboard template with static, inline presentation styles."""

PAGE = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
  <title>vulnscan reports</title>
  <style>
    :root { color-scheme: light; font-family: system-ui, sans-serif; background: #eef3f5; color: #152d3c; }
    * { box-sizing: border-box; }
    body { max-width: 74rem; margin: 0 auto; padding: 1rem clamp(.75rem, 4vw, 2rem) 3rem; }
    nav { display: flex; flex-wrap: wrap; gap: 1rem; padding: 1rem 0; border-bottom: 3px solid #22717b; }
    a { color: #086476; } h1 { margin-top: 1.35rem; }
    section, article, form { background: white; border: 1px solid #d5e1e5; border-radius: .65rem; padding: 1rem; margin: 1rem 0; }
    .table { overflow: auto; } table { border-collapse: collapse; width: 100%; }
    th, td { border-bottom: 1px solid #d5e1e5; padding: .55rem; text-align: left; vertical-align: top; }
    th { background: #e6eff2; } .metrics { display: flex; flex-wrap: wrap; gap: 1rem; }
    .metric { background: #e6eff2; flex: 1 1 8rem; border-radius: .4rem; padding: .65rem; }
    .metric strong { display: block; font-size: 1.3rem; }
    .filters { display: grid; grid-template-columns: repeat(auto-fit, minmax(9rem, 1fr)); gap: .65rem; align-items: end; }
    label, input, select { display: block; } input, select, button { font: inherit; padding: .3rem; width: 100%; }
    button { background: #125c68; color: white; border: 0; border-radius: .25rem; cursor: pointer; }
    pre { background: #eff4f6; padding: .65rem; white-space: pre-wrap; }
    p, li, td, pre { overflow-wrap: anywhere; }
    .critical, .high, .kev { color: #922542; font-weight: 700; }
    .medium { color: #805400; font-weight: 700; }
    @media (max-width: 35rem) { th, td { padding: .4rem; } }
  </style>
</head>
<body>
<nav aria-label="Report navigation"><a href="{{ url_for('index') }}"><strong>vulnscan</strong></a>
  <a href="{{ url_for('compare') }}">Compare reports</a>
  {% if name %}<a href="{{ url_for('overview', name=name) }}">Overview</a><a href="{{ url_for('find', name=name) }}">Findings</a>{% endif %}
</nav>
{% macro finding(item) %}
<article><h3>{{ item.title or item.rule_id }}</h3>
  <p><strong class="{{ item.severity | lower }}">{{ item.severity }}</strong> · {{ item.ip }} ·
     {% if item.port is none %}Host-wide{% else %}{{ item.protocol }}/{{ item.port }}{% endif %} · {{ item.status }}
     {% if item.kev_status %} · <span class="kev">{{ item.kev_status }}</span>{% endif %}</p>
  {% if item.product %}<p>{{ item.product }} {{ item.version or '' }}</p>{% endif %}
  {% if item.triage %}<p><strong>{{ item.triage.status | replace('_', ' ') }}</strong> · {{ item.triage.owner }} · expires {{ item.triage.expires }}</p><p>{{ item.triage.reason }}</p>{% endif %}
  {% if item.review_reason %}<p>{{ item.review_reason }}</p>{% endif %}
  {% if item.description %}<p>{{ item.description }}</p>{% endif %}
  {% if item.evidence %}<details><summary>Evidence</summary><ul>{% for evidence in item.evidence %}<li>{{ evidence }}</li>{% endfor %}</ul></details>{% endif %}
  {% if item.remediation %}<p><strong>Remediation</strong> {{ item.remediation }}</p>{% endif %}
</article>
{% endmacro %}
{% if page == 'index' %}
  <h1>Saved reports</h1>
  {% if reports %}<section class="table"><table><thead><tr><th>Report</th><th>Date</th><th>Scope</th><th>Hosts</th><th>Severity counts</th></tr></thead><tbody>
  {% for item in reports %}<tr><td><a href="{{ url_for('overview', name=item.name) }}">{{ item.name }}</a></td><td>{{ item.date }}</td>
    <td>{{ item.collection.scope if item.collection and item.collection.scope else item.exposure }}</td><td>{{ item.summary.host_count }}</td>
    <td>{% if item.summary.by_severity is mapping %}{% for label, count in item.summary.by_severity.items() %}{% if count is mapping %}{{ label }} {{ count.confirmed|default(0) + count.review|default(0) }}{% if not loop.last %} · {% endif %}{% endif %}{% endfor %}{% endif %}</td></tr>{% endfor %}
  </tbody></table></section>{% else %}<p>No readable reports in this directory.</p>{% endif %}
{% elif page == 'health' %}
  <h1>Assessment diagnostics</h1>
  {% include 'health.html' %}
{% elif page == 'overview' %}
  <h1>Executive summary</h1><p>{{ report.generated_at }} · {{ report.exposure }} exposure</p>
  <p><a href="{{ url_for('health', name=name) }}">Run health</a></p>
  <section class="metrics"><div class="metric">Hosts<strong>{{ report.summary.host_count }}</strong></div>
    <div class="metric">Confirmed<strong>{{ report.summary.confirmed_count }}</strong></div>
    <div class="metric">Needs review<strong>{{ report.summary.review_count }}</strong></div>
    <div class="metric">KEV findings<strong>{{ report.summary.kev_count }}</strong></div>
    {% if report.summary.suppressed_count %}<div class="metric">Suppressed<strong>{{ report.summary.suppressed_count }}</strong></div>{% endif %}</section>
  {% if report.warnings %}<section><details><summary>Assessment warnings</summary><ul>{% for warning in report.warnings %}<li>{{ warning }}</li>{% endfor %}</ul></details></section>{% endif %}
  {% if report.advisory_coverage %}<section><h2>Advisory coverage</h2><ul>{% for status, count in report.summary.advisory_coverage.items() %}<li>{{ status | replace('_', ' ') | capitalize }} · {{ count }}</li>{% endfor %}</ul></section>{% endif %}
  <section><h2>Findings by severity</h2><ul>{% if report.summary.by_severity is mapping %}{% for label, count in report.summary.by_severity.items() %}{% if count is mapping %}<li>{{ label }} · {{ count.confirmed }} confirmed · {{ count.review }} need review</li>{% endif %}{% endfor %}{% endif %}</ul></section>
  <section class="table"><h2>Top 10 risks</h2><table><thead><tr><th>Risk</th><th>Endpoint</th><th>Severity</th><th>Status</th></tr></thead><tbody>
  {% for item in top_risks %}<tr><td>{{ item.title }}{% if item.cve_count %} · {{ item.cve_count }} CVEs{% endif %}</td><td>{{ item.endpoint }}</td><td class="{{ item.severity | lower }}">{{ item.severity }}</td><td>{{ item.status }} {% if item.kev_status %}<span class="kev">{{ item.kev_status }}</span>{% endif %}</td></tr>{% else %}<tr><td colspan="4">No active findings</td></tr>{% endfor %}</tbody></table></section>
  <section><h2>Hosts ranked by risk</h2><ol>{% for host in hosts %}<li><a href="{{ url_for('host_page', name=name, address=host.ip) }}">{{ host.ip }}</a> {{ host.hostnames | join(', ') }}{% if host.device and host.device.label %} · {{ host.device.label }}{% endif %}</li>{% endfor %}</ol></section>
{% elif page == 'host' %}
  <h1>{{ host.ip }}</h1><p>{{ host.hostnames | join(', ') }}</p>
  {% if host.device %}<section><h2>Device context</h2><p>{{ host.device.label or '' }} · {{ host.device.mac or '' }} · {{ host.device.vendor or '' }}</p><ul>{% for reason in host.device.reasons %}<li>{{ reason }}</li>{% endfor %}</ul></section>{% endif %}
  <section class="table"><h2>Recorded services</h2><table><thead><tr><th>Endpoint</th><th>State</th><th>Service</th><th>Product</th></tr></thead><tbody>
  {% for record in host.records %}{% for item in record.services %}<tr><td>{{ item.protocol }}/{{ item.port }}</td><td>{{ item.state }}</td><td>{{ item.name or '' }}</td><td>{{ item.product or '' }} {{ item.version or '' }}</td></tr>{% endfor %}{% endfor %}</tbody></table></section>
  <h2>Findings</h2>{% for item in findings %}{{ finding(item) }}{% else %}<p>No findings recorded for this host.</p>{% endfor %}
{% elif page == 'find' %}
  <h1>Finding search</h1>
  <form class="filters" method="get">
    <label>Search<input name="q" value="{{ filters.q }}"></label>
    <label>Host<input name="host" value="{{ filters.host }}"></label>
    <label>Product<input name="product" value="{{ filters.product }}"></label>
    <label>Severity<select name="severity"><option value="">Any</option>{% for value in severities %}<option{% if filters.severity == value %} selected{% endif %}>{{ value }}</option>{% endfor %}</select></label>
    <label>Status<select name="status"><option value="">Any</option>{% for value, label in [('Confirmed match','Confirmed'), ('Needs review','Needs review'), ('risk_accepted','Risk accepted'), ('false_positive','False positive')] %}<option value="{{ value }}"{% if filters.status == value %} selected{% endif %}>{{ label }}</option>{% endfor %}</select></label>
    <label>KEV<select name="kev"><option value="">Any</option><option value="yes"{% if filters.kev == 'yes' %} selected{% endif %}>Yes</option><option value="no"{% if filters.kev == 'no' %} selected{% endif %}>No</option></select></label>
    <button type="submit">Filter</button>
  </form>
  <p>{{ findings | length }} matches</p>{% for item in findings %}{{ finding(item) }}{% endfor %}
{% elif page == 'compare' %}
  <h1>Compare reports</h1>
  <form class="filters" method="get"><label>Older report<select name="old" required><option value="">Select report</option>{% for item in reports %}<option value="{{ item.name }}"{% if old == item.name %} selected{% endif %}>{{ item.name }}</option>{% endfor %}</select></label>
    <label>Newer report<select name="new" required><option value="">Select report</option>{% for item in reports %}<option value="{{ item.name }}"{% if new == item.name %} selected{% endif %}>{{ item.name }}</option>{% endfor %}</select></label><button type="submit">Compare</button></form>
  {% if error %}<p role="alert">{{ error }}</p>{% endif %}
  {% if changes %}<section><h2>Assessment changes</h2><div class="metrics">
    {% for key, label in [('new_ports','New ports'),('closed_ports','Closed ports'),('new_findings','New findings'),('fixed_findings','Fixed findings'),('changed_findings','Changed findings')] %}<div class="metric">{{ label }}<strong>{{ changes[key] | length }}</strong></div>{% endfor %}
  </div>{% for note in changes.coverage_changes.notes %}<p>{{ note }}</p>{% endfor %}<details><summary>Full diff and coverage changes</summary><pre>{{ changes | tojson(indent=2) }}</pre></details></section>{% endif %}
{% endif %}
</body></html>"""
