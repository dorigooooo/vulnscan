"""Autoescaped dashboard pages and their shared navigation."""

PAGE = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{ {'index':'Saved reports', 'overview':'Overview', 'hosts':'Hosts', 'host':'Host details',
             'find':'Findings', 'finding':'Finding details', 'compare':'Compare', 'triage':'Triage',
             'health':'Run health', 'start':'Start here', 'missing':'Page unavailable'}[page] }}{% if report_label %} · {{ report_label }}{% endif %} · vulnscan</title>
  <link rel="stylesheet" href="{{ url_for('assets', asset='theme.css') }}">
  <link rel="icon" href="{{ url_for('assets', asset='favicon.svg') }}" type="image/svg+xml">
  <script src="{{ url_for('assets', asset='dashboard.js') }}" defer></script>
</head>
<body>
<a class="skip-link" href="#content">Skip to content</a>
{% set selected = name or (reports[0].name if reports else '') %}
<div class="shell">
<aside class="sidebar"><nav aria-label="Report navigation">
  <a class="brand" href="{{ url_for('index') }}"><strong>vulnscan</strong></a>
  <a href="{{ url_for('start') }}"{% if page == 'start' %} aria-current="page"{% endif %}>Start here</a>
  {% if selected %}{% for route, label in [('overview','Overview'),('host_list','Hosts'),('find','Findings')] %}
  <a href="{{ url_for(route, name=selected) }}"{% if request.endpoint == route %} aria-current="page"{% endif %}>{{ label }}</a>
  {% endfor %}{% endif %}
  <a href="{{ url_for('compare') }}"{% if page == 'compare' %} aria-current="page"{% endif %}>Compare</a>
  {% if selected %}{% for route, label in [('triage','Triage'),('health','Run health')] %}
  <a href="{{ url_for(route, name=selected) }}"{% if request.endpoint == route %} aria-current="page"{% endif %}>{{ label }}</a>
  {% endfor %}{% endif %}
</nav></aside>
<div class="workspace"><header class="topbar">
{% if reports %}
  <form action="{{ url_for('select') }}" method="get" data-loading>
    <label>Report<select name="report">
      {% if selected and selected not in reports[:40] | map(attribute='name') | list %}<option value="{{ selected }}" selected>{{ report_label or 'Saved assessment' }}</option>{% endif %}
      {% for item in reports[:40] %}<option value="{{ item.name }}"{% if selected == item.name %} selected{% endif %}>
        {{ item.label }}
      </option>{% endfor %}
    </select></label><button type="submit">View</button>
  </form>
{% endif %}
{% if selected %}
  <form action="{{ url_for('find', name=selected) }}" method="get" role="search" aria-label="Search this report" data-loading>
    <label>Search findings<input name="q" maxlength="250" type="search"></label><button type="submit">Search</button>
  </form>
{% endif %}
  <button class="theme-control" type="button" data-theme-control
          aria-label="Change theme" title="Change theme" aria-pressed="false" hidden>
    <svg data-theme-moon viewBox="0 0 24 24" aria-hidden="true" focusable="false">
      <path d="M21 13a9 9 0 0 1-10-10 9 9 0 1 0 10 10Z"/>
    </svg>
    <svg data-theme-sun viewBox="0 0 24 24" aria-hidden="true" focusable="false" hidden>
      <circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M19 5l-1.5 1.5m-11 11L5 19"/>
    </svg>
  </button>
  <span id="loading-status" role="status"></span>
</header>
<main id="content" tabindex="-1">
{% macro pagination() %}
{% if paging.pages > 1 %}<nav class="pagination" aria-label="Pagination">
  {% if paging.page > 1 %}<a href="{{ query_url(page=paging.page - 1) }}">Previous</a>{% endif %}
  <span>Page {{ paging.page }} of {{ paging.pages }}</span>
  {% if paging.page < paging.pages %}<a href="{{ query_url(page=paging.page + 1) }}">Next</a>{% endif %}
</nav>{% endif %}
{% endmacro %}
{% macro crumbs(parent, label) %}
<nav class="breadcrumb" aria-label="Breadcrumb">
  <a href="{{ url_for('index') }}">Saved reports</a> › <a href="{{ url_for('overview', name=name) }}">Overview</a>
  › <a href="{{ url_for(parent, name=name) }}">{{ label }}</a> › <span aria-current="page">Details</span>
</nav>
{% endmacro %}
{% macro finding(item) %}
<article><h2>Assessment evidence</h2>
  <p><strong class="badge {{ item.severity | lower }}">{{ item.severity }}</strong> · {{ item.ip }} ·
     {% if item.port is none %}Host-wide{% else %}{{ item.protocol }}/{{ item.port }}{% endif %} · {{ item.status }}
     {% if item.kev_status %} · <span class="kev">{{ item.kev_status }}</span>{% endif %}</p>
  <p><code id="copy-rule">{{ item.rule_id }}</code> <button type="button" data-copy="copy-rule" hidden>Copy rule ID</button></p>
  {% if safe_key %}<p><code id="copy-triage">vulnscan triage "{{ safe_key }}" --accept --reason "REPLACE_WITH_REASON" --days 90</code>
  <button type="button" data-copy="copy-triage" hidden>Copy triage command</button></p>{% endif %}
  <p id="copy-status" role="status"></p>
  {% if item.product %}<p>{{ item.product }} {{ item.version or '' }}</p>{% endif %}
  {% include 'firewall_finding.html' %}
  {% if item.triage %}<p><strong>{{ item.triage.status | replace('_', ' ') }}</strong> · {{ item.triage.owner }} · expires {{ item.triage.expires }}</p><p>{{ item.triage.reason }}</p>{% endif %}
  {% if item.review_reason %}<p>{{ item.review_reason }}</p>{% endif %}
  {% if item.description %}<p>{{ item.description }}</p>{% endif %}
  {% if item.evidence %}<ul class="evidence">{% for evidence in item.evidence %}<li>{{ evidence }}</li>{% endfor %}</ul>{% endif %}
  {% if item.remediation %}<p><strong>Remediation</strong> {{ item.remediation }}</p>{% endif %}
</article>
{% endmacro %}
{% macro findings_table() %}
  <div class="table scroll" tabindex="0" role="region" aria-label="Finding results"><table>
  <thead><tr>{% for field, label in [('rule','Rule or CVE'), ('ip','Host'), ('product','Product'), ('severity','Severity'), ('status','Status')] %}
    <th scope="col"{% if sort == field %} aria-sort="{{ 'descending' if request.args.get('dir') == 'desc' else 'ascending' }}"{% endif %}>
      {% if sort %}<a href="{{ sort_url(field) }}">{{ label }}</a>{% else %}{{ label }}{% endif %}</th>
  {% endfor %}</tr></thead><tbody>
  {% for index, entry in findings %}<tr data-row>
    <td><a href="{{ url_for('finding_page', name=name, index=index) }}">{{ entry.rule_id }}</a><br>{{ entry.title or '' }}
      {% if page == 'host' and (entry.evidence or entry.triage) %}<details><summary>Evidence and triage</summary>
        {% if entry.triage %}<p>{{ entry.triage.owner }} · {{ entry.triage.reason }}</p>{% endif %}
        {% if entry.evidence %}<ul>{% for line in entry.evidence %}<li>{{ line }}</li>{% endfor %}</ul>{% endif %}
      </details>{% endif %}</td>
    <td>{{ entry.ip }}{% if entry.port is not none %}<br>{{ entry.protocol }}/{{ entry.port }}{% endif %}</td>
    <td>{{ entry.product or '—' }} {{ entry.version or '' }}</td>
    <td><span class="badge {{ entry.severity | lower }}">{{ entry.severity }}</span></td>
    <td>{{ status_label(entry) | replace('_', ' ') }}{% if entry.kev_status %}<br><strong class="kev">{{ entry.kev_status }}</strong>{% endif %}
      {% if entry.firewall %}<br>{{ entry.firewall.status }}{% endif %}</td>
  </tr>{% else %}<tr><td colspan="5">No findings match this view.</td></tr>{% endfor %}
  </tbody></table></div>{{ pagination() }}
{% endmacro %}
{% if page == 'start' %}
  <h1>Start here</h1>
  <ol>
    <li><h2>Collect an Nmap XML export</h2><p>Use Nmap separately on systems you own or have written permission to assess. Save the XML export as <code>scan.xml</code>.</p></li>
    <li><h2>Import with vulnscan</h2><p>From the project folder, run <code>vulnscan analyze scan.xml</code>. The default report folder is <code>reports</code>.</p></li>
    <li><h2>View the results</h2><p>Open <a href="{{ url_for('index') }}">saved reports</a> after the assessment completes, or open the HTML path printed in your terminal.</p></li>
  </ol>
{% elif page == 'index' %}
  <h1>Saved reports</h1>
  {% if reports %}<section class="table"><table><thead><tr><th>Report</th><th>Scope</th><th>Hosts</th><th>Severity counts</th></tr></thead><tbody>
  {% for item in report_rows %}<tr data-row><td><a href="{{ url_for('overview', name=item.name) }}" title="{{ item.name }}">{{ item.label }}</a></td>
    <td>{{ item.collection.scope if item.collection and item.collection.scope else item.exposure }}</td><td>{{ item.summary.host_count }}</td>
    <td>{% if item.summary.by_severity is mapping %}{% for label, count in item.summary.by_severity.items() %}{% if count is mapping %}{{ label }} {{ count.confirmed|default(0) + count.review|default(0) }}{% if not loop.last %} · {% endif %}{% endif %}{% endfor %}{% endif %}</td></tr>{% endfor %}
  </tbody></table></section>{{ pagination() }}{% else %}<p>No readable reports. Run <code>vulnscan analyze PATH_TO.xml</code> to generate one.</p>{% endif %}
{% elif page == 'health' %}
  <h1>Assessment diagnostics</h1>
  {% include 'health.html' %}
{% elif page == 'overview' %}
  <h1>Executive summary</h1><p><span title="{{ name }}">{{ report_label }}</span> · {{ report.exposure }} exposure</p>
  <p><a href="{{ url_for('health', name=name) }}">Run health</a></p>
  <section class="metrics"><div class="metric">Hosts<strong>{{ report.summary.host_count }}</strong></div>
    <div class="metric">Confirmed<strong>{{ report.summary.confirmed_count }}</strong></div>
    <div class="metric">Needs review<strong>{{ report.summary.review_count }}</strong></div>
    <div class="metric">KEV findings<strong>{{ report.summary.kev_count }}</strong></div>
    {% if report.summary.suppressed_count %}<div class="metric">Suppressed<strong>{{ report.summary.suppressed_count }}</strong></div>{% endif %}</section>
  {% if report.warnings %}<section><details><summary>Assessment warnings</summary><ul>{% for warning in report.warnings %}<li>{{ warning }}</li>{% endfor %}</ul></details></section>{% endif %}
  {% if report.advisory_coverage %}<section><h2>Advisory coverage</h2><ul>{% for status, count in report.summary.advisory_coverage.items() %}<li>{{ status | replace('_', ' ') | capitalize }} · {{ count }}</li>{% endfor %}</ul></section>{% endif %}
  {% set firewall = report.firewall_exposure %}{% include 'firewall.html' %}
  <section><h2>Findings by severity</h2><ul class="breakdown">{% for label, count, width in breakdown %}
    <li><strong class="{{ label | lower }}">{{ label }}</strong>
      <svg class="{{ label | lower }}" viewBox="0 0 100 3" preserveAspectRatio="none" aria-hidden="true"><rect width="{{ width }}" height="3" rx="1" fill="currentColor"/></svg>
      <span>{{ count }}</span></li>{% endfor %}</ul></section>
  <section><h2>Confirmed findings over time</h2>
    {% if trend | length > 1 %}<svg class="trend" viewBox="0 0 320 112" role="img" aria-label="Confirmed findings across recent assessments">
      <polyline points="{% for point in trend %}{{ point.x }},{{ point.y }} {% endfor %}" fill="none" stroke="currentColor" stroke-width="2"/>
      {% for point in trend %}<circle cx="{{ point.x }}" cy="{{ point.y }}" r="4" fill="currentColor"><title>{{ point.date }} · {{ point.count }} confirmed</title></circle>{% endfor %}
    </svg><details><summary>Trend values</summary><ul>{% for point in trend %}<li>{{ point.date }} · {{ point.count }} confirmed</li>{% endfor %}</ul></details>
    {% else %}<p>Generate a second assessment to see a trend.</p>{% endif %}
  </section>
  <section class="table"><h2>Top 10 risks</h2><table><thead><tr><th>Risk</th><th>Endpoint</th><th>Severity</th><th>Status</th></tr></thead><tbody>
  {% for item in top_risks %}<tr><td>{{ item.title }}{% if item.cve_count %} · {{ item.cve_count }} CVEs{% endif %}</td><td>{{ item.endpoint }}</td><td class="{{ item.severity | lower }}">{{ item.severity }}</td><td>{{ item.status }} {% if item.kev_status %}<span class="kev">{{ item.kev_status }}</span>{% endif %}</td></tr>{% else %}<tr><td colspan="4">No active findings</td></tr>{% endfor %}</tbody></table></section>
  <section><h2>Hosts ranked by risk</h2><ol>{% for host in hosts %}<li><a href="{{ url_for('host_page', name=name, address=host.ip) }}">{{ host.ip }}</a> {{ host.hostnames | join(', ') }}{% if host.device and host.device.label %} · {{ host.device.label }}{% endif %}</li>{% endfor %}</ol><a href="{{ url_for('host_list', name=name) }}">View all hosts</a></section>
{% elif page == 'hosts' %}
  <h1>Hosts</h1>
  <form class="filters" method="get" data-loading><label>Host or address<input name="q" value="{{ query }}" maxlength="250"></label>
  <button type="submit">Filter hosts</button></form>
  <section class="table scroll" tabindex="0" aria-label="Host results"><table><thead><tr>
    <th scope="col"><a href="{{ sort_url('ip') }}">Address</a></th><th scope="col">Hostname</th><th scope="col">Device</th>
    </tr></thead><tbody>
    {% for host in hosts %}<tr data-row><td><a href="{{ url_for('host_page', name=name, address=host.ip) }}">{{ host.ip }}</a></td>
    <td>{{ host.hostnames | join(', ') }}</td><td>{{ host.device.label if host.device else '—' }}</td></tr>
    {% else %}<tr><td colspan="3">No hosts match this view.</td></tr>{% endfor %}
  </tbody></table></section>{{ pagination() }}
{% elif page == 'host' %}
  {{ crumbs('host_list','Hosts') }}
  <h1>{{ host.ip }}</h1><p>{{ host.hostnames | join(', ') }}</p>
  {% if host.device %}<section><h2>Device context</h2><p>{{ host.device.label or '' }} · {{ host.device.mac or '' }} · {{ host.device.vendor or '' }}</p><ul>{% for reason in host.device.reasons %}<li>{{ reason }}</li>{% endfor %}</ul></section>{% endif %}
  <section class="table"><h2>Recorded services</h2><table><thead><tr><th>Endpoint</th><th>State</th><th>Service</th><th>Product</th></tr></thead><tbody>
  {% for record in host.records %}{% for item in record.services %}<tr><td>{{ item.protocol }}/{{ item.port }}</td><td>{{ item.state }}</td><td>{{ item.name or '' }}</td><td>{{ item.product or '' }} {{ item.version or '' }}</td></tr>{% endfor %}{% endfor %}</tbody></table></section>
  <h2>Findings</h2>{{ findings_table() }}
  {% if findings %}<p class="muted">Recorded evidence and analyst decisions are available in each finding.</p>{% endif %}
{% elif page == 'finding' %}
  {{ crumbs('find','Findings') }}
  <h1>{{ item.title or item.rule_id }}</h1>{{ finding(item) }}
{% elif page in ('find', 'triage') %}
  <h1>{{ 'Triage' if page == 'triage' else 'Finding search' }}</h1>
  {% if page == 'triage' %}<p>Review saved decisions here. To add a decision, run <code>vulnscan triage --help</code>.</p>{% endif %}
  <form class="filters" method="get" data-loading>
    <label>Search<input name="q" value="{{ filters.q }}"></label>
    <label>Host<input name="host" value="{{ filters.host }}"></label>
    <label>Product<input name="product" value="{{ filters.product }}"></label>
    <label>Severity<select name="severity"><option value="">Any</option>{% for value in severities %}<option{% if filters.severity == value %} selected{% endif %}>{{ value }}</option>{% endfor %}</select></label>
    <label>Status<select name="status"><option value="">Any</option>{% for value, label in [('Confirmed match','Confirmed'), ('Needs review','Needs review'), ('risk_accepted','Risk accepted'), ('false_positive','False positive')] %}<option value="{{ value }}"{% if filters.status == value %} selected{% endif %}>{{ label }}</option>{% endfor %}</select></label>
    <label>KEV<select name="kev"><option value="">Any</option><option value="yes"{% if filters.kev == 'yes' %} selected{% endif %}>Yes</option><option value="no"{% if filters.kev == 'no' %} selected{% endif %}>No</option></select></label>
    <button type="submit">Filter</button>
  </form>
  <p>{{ paging.total }} matches {% for key, value in filters.items() if value %}
    <a class="chip" href="{{ query_url(**{key:'', 'page':1}) }}" aria-label="Clear {{ key }} filter">{{ key | capitalize }} · {{ value }} ×</a>
  {% endfor %}</p>{{ findings_table() }}
{% elif page == 'compare' %}
  <h1>Compare reports</h1>
  <form class="filters" method="get" data-loading><label>Older report<select name="old" required><option value="">Select report</option>{% for item in reports %}<option value="{{ item.name }}"{% if old == item.name %} selected{% endif %}>{{ item.label }}</option>{% endfor %}</select></label>
    <label>Newer report<select name="new" required><option value="">Select report</option>{% for item in reports %}<option value="{{ item.name }}"{% if new == item.name %} selected{% endif %}>{{ item.label }}</option>{% endfor %}</select></label><button type="submit">Compare</button></form>
  {% if error %}<p role="alert">{{ error }}</p>{% endif %}
  {% if changes %}<section><h2>Assessment changes</h2><div class="metrics">
    {% for key, label in [('new_ports','New ports'),('closed_ports','Closed ports'),('new_findings','New findings'),('fixed_findings','Fixed findings'),('changed_findings','Changed findings')] %}<div class="metric">{{ label }}<strong>{{ changes[key] | length }}</strong></div>{% endfor %}
  </div>{% for note in changes.coverage_changes.notes %}<p>{{ note }}</p>{% endfor %}<details><summary>Full diff and coverage changes</summary><pre>{{ changes | tojson(indent=2) }}</pre></details></section>{% endif %}
{% elif page == 'missing' %}
  <h1>Page unavailable</h1><p>This report or detail may have moved, or the file could not be read.</p>
  <p><a href="{{ url_for('index') }}">Return to saved reports</a></p>
{% endif %}
</main></div></div></body></html>"""
