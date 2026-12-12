# vulnscan

`vulnscan` evaluates configuration evidence from local JSON inventories and Nmap XML exports. It requires Python 3.11 or later.

## Install and run

From the project root, install the CLI with `python -m pip install .` or install the editable package and test runner with `python -m pip install -r requirements.txt`.

```text
vulnscan assets.json
vulnscan inventory.xml --exposure external --output reports
```

To run from the source checkout, use `python -m vulnscan.cli assets.json`. The CLI writes timestamped JSON, CSV, and standalone HTML files in `reports/` by default. It prints their paths with the findings as JSON and sends assessment warnings to standard error.

The CLI checks imported service and TLS evidence, queries NVD for versioned product matches, and cross-checks CVEs against CISA KEV. Use `--no-advisories` to run local checks without advisory lookups. `--exposure` defaults to `internal`. Choose `external` for evidence collected from an external vantage point. The CLI then rates database, RDP, and VNC listeners High and records the assessment context on each finding.

## Compare assessments

Run `vulnscan --diff old.json new.json` with two generated JSON reports from the same collection vantage point. The comparison prints JSON with verified open/closed transitions, new and resolved findings, changes to existing findings, and changes in coverage.

An explicitly closed port verifies that the endpoint exposure was resolved. For endpoints still recorded open, supported HTTP and TLS rules require positive evidence of resolution. Missing, conflicting, and filtered observations go under `coverage_changes`. A CVE disappearing from a report does not establish that the package was patched.

HTTP comparisons need the same recorded `http.url` and `http.method` when a method is recorded. For TLS, include `tls.server_name` when the collector used SNI and `tls.rejected_protocols` when a deprecated version was explicitly tested and rejected.

## Sample report

[Open the sample HTML report](docs/sample-report.html). It uses synthetic assets and advisory records, including a simulated KEV match and a finding that needs review.

![Executive summary and host details from a synthetic vulnscan assessment](docs/images/sample-report.png)

Regenerate the HTML from the [synthetic inventory fixture](tests/fixtures/synthetic_inventory.json) with `python -m docs.generate_sample` from the project root. The generator uses local data for both CVE and KEV evidence.

## Inventory input

JSON uses a `hosts` array. Each host has an `ip` and may include `status`, `hostnames`, and `services`. Each service supplies a `port` and its recorded `state`. Optional identification fields include `name`, `product`, `version`, `protocol`, `identification_method`, and `cpes`. TCP is the default transport.

```json
{
  "hosts": [{
    "ip": "192.0.2.25",
    "services": [{"port": 3389, "state": "open", "name": "ms-wbt-server"}]
  }]
}
```

For TLS assessments, attach a `tls` object to the service. For example, `{"protocols": ["TLSv1", "TLSv1.2"], "expires_at": "2026-01-15T09:00:00Z", "self_signed": true, "subject": "CN=console.example", "issuer": "CN=console.example"}` records supported versions and server certificate details. Supply `self_signed` only when the collector has determined it. Nmap XML imports service fields, so use JSON to supply these certificate and protocol observations.

## Tests

Run `python -m pytest` with the development dependencies installed. Advisory tests mock network requests.
