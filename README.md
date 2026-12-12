# vulnscan

[![Tests](https://github.com/dorigooooo/vulnscan/actions/workflows/tests.yml/badge.svg)](https://github.com/dorigooooo/vulnscan/actions/workflows/tests.yml)

`vulnscan` imports existing Nmap XML exports or JSON inventories. It checks recorded service, HTTP, and TLS configuration, matches product and version evidence to NVD advisories, and cross-checks those CVEs against CISA's Known Exploited Vulnerabilities (KEV) catalog. It writes timestamped JSON, CSV, and self-contained HTML reports.

**Authorized use only.** Use evidence from systems you own or have written permission to assess. The tool is for detection and reporting only. Scope options filter imported host records, and advisory lookups query public catalogs.

## Install

Use Python 3.11 or later. Run the command for your platform from the project root.

```powershell
py -3 -m pip install .
```

```sh
python3 -m pip install .
```

Run `vulnscan --help` for examples covering every option. From the source checkout, the equivalent entry point is `py -m vulnscan.cli` on Windows or `python3 -m vulnscan.cli` on Linux.

If you collect Nmap XML, install Nmap using the Windows installer or your Linux distribution's package manager, then run `nmap --version` to verify the installation. You can import an existing XML or JSON file without installing Nmap locally. [Official Nmap downloads](https://nmap.org/download.html) · [Nmap installation guide](https://nmap.org/book/install.html)

### Optional NVD API key

Submit the NVD key request form and follow the activation link sent to your email. Set `NVD_API_KEY` in the shell that runs `vulnscan`. Lookups also work without a key at the slower public rate. [Request an NVD API key](https://nvd.nist.gov/developers/request-an-api-key)

PowerShell

```powershell
$env:NVD_API_KEY = '<your-key>'
```

Linux shell

```sh
export NVD_API_KEY='<your-key>'
```

Use `--no-advisories` for configuration and TLS checks without NVD or KEV requests. NVD receives the derived product CPE for each lookup. This product uses data from the NVD API but is not endorsed or certified by the NVD. [NVD Vulnerability API](https://nvd.nist.gov/developers/vulnerabilities)

## Example workflow

1. Export an authorized Nmap collection to `scan.xml`. In your collection command, Nmap's `-sV` option records service versions and `-oX scan.xml` selects XML output. The importer also reads recorded `ssl-cert`, `ssl-enum-ciphers`, `http-headers`, and `http-title` results. You can also start with a JSON inventory. [Nmap service version detection](https://nmap.org/book/man-version-detection.html) · [Nmap XML output](https://nmap.org/book/man-output.html)
2. Import the file and assess the selected hosts. The example keeps records under `192.0.2.0/24` and excludes `192.0.2.1`.

   ```text
   vulnscan scan.xml --scope 192.0.2.0/24 --exclude 192.0.2.1
   ```

3. Open the `.html` file listed in the terminal summary. The default output directory is `reports/`. The companion JSON preserves the imported evidence and findings, and the CSV contains one row per finding. Use `--json-stdout` to print the full findings and report paths as JSON for a script.
4. Import a later collection from the same vantage point and with the same scope. Use `--vantage "Lab management VLAN"` on both imports to record the collection point. Reports record the selected scope and a limited set of coverage-relevant Nmap options. The diff flags changes to these fields. Substitute the two generated report paths, oldest first.

   ```text
   vulnscan --diff old.json new.json
   ```

### Sample report

[Open the sample HTML report](docs/sample-report.html). It uses synthetic assets and advisory records, including a simulated KEV match and a finding that needs review.

![Executive summary and host details from a synthetic vulnscan assessment](docs/images/sample-report.png)

Regenerate the HTML from the [synthetic inventory fixture](tests/fixtures/synthetic_inventory.json) with `python -m docs.generate_sample` from the project root. The generator uses local data for both CVE and KEV evidence.

### Select imported hosts

`--scope` and `--exclude` accept IPv4 or IPv6 addresses, CIDRs, and inclusive dash ranges such as `192.0.2.10-192.0.2.20`. Repeat either option to combine expressions. `--targets-file scope.txt` adds include expressions from a UTF-8 file with one expression per line. Omit both include options to start with all imported hosts. Explicit include scopes are limited to 65,536 unique addresses before exclusions unless `--force` is supplied.

### Interpret findings

The listed scores are CVSS v3.1 base scores. Local configuration rules assign severity directly. [FIRST CVSS v3.1 severity scale](https://www.first.org/cvss/v3-1/specification-document#5-qualitative-severity-rating-scale)

| Severity | CVSS v3.1 base score when available |
| --- | --- |
| Critical | 9.0–10.0 |
| High | 7.0–8.9 |
| Medium | 4.0–6.9 |
| Low | 0.1–3.9 |
| Info | 0.0 or an informational configuration rule |
| Unrated | A finding with no usable score or assigned severity |

- **Exposure.** `--exposure internal` is the default. Choose `--exposure external` for evidence from an external vantage point. It raises database, RDP, and VNC listener findings to High and records the setting in each finding.
- **KEV.** A CVE listed by CISA is labeled **ACTIVELY EXPLOITED** and raised to Critical in the report. The original CVSS score and review status are preserved. The flag describes exploitation evidence for the CVE. [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- **Needs review.** Inferred identities and conditional matches are shown separately from confirmed matches. Verify the installed build and the advisory's applicability before treating a candidate as a confirmed match.
- **Grouping.** OS-only CPE evidence produces one informational review finding per host. The terminal and HTML group CVEs by host, product, and version. A terminal group shows the highest severity and displays `Confirmed` when it has any confirmed finding. Grouped ports may appear as `tcp/80 +2`, with the individual observations in the reports.
- **Diff.** Explicit closure establishes that an endpoint exposure was resolved. Missing, filtered, and conflicting observations are listed under `coverage_changes`. Verify installed patches against vendor evidence.
- **Advisory coverage.** JSON and HTML record whether each endpoint matched advisories, completed a lookup with no results, was skipped, or could not be checked. Repeated endpoint records retain the least conclusive outcome.

For comparisons while a port remains open, record the same `http.url` and `http.method` when a method is available. For TLS, include `tls.server_name` when the collector used SNI and `tls.rejected_protocols` when a deprecated version was explicitly tested and rejected.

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

For TLS assessments, JSON producers can attach a `tls` object to the service. For example, `{"protocols": ["TLSv1", "TLSv1.2"], "expires_at": "2026-01-15T09:00:00Z", "self_signed": true, "subject": "CN=console.example", "issuer": "CN=console.example"}` records supported versions and server certificate details. Supply `self_signed` only when the collector has determined it. Nmap certificate subjects and issuers alone do not establish self-signature.

## Persistent triage

Use `--triage-file` to load decisions from a local JSON file. The default is `~/.vulnscan/triage.json` when present. Get the `finding_key` from an assessment JSON report and add a decision under that key.

```json
{
  "192.0.2.10|tcp|23|service.telnet": {
    "status": "risk_accepted",
    "reason": "Temporary lab exception",
    "owner": "Lab engineer",
    "expires": "2027-01-31"
  }
}
```

Use `false_positive` for an incorrect match or `risk_accepted` for a documented exception. The decision expires at the start of its UTC expiry date. Suppressed findings remain in the exports and appear separately in HTML.

## Device context

Nmap XML can provide recorded MAC addresses and manufacturer labels. Use `--devices asset-export.csv` to merge a local Advanced IP Scanner export by IP before applying the report scope. Inferred device types require both a vendor and a supporting open service. Locally administered MACs are marked as possibly randomized and receive no vendor attribution.

## Read-only dashboard

Install the dashboard extra with `python -m pip install '.[dashboard]'`, then run `vulnscan serve --reports-dir reports`. Open [the local dashboard](http://127.0.0.1:5000/) to browse saved assessments, filter findings, inspect host evidence, and compare two reports. The dashboard reads only existing reports from the configured directory.

The default bind is loopback. `--allow-remote` is required for a non-loopback bind and exposes the dashboard without authentication.

## Tests

Install the editable package and test runner with `python -m pip install -r requirements.txt`. Run `py -m pytest` on Windows or `python3 -m pytest` on Linux. Advisory tests mock network requests.

## License

vulnscan is available under the [MIT License](LICENSE).

## Security

Report vulnerabilities privately using the instructions in the [security policy](SECURITY.md).
