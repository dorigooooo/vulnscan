# vulnscan

[![Tests](https://github.com/dorigooooo/vulnscan/actions/workflows/tests.yml/badge.svg)](https://github.com/dorigooooo/vulnscan/actions/workflows/tests.yml)

`vulnscan` imports existing Nmap XML exports or JSON inventories. It checks recorded service, HTTP, and TLS configuration, matches product and version evidence to NVD advisories, and cross-checks those CVEs against CISA's Known Exploited Vulnerabilities (KEV) catalog. It writes timestamped JSON, CSV, and self-contained HTML reports.

**Authorized use only.** Use evidence from systems you own or have written permission to assess. The tool is for detection and reporting only. Scope options filter imported host records, and advisory lookups query public catalogs.

## Quick start on Windows

Run these PowerShell commands from the project root with Python 3.11 or later.

1. Install the project and the dashboard extra.

   ```powershell
   py -m pip install -e '.[dashboard]'
   ```

2. Check the local setup.

   ```powershell
   vulnscan doctor
   ```

3. Validate the import scope and create the inventory folder. Replace the documentation range with your authorized range. Save an XML export from your approved collector in `scans`.

   ```powershell
   vulnscan plan 192.0.2.0/24
   New-Item -ItemType Directory -Force scans
   ```

4. Analyze the newest XML and open its HTML report. Use the same `--vantage` label for repeat collections from the same point. This example runs without advisory requests.

   ```powershell
   vulnscan analyze --scope 192.0.2.0/24 --vantage "Lab VLAN" --no-advisories --metrics
   vulnscan open
   ```

For a first run with synthetic evidence, use `vulnscan analyze tests/fixtures/synthetic_inventory.json --no-advisories --metrics`.
For setup and data questions, see [Troubleshooting](TROUBLESHOOTING.md).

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

3. Open the HTML path listed in the terminal summary. Reports show a local date and time with the recorded vantage when available. The default output directory is `reports/`. New JSON, CSV, and HTML exports share a short name such as `vulnscan-2026-12-12-1331`. Additional exports in the same minute use numbered suffixes. Existing report files still open. Use `--json-stdout` to print full findings and report paths as JSON for a script.
4. Import a later collection from the same vantage point and with the same scope. Use `--vantage "Lab management VLAN"` on both imports to record the collection point. Use `vulnscan compare` for the two latest generated runs or supply the two saved report paths, oldest first.

   ```text
   vulnscan --diff old.json new.json
   ```

   Both comparison commands display friendly report labels. Add `--json-stdout` if a script needs the original paths.

### Sample report

[Open the sample HTML report](docs/sample-report.html). It uses synthetic assets and advisory records, including a simulated KEV match and a finding that needs review.

![Executive summary and host details from a synthetic report with a friendly local-time label](docs/images/sample-report.png)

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
- **Diff.** An explicitly closed port in a comparable collection establishes that an observed exposure was resolved. A changed scope, unknown vantage on reports with collection metadata, and missing or conflicting observations are listed under `coverage_changes`. Verify installed patches against vendor evidence.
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

Copy the `finding_key` from an assessment JSON report and record a local decision. Set `--triage-file` to use a separate file. The default is `~/.vulnscan/triage.json`.

```powershell
vulnscan triage "192.0.2.10|tcp|23|service.telnet" --accept --reason "Temporary lab exception" --days 90
```

Use `--false-positive` to mark an incorrect match. For reference, a stored entry looks like this.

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

## FortiGate firewall exposure

`vulnscan analyze --fortigate PATH` reads a FortiOS text backup alongside the inventory. It examines recorded WAN interfaces and zones, address and service groups, and policy paths through virtual IPs (VIPs). It reads the backup locally and makes no connection to the firewall.

In the FortiGate web interface, use **System > Configuration > Backup**. Some FortiOS versions put **Configuration > Backup** under the account menu. Choose the **FortiOS** format, turn **Encryption** off for this local copy, and enable **Password masking** when available. For a multi-VDOM appliance, use the export for the VDOM that covers the inventory. Keep the backup private, outside version control. [Fortinet backup instructions](https://docs.fortinet.com/document/fortigate/7.6.3/administration-guide/324674/backing-up-the-configuration) · [Fortinet VDOM backup instructions](https://docs.fortinet.com/document/fortigate/7.4.0/administration-guide/87472)

Try the feature with the synthetic office fixture. It uses documentation addresses and a fictional camera. `--no-advisories` also suppresses public advisory lookups.

```powershell
py -m vulnscan.cli analyze tests/fixtures/fortigate-office-inventory.json --fortigate tests/fixtures/fortigate-office.conf --no-advisories --output reports/fortigate-demo --metrics
py -m vulnscan.cli open --reports-dir reports/fortigate-demo
py -m vulnscan.cli serve --reports-dir reports/fortigate-demo
```

Check **Firewall exposure** for policy IDs and VIP names. The demo shows a camera finding raised from High to Critical, a scheduled policy requiring review, an internal-only database finding, WAN administration settings, and a disabled risky policy.

- **Internet-exposed** means the modeled configuration supports an eligible WAN path. It raises an assigned severity one level, capped at Critical. Original severity, CVSS, and review status remain visible.
- **Possibly reachable** means the policy evidence is conditional or incomplete. Review the listed reasons, such as schedules, FQDNs, conflicting rules, or unverified routing.
- **Internal only per firewall policy** means the modeled backup contained no matching enabled WAN accept path. Findings keep their severity and sort lower within the same severity and KEV status.

Observed listener state is separate from the policy path. Check WAN selection, upstream access, local-in restrictions, current routes, and the live policy before relying on a label. Unsupported configurations such as central destination NAT, full multi-VDOM exports, and separate IPv6 policies need manual review. The feature was built and tested against synthetic FortiOS 7.x exports. Reports keep only the exposure classification, relevant object names, IDs, and supporting evidence.

Interfaces with role `wan` or names such as `wan1` are detected automatically. Override the selection with `--wan-interfaces wan1,wan2` or repeat the flag. In an ignored local `vulnscan.toml`, you can set the same defaults.

```toml
fortigate = "C:/private/firewall.conf"
wan_interfaces = ["wan1", "wan2"]
```

## Read-only dashboard

Install the dashboard extra with `python -m pip install '.[dashboard]'`, then run `vulnscan serve --reports-dir reports`. It uses Waitress when installed and otherwise uses Flask's built-in server. The browser opens automatically. Add `--no-browser` to keep startup in the terminal.

**Start here** guides you through your first import when the report folder is empty. The dashboard uses friendly report labels in lists and selectors. Hover over a report label in the list or overview to see its filename. The sun or moon button is labeled **Change theme**. The dashboard follows the OS theme until you pick one, then remembers your choice. Standalone HTML reports follow the OS theme. [Open the loopback dashboard](http://127.0.0.1:5000/)

![Dashboard overview of a synthetic lab assessment with a compact theme control](docs/images/dashboard-overview.png)

The default bind is loopback. `--allow-remote` is required for a non-loopback bind and exposes the dashboard without authentication.

## Local defaults and run health

An optional `vulnscan.toml` in the working directory sets defaults. Use `--config PATH` to select another file. Explicit CLI options win for the corresponding values. Relative paths are resolved from the working directory.

```toml
scope = ["192.0.2.0/24"]
exclude = ["192.0.2.1"]
exposure = "internal"
scans_dir = "scans"
reports_dir = "reports"
triage_file = "local-triage.json"
```

Run `vulnscan analyze scan.xml --metrics` to see rounded rates, durations in milliseconds, and total run time in the terminal. Percentiles appear for stages with multiple samples. The saved JSON, HTML, and dashboard still provide the underlying measurements. Use `--debug` to show a traceback when diagnosing a reported error.

## Tests

Install the editable package and test runner with `python -m pip install -r requirements.txt`. Run `py -m pytest` on Windows or `python3 -m pytest` on Linux. Advisory tests mock network requests.

## License

vulnscan is available under the [MIT License](LICENSE).

## Security

Report vulnerabilities privately using the instructions in the [security policy](SECURITY.md).
