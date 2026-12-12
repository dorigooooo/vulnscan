# Architecture

`vulnscan` assesses evidence collected from authorized systems. The CLI and dashboard consume existing files. Collection, authentication to devices, and remediation happen outside the tool.

```text
Nmap XML or JSON + optional device CSV
  → import, normalize, and apply scope
  → configuration and TLS checks
  → NVD correlation → CISA KEV enrichment
  → apply analyst triage
  → terminal, JSON, CSV, and HTML
  → compare or browse saved JSON reports
```

## Module responsibilities

| Modules | Responsibility |
| --- | --- |
| `cli`, `targets`, `collection` | CLI entry points, IPv4 and IPv6 filtering, and recorded scope and vantage point. |
| `inventory`, `xml_input`, `nmap_evidence`, `devices` | Bounded input parsing, port and service normalization, recorded HTTP and TLS observations, and offline device context. |
| `services`, `tls_check` | Evaluate recorded service, HTTP, and TLS configuration. |
| `vulndb`, `kev`, `coverage` | Resolve application CPEs, query and cache public advisories, annotate KEV matches, and record lookup outcomes per endpoint. |
| `triage` | Read time-limited analyst decisions keyed by IP, transport, port, and rule or CVE. |
| `report` | Share finding and risk views across the terminal, HTML, and dashboard, and publish assessment data in JSON and CSV. |
| `diff` | Compare saved assessments and separate verified transitions from differences in coverage. |
| `dashboard`, `dashboard_template` | Present saved reports in a read-only, loopback-first Flask interface. |

## Evidence and data handling

- Findings needing review retain their reason, such as an inferred application identity or conditional NVD applicability. Confirmed matches describe what the imported evidence supports. A KEV designation changes report priority and preserves the original CVSS score and review status.
- Lookup coverage separates successful empty results, skipped endpoints, and failures. A port state or missing finding is comparable only within the recorded collection context. Suppressed findings remain in the original evidence and exported reports.
- XML parsing rejects DTD subsets and external resources. HTML escapes recorded strings, CSV protects formula-leading cells, and the dashboard restricts reads to regular files in its configured report directory.
- The repository stores synthetic fixtures and sample reports only. Client inventories, generated assessment reports, caches, and analyst triage files are local artifacts. Tests block live Python network calls and mock advisory responses.
