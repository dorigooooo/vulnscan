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
| `cli`, `local`, `settings`, `targets`, `collection` | CLI entry points, local workflow and configuration defaults, IPv4 and IPv6 filtering, and collection context. |
| `inventory`, `xml_input`, `nmap_evidence`, `devices` | Bounded input parsing, incremental Nmap host parsing, recorded HTTP and TLS observations, and offline device context. |
| `services`, `tls_check` | Evaluate recorded service, HTTP, and TLS configuration. |
| `vulndb`, `kev`, `coverage` | Resolve application CPEs, resume validated NVD pages, annotate KEV matches, and record lookup outcomes per endpoint. |
| `triage` | Atomically record and read time-limited analyst decisions keyed by IP, transport, port, and rule or CVE. |
| `report` | Share finding and risk views across the terminal, HTML, and dashboard, and publish assessment data in JSON and CSV. |
| `diff` | Compare saved assessments and separate verified transitions from differences in coverage. |
| `dashboard`, `dashboard_template`, `assets/` | Browse, sort, and paginate saved reports in a read-only, loopback-first Flask interface. |
| `metrics` | Collect RED data for terminal, HTML and JSON reports, and dashboard Run health. |

## Evidence and data handling

- Findings needing review retain their reason, such as an inferred application identity or conditional NVD applicability. Confirmed matches describe what the imported evidence supports. A KEV designation changes report priority and preserves the original CVSS score and review status.
- Lookup coverage separates successful empty results, skipped endpoints, and failures. A port state or missing finding is comparable only within the recorded collection context. Suppressed findings remain in the original evidence and exported reports.
- XML parsing rejects DTD subsets and external resources. HTML escapes recorded strings, CSV protects formula-leading cells, and the dashboard restricts reads to regular files in its configured report directory.
- The repository stores synthetic fixtures and sample reports only. Client inventories, generated assessment reports, caches, and analyst triage files are local artifacts. Tests block live Python network calls and mock advisory responses.

## RED metrics

- **Rate** is processed items divided by time spent in the stage. Units vary by stage. Import and configuration count hosts, NVD counts endpoint observations, KEV counts candidate matches, and triage apply counts findings.
- **Errors** are categorized counts for parse or device warnings, skipped and failed advisory lookups, KEV warnings, and expired triage decisions. A skipped lookup can be expected, such as an unversioned service. Report coverage gives the specific endpoint reason.
- **Duration** is the sum, p50, and p95 of elapsed-time samples using a monotonic clock. Service, TLS, NVD, and triage apply sample individual items. Import, scope, report writing, and other batch stages record one sample per run, so their p50 and p95 are the same. Report time includes serialization and flushing of the staged JSON, CSV, and HTML through the point where the health footer is appended. It excludes final publication.

Nmap XML parsing keeps the normalized inventory and discards each raw host tree after processing. JSON imports still decode a size-bounded document. Reports write one JSON record at a time and stream HTML, with risk ordering and summary structures retained in memory. NVD keeps a bounded in-process cache of unexpired raw responses. Each validated partial page is persisted under its CPE and offset for the next run. A page sequence must complete and have consistent results before it can count as completed advisory coverage.

To reproduce the offline performance comparison, run `py -m benchmarks.red_inventory`. See the methodology and measured results in [REVIEW.md](REVIEW.md).
