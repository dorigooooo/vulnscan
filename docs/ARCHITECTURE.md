# Architecture

`vulnscan` assesses evidence collected from authorized systems. The CLI and dashboard consume existing files. Collection, authentication to devices, and remediation happen outside the tool.

```text
Nmap XML or JSON + optional device CSV
  → import, normalize, and apply scope
  → configuration and TLS checks
  → NVD correlation → CISA KEV enrichment
  → apply analyst triage
  → optional FortiGate firewall exposure and risk adjustment
  → terminal, JSON, CSV, and HTML
  → compare or browse saved JSON reports
```

## Module responsibilities

| Modules | Responsibility |
| --- | --- |
| `cli`, `analysis`, `local`, `settings`, `targets`, `collection` | CLI entry points, local workflow and configuration defaults, IPv4 and IPv6 filtering, and collection context. |
| `inventory`, `xml_input`, `nmap_evidence`, `devices` | Bounded input parsing, incremental Nmap host parsing, recorded HTTP and TLS observations, and offline device context. |
| `services`, `tls_check` | Evaluate recorded service, HTTP, and TLS configuration. |
| `advisories`, `vulndb`, `kev`, `coverage` | Resolve application CPEs, resume validated NVD pages, annotate KEV matches, and record lookup outcomes per endpoint. |
| `triage` | Atomically record and read time-limited analyst decisions keyed by IP, transport, port, and rule or CVE. |
| `fortigate`, `fortigate_policy`, `fortigate_risk` | Stream allowlisted FortiOS backup fields, evaluate modeled WAN paths, enrich endpoint findings, and derive firewall configuration findings. |
| `report_model`, `report_terminal`, `report_html`, `report_files` | Share finding and risk views across the terminal, HTML, and dashboard, and publish assessment data in JSON and CSV. |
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

To reproduce the offline performance comparison, run `py -m tests.benchmarks.red_inventory`. See the methodology and measured results in [REVIEW.md](REVIEW.md).

## FortiGate policy evidence

The FortiGate importer opens the backup in read-only mode, checks its size and format, and keeps an allowlist of object fields. Skipped credential and certificate values are excluded before tokenizing retained fields. Unknown sections are ignored and features affecting coverage generate warnings. The config path, full text, interface addresses unrelated to findings, and unneeded external VIP mappings are excluded from reports, caches, and logs.

The evaluator consumes already scoped inventory endpoints and the backup's enabled policies. It models selected WAN ingress, static subnets and ranges, groups, directly recorded egress, and static IPv4 VIP translations. A possibly applicable earlier denial, source condition, conditional schedule, unresolved object, or unsupported path reduces certainty. It evaluates possible policy exposure independently of the recorded port state. Broad WAN rules, management settings, disabled risky policies, and VIP-to-host observations are exported as firewall configuration findings. They retain firewall identifiers even when an interface has no static IP.

Positive WAN-policy evidence raises an assigned severity by one level, with Critical as the cap. Internal-policy evidence reduces ranking within the existing severity and KEV status. The original severity, original CVSS, applicability review, and triage stay available. Reports with no FortiGate input retain the original assessment behavior. With a backup, the report's `firewall_exposure` contains the endpoint decisions and firewall findings, and the CSV includes both enriched endpoint findings and configuration observations.

Run health includes separate backup import and endpoint evaluation stages. Policy resolution is entirely offline and is bounded for nested object group walks. Runtime routing, upstream filtering, dynamic objects, and FortiOS variants outside the supported single-VDOM subset are outside its verification scope.
