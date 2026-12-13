# RED workflow review

Baseline: local `overnight` at `1f63ea8`, 113 passing Windows tests before a fast-forward of `main`. The review uses repository code, synthetic fixture shapes, and previous comparisons with IVRE and DefectDojo. It does not infer behavior from client data or exercise live collectors or services. Line references below refer to this baseline.

| Stage | Recognize an assumption | Evaluate the evidence and alternatives | Draw a decision |
| --- | --- | --- | --- |
| Install | Python 3.11+ and editable install expose the script on PATH. | `pyproject.toml` declares the entry point, but an editable install and a usable launcher are distinct. The Windows workflow activates the matrix venv. `doctor` can check prerequisites without installing anything. | **Medium · Change.** Add a local preflight and a four-step quick start. [`pyproject.toml`](../pyproject.toml), [CI](../.github/workflows/tests.yml). |
| Nmap collection | Collector output contains enough evidence and has been authorized separately. | Saved XML can omit ports, script data, or scan options. Current examples explain version and XML flags. A validated import plan can show scope and expected artifacts without starting collection. | **Medium · Change.** Plan the offline import. Keep collection separate. [`README.md`](../README.md), [`inventory.py:160`](../vulnscan/inventory.py#L160). |
| Import | Nmap's XML and user JSON fit in memory and optional script output is complete. | Both input paths are bounded, but an XML tree and all parsed records coexist. A syntactically valid fragment of response headers can currently look like a complete response. Container shapes beyond the fixtures remain unverified. | **High · Change.** Require an observed completion marker for header absence checks. Measure memory at scale before changing the parser. [`inventory.py:124`](../vulnscan/inventory.py#L124), [`nmap_evidence.py:76`](../vulnscan/nmap_evidence.py#L76). |
| Scope | Users supply valid addresses and know the filter changes imported coverage. | Canonical intervals support IPv6 without enumeration. Changing scope is already captured in reports. Saving optional defaults reduces input repetition. | **Medium · Change.** Add read-only TOML defaults and make the plan show the count. Keep range guards and explicit scope precedence. [`targets.py:124`](../vulnscan/targets.py#L124), [`cli.py:195`](../vulnscan/cli.py#L195). |
| Service, TLS, HTTP | Positive observations can establish findings, with full header capture for absence claims. | Tests cover explicit ports, protocol and certificate metadata. TLS certificate or protocol evidence on a port alone cannot establish the scheme of an independently recorded HTTP response. | **High · Change.** Keep rules evidence-based and use recorded HTTP service/tunnel identity for the scheme. [`nmap_evidence.py:14`](../vulnscan/nmap_evidence.py#L14), [`services.py`](../vulnscan/services.py), [`tls_check.py`](../vulnscan/tls_check.py). |
| NVD | Endpoint lookups can share durable cached results and resume after an interruption. | SQLite keeps completed CPE responses, with per-tier pacing. Repeated endpoints still reload and decode the same response. Partly fetched pages are lost on interruption. | **High · Change.** Reuse current-run records, persist validated pages, and show progress/ETA. Never broaden a weak product match. [`vulndb.py:176`](../vulnscan/vulndb.py#L176), [`cli.py:219`](../vulnscan/cli.py#L219). |
| KEV | A daily snapshot is good enough and stale data is distinguishable. | The cache has explicit freshness and an offline stale fallback. The dashboard does not need to fetch anything to assess local cache health. | **Medium · Change.** Add an offline freshness check and measure catalog use separately. Keep stale warnings. [`kev.py`](../vulnscan/kev.py). |
| Triage | An analyst has a stable endpoint/rule key and can edit JSON correctly. | Tests verify expiry and persistence of suppressed evidence. Manual editing invites malformed JSON and duplicate keys. DefectDojo's persistent decisions are a useful workflow comparison. | **Medium · Change.** Add an atomic, explicit decision command with reason and expiry. [`triage.py`](../vulnscan/triage.py), [`report.py:51`](../vulnscan/report.py#L51). |
| Device context | An IP can join a local CSV to observed MAC and service evidence. | Tests cover vendor inference and locally administered MACs. DHCP reuse and conflicting observations mean device labels remain tentative. | **Low · Keep.** Preserve reasons and conflict warnings; leave durable asset identity to a separate design. [`devices.py`](../vulnscan/devices.py). |
| Reports | A self-contained export can present all findings and users can distinguish coverage gaps. | Exports already escape evidence and retain suppressed findings. Building a second large JSON/HTML string wastes memory, and there is no timing or health section. | **High · Change.** Stream encoded output to staging files and show RED measurements. Preserve evidence, escaping, and atomic publication. [`report.py:386`](../vulnscan/report.py#L386). |
| Diff | Equal known collection context supports comparison. | Explicit port evidence and mismatched context checks correctly prevent unsupported fixes. Two unknown vantage points can still look comparable. | **Medium · Change.** Warn explicitly when vantage is missing and keep legacy evidence rules intact. Add a two-latest shortcut. [`diff.py:73`](../vulnscan/diff.py#L73). |
| Dashboard | A read-only local file browser can remain usable with large inventories. | Traversal, escaping, and host-header tests exist. The index validates every report payload, and listings are visually sparse and unbounded. IVRE shows the value of searchable history. | **High · Change.** Add bounded pagination, sorting, run health, and a shared local theme. Preserve loopback defaults, CSP, and file confinement. [`dashboard.py:23`](../vulnscan/dashboard.py#L23), [`dashboard.py:125`](../vulnscan/dashboard.py#L125). |
| CI | The standard local lint commands do what CI does. | `py -m ruff check` reports import ordering in two test modules. Bare `py -m mypy` exits without a target. The matrix tests both OS families and guards against Python network access. | **Medium · Change.** Make the requested commands work from the root and use the same checks in CI. [CI](../.github/workflows/tests.yml), [`pyproject.toml`](../pyproject.toml). |

Priority order is report and NVD scale, evidence correctness, local interaction, and dashboard usability. Device inference expansion is deferred.

## Synthetic RED benchmark

Ran `py -m tests.benchmarks.red_inventory` on Windows with Python 3.14.7, three iterations before and after the performance changes. Each used an independent temporary directory, 5,000 hosts, 50,000 endpoint observations, and a cold SQLite cache. All advisory fetches were mocked. Rate is items divided by the median iteration time. The benchmark counts endpoints for advisories and hosts for other rows. Duration p50 and p95 are whole-iteration percentiles. Totals are across all three iterations.

| Stage | Rate before → after (items/s) | Errors or skips before → after | Total before → after (s) | p50 before → after (s) | p95 before → after (s) |
| --- | ---: | ---: | ---: | ---: | ---: |
| XML import | 4,383 → 4,736 | 0 → 0 | 3.896 → 3.161 | 1.141 → 1.056 | 1.802 → 1.256 |
| Device context | 1,264,830 → 1,029,972 | 0 → 0 | 0.013 → 0.013 | 0.004 → 0.005 | 0.006 → 0.005 |
| Scope | 1,659,531 → 1,279,263 | 0 → 0 | 0.010 → 0.013 | 0.003 → 0.004 | 0.004 → 0.006 |
| Service and HTTP | 23,269 → 24,090 | 0 → 0 | 0.704 → 0.669 | 0.215 → 0.208 | 0.316 → 0.279 |
| TLS | 82,483 → 112,656 | 0 → 0 | 0.165 → 0.199 | 0.061 → 0.044 | 0.065 → 0.108 |
| Advisory processing | 2,925 → 38,253 | 30,000 → 30,000 skips | 53.276 → 3.988 | 17.095 → 1.307 | 21.464 → 1.469 |
| Report generation | 1,192 → 1,679 | 0 → 0 | 12.588 → 8.898 | 4.196 → 2.978 | 5.211 → 3.015 |
| Diff | 1,962 → 2,614 | 0 → 0 | 7.038 → 5.473 | 2.548 → 1.913 | 2.749 → 1.971 |

Advisory processing was the slowest stage and recurring SQLite reads dominated the workload. A small, expiring in-process cache improved the fixture's median advisory throughput by about 13×. The fixture repeats one versioned application frequently, so highly diverse inventories and live API pacing will produce different results. There were 10,000 intentional skips per iteration for unversioned endpoint records. Preserving those outcomes keeps the report's coverage accurate.

Memory allocations were reduced by removing the whole XML tree and the entire encoded JSON and HTML strings from the working set. Peak memory was not measured. Tiny device and scope timings varied by a few milliseconds, and TLS p95 increased within this three-sample run.

The main fixture produces no matched advisories. A separate `py -m tests.benchmarks.red_inventory --supporting-stages` run used the same inventory size, a synthetic in-memory KEV catalog, a local triage file with 1,000 decisions, and Flask's socket-free test client. It ran three iterations against the pre-change source archive at `48e19e7` and three against the updated branch. Dashboard rate counts requests per second. Browser rendering, collector activity, and external API latency were outside the benchmark.

| Stage | Rate before → after (items/s) | Errors before → after | Total before → after (s) | p50 before → after (s) | p95 before → after (s) |
| --- | ---: | ---: | ---: | ---: | ---: |
| KEV annotation | 210,654 → 216,410 | 0 → 0 | 0.786 → 0.686 | 0.237 → 0.231 | 0.346 → 0.248 |
| Triage load | 169,351 → 141,820 | 0 → 0 | 0.021 → 0.022 | 0.006 → 0.007 | 0.009 → 0.009 |
| Triage apply | 307,978 → 295,728 | 0 → 0 | 0.051 → 0.054 | 0.016 → 0.017 | 0.021 → 0.020 |
| Dashboard cold index | 1.637 → 2.054 | 0 → 0 | 1.711 → 1.498 | 0.611 → 0.487 | 0.616 → 0.530 |
| Dashboard warm index | 2.076 → 626.488 | 0 → 0 | 1.416 → 0.004 | 0.482 → 0.002 | 0.485 → 0.002 |
| Dashboard overview | 1.631 → 1.800 | 0 → 0 | 1.899 → 1.689 | 0.613 → 0.555 | 0.700 → 0.652 |
| Dashboard findings | 1.670 → 2.098 | 0 → 0 | 1.862 → 1.423 | 0.599 → 0.477 | 0.727 → 0.489 |

The dashboard reuses validated index metadata while a report's file identity, size, and timestamps stay the same. A full report open still validates the current file. The warm index improvement is for repeated requests in the same server process.
