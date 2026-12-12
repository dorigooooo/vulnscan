# Troubleshooting

| Symptom | Check or fix |
| --- | --- |
| PowerShell cannot find `vulnscan` | Check the installation with `py -m pip show vulnscan`. From the project root, run `py -m vulnscan.cli --help` to use the module entry point. |
| `doctor` cannot find Nmap | Import an existing XML or JSON export directly. If Nmap is already installed, run `nmap --version` in a new terminal to check PATH. |
| `analyze` finds no inventory | Put an authorized XML export in `scans`, or run `vulnscan analyze PATH_TO.xml`. Newest XML selection uses file modification time. |
| The XML fails validation | Export UTF-8 Nmap XML again and keep it within 64 MiB. Plain Nmap doctypes are supported. A partial document or a file containing entity declarations is rejected. |
| The report has fewer hosts than the inventory | Run `vulnscan plan 192.0.2.0/24` with your import range and inspect the printed count. Check `--exclude` and any `vulnscan.toml` scope defaults. |
| An expected HTTP or TLS finding is absent | HTTP header absence requires a complete recorded response. Confirm the import records the actual HTTP service or tunnel, TLS versions, or certificate properties used by the rule. A matching certificate subject and issuer alone does not establish self-signature. |
| NVD is slow or advisory coverage shows failures | Public requests are paced. Run `vulnscan doctor` to check whether an optional key is set. Rerun the same analysis to reuse completed lookups and resume fresh partial pages. For local rules only, run `vulnscan analyze PATH_TO.xml --no-advisories`. |
| KEV is missing or stale | Run `vulnscan doctor` for the local cache status. Check the report warnings and Run health. KEV attempts are limited to once a day and a failed refresh can leave a stale catalog in use. |
| A reported CVE still needs review | Read the review reason, then compare the installed build, vendor packaging, and prerequisite configurations with your authoritative inventory. A current KEV designation does not resolve identity uncertainty. |
| A port or finding moved to coverage changes | Compare collections from the same scope and collection point. Record that point on each run with `--vantage "Lab VLAN"`. A filtered or omitted service is insufficient evidence of closure. |
| A triage entry expired or could not be saved | Copy the exact report `finding_key` and run `vulnscan triage --help`. Decisions expire at the start of the recorded UTC date. A lock file includes the writer PID. If a writer crashed, verify it has exited before removing its matching `.lock` file. |
| The dashboard shows no readable reports | Run `vulnscan serve --reports-dir reports` from the directory containing `reports`. The dashboard expects generated JSON reports up to 64 MiB. Open the standalone HTML directly if you only have HTML or the JSON exceeds that limit. |

Append `--debug` for a traceback if a local error needs more detail. Remove device data, paths, and any credentials before sharing diagnostic output.
