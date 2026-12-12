# vulnscan

`vulnscan` evaluates configuration evidence from local JSON inventories and Nmap XML exports. It requires Python 3.11 or later.

## Install and run

From the project root, install the CLI with `python -m pip install .` or install the editable package and test runner with `python -m pip install -r requirements.txt`.

```text
vulnscan assets.json
vulnscan inventory.xml --exposure external
```

To run from the source checkout, use `python -m vulnscan.cli assets.json`. The CLI emits JSON findings and sends import warnings to standard error. `--exposure` defaults to `internal`. Choose `external` for evidence collected from an external vantage point. The CLI then rates database, RDP, and VNC listeners High and records the assessment context on each finding.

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

Run `python -m pytest` with the development dependencies installed. The same smoke tests run with `python -m unittest discover -s tests` using only the standard library.
