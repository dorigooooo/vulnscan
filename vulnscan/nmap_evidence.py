"""Translate recorded Nmap script output into HTTP and TLS observations."""

from __future__ import annotations

import re

# Element is used for annotations only.
from xml.etree.ElementTree import Element  # nosec B405

_TLS_VERSION = re.compile(r"TLSv?1(?:\.[0-3])?", re.IGNORECASE)
_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")


def port_observations(port: Element, service: Element | None) -> dict[str, object]:
    """Read supported script observations without interpreting script instructions."""
    scripts = {script.get("id"): script for script in port.findall("script")}
    tls: dict[str, object] = {}
    http: dict[str, object] = {}
    certificate = scripts.get("ssl-cert")
    if certificate is not None:
        tls.update(_certificate_fields(certificate))
    ciphers = scripts.get("ssl-enum-ciphers")
    if ciphers is not None:
        protocols = _recorded_tls_versions(ciphers)
        if protocols:
            tls["protocols"] = protocols
    headers = scripts.get("http-headers")
    if headers is not None:
        http.update(_http_headers(headers.get("output", "")))
    title_script = scripts.get("http-title")
    if title_script is not None:
        title = title_script.findtext("elem[@key='title']") or title_script.get("output") or ""
        title = title.strip()
        if title and not title.startswith(("Site doesn't have a title", "Did not follow redirect")):
            http["title"] = title
    if http:
        name = service.get("name", "").casefold() if service is not None else ""
        tunnel = service.get("tunnel", "").casefold() if service is not None else ""
        if tunnel in {"ssl", "tls"} or name in {"https", "ssl/http", "tls/http"}:
            http["scheme"] = "https"
        elif name == "http":
            http["scheme"] = "http"
    return {key: value for key, value in (("http", http), ("tls", tls)) if value}


def _certificate_fields(script: Element) -> dict[str, object]:
    fields: dict[str, object] = {}
    for name in ("subject", "issuer"):
        identity = script.find(f"table[@key='{name}']")
        if identity is not None:
            components = [
                f"{element.get('key')}={element.text.strip()}"
                for element in identity.findall("elem") if element.get("key") and element.text
            ]
            if components:
                fields[name] = ", ".join(components)
    expiry = script.findtext("table[@key='validity']/elem[@key='notAfter']")
    if not expiry:
        timestamp = re.search(r"^\s*Not valid after:\s*([^\r\n]+)", script.get("output", ""), re.MULTILINE)
        expiry = timestamp.group(1).strip() if timestamp else None
    if expiry:
        # Nmap emits certificate validity times in UTC, sometimes without Z.
        value = expiry.strip()
        fields["expires_at"] = value + "Z" if re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d", value) else value
    return fields


def _recorded_tls_versions(script: Element) -> list[str]:
    versions = [table.get("key", "") for table in script.findall("table")]
    protocols = [version for version in versions if _TLS_VERSION.fullmatch(version)]
    if not protocols:
        protocols = re.findall(r"^\s*(TLSv?1(?:\.[0-3])?):\s*$", script.get("output", ""), re.MULTILINE)
    return list(dict.fromkeys(protocols))


def _http_headers(output: str) -> dict[str, object]:
    headers: dict[str, str] = {}
    fields: dict[str, object] = {}
    valid = True
    completed_request = False
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if completed_request:
            valid = False
        request = re.fullmatch(r"\(Request type: ([A-Z]+)\)", line)
        if request:
            fields["method"] = request.group(1)
            completed_request = request.group(1) in {"HEAD", "GET"}
            continue
        if re.fullmatch(r"HTTP/\d(?:\.\d)? \d{3}(?: .*)?", line):
            continue
        name, separator, value = line.partition(":")
        key = name.casefold()
        if not separator or not _HEADER_NAME.fullmatch(name) or key in headers:
            valid = False
            continue
        headers[key] = value.strip()
    if headers:
        fields.update(headers=headers, headers_complete=valid and completed_request)
    return fields
