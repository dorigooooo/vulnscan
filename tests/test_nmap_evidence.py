from datetime import UTC, datetime

from vulnscan.inventory import load_inventory
from vulnscan.services import configuration_findings
from vulnscan.tls_check import tls_findings


def test_imported_nmap_script_evidence_drives_existing_rules(tmp_path):
    path = tmp_path / "synthetic.xml"
    path.write_text('''<nmaprun><host><address addrtype="ipv4" addr="192.0.2.10"/><ports>
      <port protocol="tcp" portid="443"><state state="open"/><service name="http" tunnel="ssl"/>
        <script id="ssl-cert"><table key="subject"><elem key="commonName">web.example</elem></table>
          <table key="issuer"><elem key="commonName">web.example</elem></table>
          <table key="validity"><elem key="notAfter">2025-01-01T00:00:00</elem></table></script>
        <script id="ssl-enum-ciphers"><table key="TLSv1.0"/><table key="TLSv1.3"/></script>
        <script id="http-headers" output="Content-Type: text/html&#10; (Request type: HEAD)"/>
        <script id="http-title" output="Synthetic page"/>
      </port>
    </ports></host></nmaprun>''', encoding="utf-8")
    host, = load_inventory(path).hosts
    service, = host.services
    assert service.http and service.http["title"] == "Synthetic page"
    assert service.tls and service.tls["issuer"] == "commonName=web.example"
    assert {item.rule_id for item in tls_findings(host, as_of=datetime(2026, 1, 1, tzinfo=UTC))} == {
        "tls.protocol.tls10", "tls.certificate.expired",
    }
    assert "http.missing-hsts" in {item.rule_id for item in configuration_findings(host)}


def test_partial_headers_do_not_establish_missing_security_headers(tmp_path):
    path = tmp_path / "synthetic.xml"
    path.write_text('''<nmaprun><host><address addrtype="ipv4" addr="192.0.2.10"/><ports>
      <port protocol="tcp" portid="443"><state state="open"/><service name="https"/>
        <script id="http-headers" output="Content-Type: text/html&#10;truncated response"/>
      </port>
    </ports></host></nmaprun>''', encoding="utf-8")
    host, = load_inventory(path).hosts
    assert configuration_findings(host) == ()
