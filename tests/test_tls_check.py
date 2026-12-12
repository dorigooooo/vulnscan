import json
from contextlib import redirect_stdout
from datetime import UTC, datetime
from io import StringIO
from ipaddress import ip_address
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from vulnscan.cli import main
from vulnscan.inventory import HostEvidence, ServiceEvidence
from vulnscan.services import Severity
from vulnscan.tls_check import tls_findings

ASSET = ip_address("192.0.2.20")
AS_OF = datetime(2026, 6, 1, 12, tzinfo=UTC)


class TlsSmokeTests(TestCase):
    def test_legacy_protocols_expiry_and_explicit_self_signature(self) -> None:
        service = ServiceEvidence(443, "open", tls={
            "protocols": [" TLSv1 ", "TLS 1.0", "tlsv1.1", "TLSv1.3"],
            "expires_at": "2026-06-01T13:59:59+02:00",
            "self_signed": True,
            "subject": "CN=management.example",
            "issuer": "CN=management.example",
        })
        host = HostEvidence(ASSET, services=(service, service))
        findings = tls_findings(host, exposure="external", as_of=AS_OF)
        self.assertEqual(len(findings), 4)
        by_id = {finding.rule_id: finding for finding in findings}
        self.assertEqual({rule: finding.severity for rule, finding in by_id.items()}, {
            "tls.protocol.tls10": Severity.MEDIUM,
            "tls.protocol.tls11": Severity.MEDIUM,
            "tls.certificate.expired": Severity.MEDIUM,
            "tls.certificate.self-signed": Severity.LOW,
        })
        expiry = by_id["tls.certificate.expired"]
        self.assertIn("Recorded certificate expiry: 2026-06-01T11:59:59+00:00", expiry.evidence)
        self.assertIn("Certificate issuer: CN=management.example", expiry.evidence)
        self.assertTrue(all("Assessment exposure: external" in item.evidence for item in findings))

    def test_modern_versions_and_exact_expiry_boundary_produce_no_findings(self) -> None:
        service = ServiceEvidence(443, "open", tls={
            "protocols": ["TLS 1.2", "TLSv1.3", "DTLSv1.0"],
            "expires_at": "2026-06-01T12:00:00Z",
            "subject": "CN=matching-name.example",
            "issuer": "CN=matching-name.example",
        })
        host = HostEvidence(ASSET, services=(service,))
        self.assertEqual(tls_findings(host, as_of=AS_OF), ())

    def test_incomplete_fields_are_ignored_independently(self) -> None:
        invalid = ServiceEvidence(443, "open", tls={
            "protocols": [True, None, "TLS 1.1"],
            "expires_at": "2020-01-01T00:00:00",
            "self_signed": "true",
        })
        closed = ServiceEvidence(8443, "closed", tls={"protocols": ["TLSv1"], "self_signed": True})
        no_evidence = ServiceEvidence(8444, "open", name="https", tunnel="ssl")
        host = HostEvidence(ASSET, services=(invalid, closed, no_evidence))
        finding, = tls_findings(host, as_of=AS_OF)
        self.assertEqual(finding.rule_id, "tls.protocol.tls11")
        self.assertIn("Assessment exposure: internal", finding.evidence)
        with self.assertRaisesRegex(ValueError, "time zone"):
            tls_findings(host, as_of=AS_OF.replace(tzinfo=None))

    def test_cli_assesses_imported_tls_observations(self) -> None:
        document = {"hosts": [{"ip": str(ASSET), "services": [{
            "port": 443,
            "state": "open",
            "tls": {"protocols": ["TLS 1.0"], "expires_at": "2020-01-01T00:00:00Z"},
        }]}]}
        with TemporaryDirectory() as folder:
            path = Path(folder) / "inventory.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            with redirect_stdout(StringIO()) as output:
                self.assertEqual(main([
                    str(path), "--exposure", "external", "--output", str(Path(folder) / "reports"),
                    "--json-stdout",
                ]), 0)
        findings = json.loads(output.getvalue())["findings"]
        self.assertEqual({item["rule_id"] for item in findings}, {
            "tls.protocol.tls10", "tls.certificate.expired",
        })
        self.assertTrue(all("Assessment exposure: external" in item["evidence"] for item in findings))
