import json
from contextlib import redirect_stdout
from io import StringIO
from ipaddress import ip_address
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from vulnscan.cli import main
from vulnscan.inventory import HostEvidence, ServiceEvidence
from vulnscan.services import Severity, configuration_findings, normalize_service

ASSET = ip_address("192.0.2.20")


class ServicesSmokeTests(TestCase):
    def test_unconfirmed_or_non_open_services_do_not_produce_listener_findings(self) -> None:
        guessed = ServiceEvidence(3389, "open", name="ms-wbt-server", identification_method="table")
        host = HostEvidence(ASSET, services=(
            guessed,
            ServiceEvidence(3306, "open"),
            ServiceEvidence(161, "open|filtered", protocol="udp", name="SNMPv1"),
            ServiceEvidence(445, "open", name="microsoft-ds"),
            ServiceEvidence(21, "open", name="ssl/ftp"),
        ))
        self.assertIsNone(normalize_service(guessed).application)
        self.assertEqual(configuration_findings(host), ())
        self.assertEqual(configuration_findings(host, exposure="external"), ())

    def test_legacy_services_and_http_admin_have_expected_severities(self) -> None:
        host = HostEvidence(ASSET, services=(
            ServiceEvidence(7023, "open", name="Telnet"),
            ServiceEvidence(445, "open", name="SMB 1.0"),
            ServiceEvidence(21, "open", name="ftp"),
            ServiceEvidence(161, "open", protocol="udp", name="SNMPv2c"),
            ServiceEvidence(8000, "open", http={"scheme": "http", "admin_panel": True}),
        ))
        expected = {
            "service.telnet": Severity.HIGH,
            "service.smbv1": Severity.HIGH,
            "service.ftp": Severity.MEDIUM,
            "service.legacy-snmp": Severity.MEDIUM,
            "http.admin-over-http": Severity.HIGH,
        }
        for exposure in ("internal", "external"):
            findings = configuration_findings(host, exposure=exposure)
            self.assertEqual({finding.rule_id: finding.severity for finding in findings}, expected)
            self.assertTrue(all(f"Assessment exposure: {exposure}" in item.evidence for item in findings))

    def test_all_listener_exposure_severities(self) -> None:
        cases = [
            ("mysql", "mariadb", Severity.LOW),
            ("postgresql", "postgres", Severity.LOW),
            ("mssql", "ms-sql-s", Severity.LOW),
            ("mongodb", "mongodb", Severity.MEDIUM),
            ("redis", "redis", Severity.MEDIUM),
            ("elasticsearch", "elasticsearch", Severity.MEDIUM),
            ("rdp", "ms-wbt-server", Severity.LOW),
            ("vnc", "vnc", Severity.MEDIUM),
        ]
        for rule, label, severity in cases:
            with self.subTest(label=label):
                service = ServiceEvidence(1234, "open", name=label)
                host = HostEvidence(ASSET, services=(service, service))
                internal, = configuration_findings(host)
                external, = configuration_findings(host, exposure="external")
                self.assertEqual(internal.rule_id, f"service.listener.{rule}")
                self.assertEqual(internal.severity, severity)
                self.assertEqual(external.severity, Severity.HIGH)
                self.assertIn("Assessment exposure: internal", internal.evidence)
                self.assertIn("Assessment exposure: external", external.evidence)
        identity = normalize_service(ServiceEvidence(9200, "open", name="http", product="Elasticsearch"))
        self.assertEqual(identity.application, "elasticsearch")

    def test_http_header_findings_require_complete_evidence(self) -> None:
        partial = ServiceEvidence(443, "open", name="https", http={"headers": {}})
        headers = {"headers_complete": True, "headers": {"Content-Type": "text/html; charset=utf-8"}}
        complete = ServiceEvidence(443, "open", name="https", http=headers)
        self.assertEqual(configuration_findings(HostEvidence(ASSET, services=(partial,))), ())
        findings = configuration_findings(HostEvidence(ASSET, services=(complete,)), exposure="external")
        self.assertEqual({finding.rule_id: finding.severity for finding in findings}, {
            "http.missing-hsts": Severity.LOW,
            "http.missing-nosniff": Severity.INFO,
            "http.missing-csp": Severity.LOW,
            "http.missing-frame-policy": Severity.INFO,
        })

    def test_cli_accepts_exposure_and_defaults_to_internal(self) -> None:
        with TemporaryDirectory() as folder:
            path = Path(folder) / "assets.json"
            path.write_text(json.dumps({"hosts": [{"ip": str(ASSET), "services": [
                {"port": 6379, "state": "open", "name": "redis"},
            ]}]}), encoding="utf-8")
            for args, exposure, severity in (([], "internal", "Medium"),
                                             (["--exposure", "external"], "external", "High")):
                with self.subTest(exposure=exposure), redirect_stdout(StringIO()) as output:
                    self.assertEqual(main([str(path), "--output", str(Path(folder) / "reports"), "--json-stdout", *args]), 0)
                    document = json.loads(output.getvalue())
                    self.assertEqual(document["exposure"], exposure)
                    finding, = document["findings"]
                    self.assertEqual(finding["severity"], severity)
                    self.assertIn(f"Assessment exposure: {exposure}", finding["evidence"])
