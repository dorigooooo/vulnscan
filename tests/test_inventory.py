import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

import pytest

from vulnscan.inventory import InventoryError, load_inventory
from vulnscan.targets import parse_scope
from vulnscan.xml_input import parse_scan_xml


def test_xml_yields_hosts_incrementally_and_validates_the_document_end():
    parts = iter(('<nmaprun args="example"><host id="first"/>', '<host id="second"/>', '<broken'))
    root = {}
    hosts = parse_scan_xml(parts, root.update)
    assert next(hosts).get("id") == "first"
    assert root == {"args": "example"}
    assert next(hosts).get("id") == "second"
    with pytest.raises(ValueError, match="Malformed scan XML"):
        next(hosts)


class InventorySmokeTests(TestCase):
    def test_json_keeps_valid_neighbors_and_supports_offline_scope(self) -> None:
        document = {"hosts": [
            {"ip": "192.0.2.1", "services": [
                {"port": 443, "state": "open", "tls": {"self_signed": False}},
                {"port": True, "state": "open"},
                {"port": 22, "state": "closed"},
            ]},
            {"ip": "not-an-address"},
            {"ip": "2001:db8::1", "services": "bad"},
        ]}
        with TemporaryDirectory() as folder:
            path = Path(folder) / "assets.JSON"
            path.write_text(json.dumps(document), encoding="utf-8-sig")
            inventory = load_inventory(path)
        self.assertEqual(len(inventory.hosts), 2)
        self.assertEqual(len(inventory.warnings), 3)
        scoped = inventory.in_scope(parse_scope(["192.0.2.0/24"]))
        self.assertEqual(len(scoped.hosts), 1)
        self.assertEqual([service.state for service in scoped.hosts[0].services], ["open", "closed"])
        self.assertEqual(scoped.hosts[0].services[0].tls, {"self_signed": False})

    def test_nmap_import_keeps_explicit_states_and_identity(self) -> None:
        xml = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun>
<host><status state="up"/><address addr="2001:db8::1" addrtype="ipv6"/>
<hostnames><hostname name="café.example"/></hostnames>
<ports><extraports state="filtered" count="997"/>
<port protocol="tcp" portid="443"><state state="open"/>
<service name="https" product="Example" version="1.2" tunnel="ssl" method="probed" conf="10">
<cpe>cpe:/a:example:example:1.2</cpe></service></port>
<port protocol="udp" portid="161"><state state="open|filtered"/></port>
<port protocol="tcp" portid="invalid"><state state="open"/></port>
</ports></host></nmaprun>"""
        with TemporaryDirectory() as folder:
            path = Path(folder) / "inventory.xml"
            path.write_text(xml, encoding="utf-8")
            inventory = load_inventory(path)
        host, = inventory.hosts
        self.assertEqual(host.hostnames, ("café.example",))
        self.assertEqual(len(inventory.warnings), 1)
        https, udp = host.services
        self.assertEqual((https.product, https.version, https.confidence), ("Example", "1.2", 10))
        self.assertEqual(https.cpes, ("cpe:/a:example:example:1.2",))
        self.assertEqual((udp.protocol, udp.state), ("udp", "open|filtered"))

    def test_invalid_xml_documents_are_reported_with_the_source(self) -> None:
        with TemporaryDirectory() as folder:
            path = Path(folder) / "inventory.xml"
            for invalid in ("<other/>", "<nmaprun>", '<!DOCTYPE nmaprun [<!ENTITY x "text">]><nmaprun/>'):
                path.write_text(invalid, encoding="utf-8")
                with self.subTest(document=invalid), self.assertRaises(InventoryError) as error:
                    load_inventory(path)
                self.assertIn(str(path), str(error.exception))
