from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from vulnscan.targets import ScopeError, parse_scope


class TargetSmokeTests(TestCase):
    def test_ranges_cidrs_files_and_exclusions(self) -> None:
        with TemporaryDirectory() as folder:
            path = Path(folder) / "targets.txt"
            path.write_text("# Inventory scope\n2001:db8::1\n192.0.2.2 # duplicate\n", encoding="utf-8-sig")
            scope = parse_scope(
                ["192.0.2.1/30", "192.0.2.2-192.0.2.5"],
                targets_file=path,
                exclude=["192.0.2.1-192.0.2.4", "2001:db8::2"],
            )
        self.assertEqual(scope.address_count, 3)
        for address in ("192.0.2.0", "192.0.2.5", "2001:db8::1"):
            self.assertTrue(scope.contains(address))
        for address in ("192.0.2.1", "192.0.2.4", "192.0.2.6", "2001:db8::2"):
            self.assertFalse(scope.contains(address))

    def test_limit_checks_the_unique_included_addresses_before_exclusions(self) -> None:
        scope = parse_scope(["10.0.0.0/16", "10.0.0.0/24"])
        self.assertEqual(scope.address_count, 65_536)
        with self.assertRaises(ScopeError):
            parse_scope(["10.0.0.0/15"], exclude=["10.1.0.0/16"])
        self.assertEqual(parse_scope(["::/0"], force=True).address_count, 1 << 128)

    def test_invalid_and_fully_excluded_scopes(self) -> None:
        for expression in ("192.0.2.1-2001:db8::1", "192.0.2.2-192.0.2.1", "fe80::1%eth0", "bad"):
            with self.subTest(expression=expression), self.assertRaises(ScopeError):
                parse_scope([expression])
        self.assertEqual(parse_scope(["192.0.2.1"], exclude=["192.0.2.1"]).address_count, 0)
