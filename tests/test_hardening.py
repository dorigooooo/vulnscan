from pathlib import Path

import pytest

from vulnscan.inventory import Inventory, InventoryError, load_inventory
from vulnscan.report import write_reports


@pytest.mark.parametrize("document", [
    '<!DOCTYPE nmaprun SYSTEM "file:///synthetic.dtd"><nmaprun/>',
    '<!DOCTYPE nmaprun [<!ELEMENT nmaprun EMPTY>]><nmaprun/>',
    "<nmaprun>" + "<node>" * 130 + "</node>" * 130 + "</nmaprun>",
])
def test_nmap_rejects_dtd_subsets_and_excessive_nesting(tmp_path, document):
    path = tmp_path / "synthetic.xml"
    path.write_text(document, encoding="utf-8")
    with pytest.raises(InventoryError, match="DTD subsets|nesting"):
        load_inventory(path)


def test_report_filenames_never_use_imported_source_paths(tmp_path):
    directory = tmp_path / "exports"
    inventory = Inventory(Path("../../outside.xml"), ())
    reports = write_reports(inventory, (), output_dir=directory)
    assert {path.resolve().parent for path in (reports.json, reports.csv, reports.html)} == {directory.resolve()}
