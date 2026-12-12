import json
from pathlib import Path

from vulnscan.cli import main


def test_device_csv_and_nmap_metadata_merge_without_guessing_local_mac_vendor(tmp_path, capsys):
    xml = tmp_path / "synthetic.xml"
    xml.write_text('''<nmaprun>
      <host><address addr="192.0.2.10" addrtype="ipv4"/><address addr="00:11:22:33:44:55" addrtype="mac"/>
        <ports><port protocol="tcp" portid="631"><state state="open"/><service name="ipp" method="probed"/></port></ports></host>
      <host><address addr="192.0.2.11" addrtype="ipv4"/>
        <address addr="02:11:22:33:44:56" addrtype="mac" vendor="Example vendor"/></host>
    </nmaprun>''', encoding="utf-8")
    export = tmp_path / "synthetic.csv"
    export.write_text(
        "Name;IP;Manufacturer;MAC address\n"
        "printer.example;192.0.2.10;Brother;00-11-22-33-44-55\n"
        "other.example;192.0.2.11;Example vendor;02:11:22:33:44:56\n"
        "outside.example;198.51.100.10;Example vendor;\n",
        encoding="utf-16",
    )
    assert main([str(xml), "--devices", str(export), "--scope", "192.0.2.0/24", "--no-advisories", "--json-stdout", "--output", str(tmp_path)]) == 0
    paths = json.loads(capsys.readouterr().out)["reports"]
    report = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
    printer, randomized = report["hosts"]
    assert printer["device"]["label"] == "Likely Printer"
    assert printer["hostnames"] == ["printer.example"]
    assert "ipp" in printer["device"]["reasons"][1]
    assert randomized["device"]["locally_administered"] and randomized["device"]["vendor"] is None
    assert "possibly randomized" in Path(paths["html"]).read_text(encoding="utf-8")
