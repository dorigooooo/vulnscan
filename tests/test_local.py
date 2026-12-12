import json
import os
from pathlib import Path
from unittest.mock import Mock

import pytest

from vulnscan import cli, local


def test_welcome_offline_plan_and_doctor(tmp_path, capsys, monkeypatch):
    assert cli.main([]) == 0
    assert "vulnscan analyze" in capsys.readouterr().out
    assert cli.main(["plan", "192.0.2.0/29", "--exclude", "192.0.2.0/30"]) == 0
    assert "4 addresses in scope" in capsys.readouterr().out
    monkeypatch.setattr(local.shutil, "which", Mock(return_value=None))
    monkeypatch.setattr(local, "cache_status", Mock(return_value="missing"))
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    assert cli.main(["doctor", "--reports-dir", str(tmp_path)]) == 0
    output = capsys.readouterr().out
    assert "KEV cache: missing" in output and "NVD_API_KEY is optional" in output


def test_local_shortcuts_use_newest_xml_and_assessment_time(tmp_path, capsys, monkeypatch):
    scans = tmp_path / "scans"
    scans.mkdir()
    old, new = scans / "old.xml", scans / "new.xml"
    for path in (old, new):
        path.write_text('<nmaprun><host><address addrtype="ipv4" addr="192.0.2.10"/></host></nmaprun>',
                        encoding="utf-8")
    os.utime(old, (1, 1))
    output = tmp_path / "reports"
    for args in ([str(old)], ["--scans-dir", str(scans)]):
        assert cli.main(["analyze", *args, "--no-advisories", "--output", str(output), "--json-stdout"]) == 0
        paths = json.loads(capsys.readouterr().out)["reports"]
    assert json.loads(Path(paths["json"]).read_text(encoding="utf-8"))["inventory_source"] == str(new)
    open_browser = Mock(return_value=True)
    monkeypatch.setattr(local.webbrowser, "open", open_browser)
    assert cli.main(["open", "--reports-dir", str(output)]) == 0
    open_browser.assert_called_once_with(Path(paths["html"]).as_uri())
    capsys.readouterr()
    assert cli.main(["compare", "--reports-dir", str(output)]) == 0
    assert json.loads(capsys.readouterr().out)["new_report"] == paths["json"]


def test_debug_turns_on_explicit_error_traceback(tmp_path, capsys):
    for options, traceback in (([], False), (["--debug"], True)):
        with pytest.raises(SystemExit, match="2"):
            cli.main(["analyze", "--scans-dir", str(tmp_path / "missing"), *options])
        error = capsys.readouterr().err
        assert ("Traceback" in error) is traceback
        assert "vulnscan analyze PATH_TO.xml" in error
