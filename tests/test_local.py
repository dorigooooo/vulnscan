import json
import os
from pathlib import Path
from unittest.mock import Mock

import pytest

from vulnscan import analysis, cli, local


def test_welcome_offline_plan_and_doctor(tmp_path, capsys, monkeypatch):
    assert cli.main([]) == 0
    assert "vulnscan scan.xml" in capsys.readouterr().out
    assert cli.main(["plan", "192.0.2.0/29", "--exclude", "192.0.2.0/30"]) == 0
    captured = capsys.readouterr()
    plan = captured.out
    assert "is deprecated" in captured.err
    assert "4 addresses in scope" in plan
    assert 'vulnscan analyze --scope "192.0.2.4-192.0.2.7" --no-advisories' in plan
    monkeypatch.setattr(local.shutil, "which", Mock(return_value=None))
    monkeypatch.setattr(local, "cache_status", Mock(return_value="missing"))
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    assert cli.main(["doctor", "--reports-dir", str(tmp_path)]) == 0
    output = capsys.readouterr().out
    assert "KEV cache: missing" in output and "NVD_API_KEY is optional" in output


@pytest.mark.parametrize(("system", "install", "shell", "folder"), [
    ("Windows", "winget install Insecure.Nmap", "PowerShell", "$env:TEMP"),
    ("Darwin", "brew install nmap", "zsh", '"${TMPDIR:-/tmp}"'),
    ("Linux", "sudo apt install nmap", "bash", '"${TMPDIR:-/tmp}"'),
])
def test_doctor_platform_install_shell_and_directory_hints(system, install, shell, folder, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(local.platform, "system", lambda: system)
    monkeypatch.setattr(local.shutil, "which", Mock(return_value=None))
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    file = tmp_path / "not-a-directory"
    file.touch()
    assert cli.main(["doctor", "--reports-dir", str(file)]) == 1
    output = capsys.readouterr().out
    assert install in output and shell in output and f"--reports-dir {folder}" in output
    if system == "Linux":
        assert "sudo dnf install nmap" in output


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
        assert cli.main(["analyze", *args, "--no-advisories", "--output", str(output), "--json-stdout",
                         "--vantage", "Synthetic lab"]) == 0
        paths = json.loads(capsys.readouterr().out)["reports"]
    assert json.loads(Path(paths["json"]).read_text(encoding="utf-8"))["inventory_source"] == str(new)
    open_browser = Mock(return_value=True)
    monkeypatch.setattr(local.webbrowser, "open", open_browser)
    assert cli.main(["open", "--reports-dir", str(output)]) == 0
    open_browser.assert_called_once_with(Path(paths["html"]).as_uri())
    capsys.readouterr()
    assert cli.main(["compare", "--reports-dir", str(output), "--metrics"]) == 0
    captured = capsys.readouterr()
    label = json.loads(captured.out)["new_report"]
    assert label.endswith(" · Synthetic lab") and ".json" not in label
    assert "Run health" in captured.err
    assert cli.main(["compare", "--reports-dir", str(output), "--json-stdout"]) == 0
    assert json.loads(capsys.readouterr().out)["new_report"] == paths["json"]


def test_open_formats_the_label_for_a_legacy_html_report(tmp_path, monkeypatch, capsys):
    legacy = tmp_path / "vulnscan-20261212T213100000000Z-aaaaaaaaaaaa.html"
    legacy.write_text('<title>vulnscan assessment report</title><p>Scope 192.0.2.0/24 · Vantage Lab &amp; Office</p>',
                      encoding="utf-8")
    browser = Mock(return_value=True)
    monkeypatch.setattr(local.webbrowser, "open", browser)
    assert cli.main(["open", "--reports-dir", str(tmp_path)]) == 0
    browser.assert_called_once_with(legacy.as_uri())
    output = capsys.readouterr().out
    assert " · Lab & Office" in output and legacy.name not in output


def test_debug_turns_on_explicit_error_traceback(tmp_path, capsys):
    for options, traceback in (([], False), (["--debug"], True)):
        with pytest.raises(SystemExit, match="2"):
            cli.main(["analyze", "--scans-dir", str(tmp_path / "missing"), *options])
        error = capsys.readouterr().err
        assert ("Traceback" in error) is traceback
        assert "vulnscan PATH_TO.xml" in error


def test_toml_defaults_and_triage_commands_preserve_saved_evidence(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    Path("vulnscan.toml").write_text(
        'scope = ["192.0.2.10"]\nexposure = "external"\nreports_dir = "export"\ntriage_file = "decisions.json"\n',
        encoding="utf-8",
    )
    inventory = Path("synthetic.json")
    inventory.write_text(
        '{"hosts":[{"ip":"192.0.2.10","services":[{"port":23,"state":"open","name":"telnet"}]},'
        '{"ip":"192.0.2.11"}]}', encoding="utf-8",
    )
    key = "192.0.2.10|tcp|23|service.telnet"
    assert cli.main(["triage", key, "--accept", "--reason", "Synthetic lab", "--days", "90"]) == 0
    assert cli.main(["triage", "192.0.2.11|tcp|23|service.telnet", "--false-positive", "--reason", "Recorded twice"]) == 0
    assert len(json.loads(Path("decisions.json").read_text(encoding="utf-8"))) == 2
    capsys.readouterr()
    assert cli.main(["analyze", str(inventory), "--exposure", "internal", "--no-advisories", "--json-stdout"]) == 0
    output = json.loads(capsys.readouterr().out)
    report = Path(output["reports"]["json"])
    document = json.loads(report.read_text(encoding="utf-8"))
    assert report.parent == Path("export")
    assert document["exposure"] == "internal"
    assert [host["ip"] for host in document["hosts"]] == ["192.0.2.10"]
    assert document["findings"][0]["triage"]["reason"] == "Synthetic lab"


def test_invalid_triage_input_preserves_existing_file(tmp_path, capsys):
    file = tmp_path / "decisions.json"
    file.write_text("broken", encoding="utf-8")
    with pytest.raises(SystemExit, match="2"):
        cli.main(["triage", "192.0.2.10|tcp|23|service.telnet", "--accept",
                  "--reason", "Example", "--triage-file", str(file)])
    assert "Invalid triage file" in capsys.readouterr().err
    assert file.read_text(encoding="utf-8") == "broken"
    assert not file.with_suffix(".json.lock").exists()


def test_interrupted_assessment_prints_resume_hint(tmp_path, monkeypatch, capsys):
    path = tmp_path / "inventory.json"
    path.write_text('{"hosts":[]}', encoding="utf-8")
    monkeypatch.setattr(analysis, "assess_advisories", Mock(side_effect=KeyboardInterrupt))
    assert cli.main(["analyze", str(path), "--output", str(tmp_path / "reports")]) == 130
    error = capsys.readouterr().err
    assert "resume valid cached NVD pages" in error
    assert "Traceback" not in error
    assert not (tmp_path / "reports").exists()
