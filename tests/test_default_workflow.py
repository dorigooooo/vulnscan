import json
from unittest.mock import Mock

from vulnscan import analysis, cli, dashboard


def test_default_opens_fresh_report_and_serve_reopens_it(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(analysis, "gethostname", lambda: "synthetic-workstation")
    source = tmp_path / "inventory.json"
    source.write_text('{"hosts":[{"ip":"192.0.2.3"},{"ip":"198.51.100.3"}]}', encoding="utf-8")
    start = Mock()
    monkeypatch.setattr(dashboard, "run_dashboard", start)
    assert cli.main([str(source)]) == 0
    report, = (tmp_path / "reports").glob("*.json")
    assert start.call_args.args[2] == 0
    assert start.call_args.kwargs == {"open_browser": True, "report_name": report.name}
    document = json.loads(report.read_text(encoding="utf-8"))
    assert document["exposure"] == "internal"
    assert document["collection"]["vantage"] == "synthetic-workstation"
    assert document["collection"]["scope"] == "All imported hosts"
    assert len(document["hosts"]) == 2
    assert cli.main(["serve"]) == 0
    assert start.call_args.kwargs["report_name"] == report.name


def test_default_falls_back_to_saved_html_if_dashboard_cannot_start(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    source = tmp_path / "inventory.json"
    source.write_text('{"hosts":[]}', encoding="utf-8")
    monkeypatch.setattr(dashboard, "run_dashboard", Mock(side_effect=OSError("bind failed")))
    browser = Mock(return_value=True)
    monkeypatch.setattr(analysis, "open_browser", browser)
    assert cli.main([str(source)]) == 0
    report, = (tmp_path / "reports").glob("*.html")
    browser.assert_called_once_with(report.as_uri())
    assert "Opening the HTML report" in capsys.readouterr().err


def test_large_reports_open_html_instead_of_an_unreadable_dashboard(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    source = tmp_path / "inventory.json"
    source.write_text('{"hosts":[]}', encoding="utf-8")
    monkeypatch.setattr(dashboard, "MAX_REPORT_SIZE", 1)
    server = Mock()
    monkeypatch.setattr(dashboard, "run_dashboard", server)
    browser = Mock(return_value=True)
    monkeypatch.setattr(analysis, "open_browser", browser)
    assert cli.main([str(source)]) == 0
    server.assert_not_called()
    report, = (tmp_path / "reports").glob("*.html")
    browser.assert_called_once_with(report.as_uri())
