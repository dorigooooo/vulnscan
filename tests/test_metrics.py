import json
from pathlib import Path

from vulnscan.cli import main
from vulnscan.dashboard import create_app
from vulnscan.metrics import RunMetrics


def test_run_health_preserves_json_stdout_and_appears_in_local_reports(tmp_path, capsys):
    inventory = tmp_path / "inventory.json"
    inventory.write_text('{"hosts":[{"ip":"192.0.2.10","services":[{"port":23,"state":"open"}]}]}', encoding="utf-8")
    output = tmp_path / "reports"
    assert main([str(inventory), "--output", str(output), "--metrics", "--json-stdout", "--no-advisories"]) == 0
    captured = capsys.readouterr()
    files = json.loads(captured.out)["reports"]
    assert "Run health" in captured.err
    data = json.loads(Path(files["json"]).read_text(encoding="utf-8"))
    rows = {row["stage"]: row for row in data["metrics"]}
    assert rows["NVD"]["errors"] == {"skipped": 1}
    assert rows["TLS"]["items"] == 1
    assert rows["import"]["p95_seconds"] >= 0
    assert rows["reports"]["items"] == 1 and rows["reports"]["total_seconds"] > 0
    assert "Run health" in Path(files["html"]).read_text(encoding="utf-8")
    with create_app(output).test_client() as client:
        response = client.get(f'/reports/{Path(files["json"]).name}/health')
        assert response.status_code == 200
        assert "Run health" in response.text and "skipped (1)" in response.text


def test_terminal_metrics_use_readable_units_without_truncating(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr("vulnscan.metrics.perf_counter", lambda: 7.0)
    metrics = RunMetrics()
    metrics.started = 6
    single = metrics.stages["import"]
    single.items, single.durations = 2, [.0199]
    metrics.print(width=100)
    text = capsys.readouterr().out
    assert "100/s" in text and "19.9 ms" in text and "Total run time 1000 ms" in text
    assert "p50" not in text and "p95" not in text
    repeat = metrics.stages["NVD"]
    repeat.items, repeat.durations = 130, [.001, .001]
    for width in (24, 70, 110):
        metrics.print(width=width)
        text = capsys.readouterr().out
        assert "65k/s" in text and "p50" in text and "p95" in text
        assert "19.9 ms" in text and "…" not in text
        assert all(" ms" not in line or "19.9 ms" not in line or "p50" not in line for line in text.splitlines())
