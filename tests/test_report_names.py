from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

from vulnscan.collection import CollectionContext
from vulnscan.dashboard import create_app
from vulnscan.inventory import Inventory
from vulnscan.local import saved_reports
from vulnscan.report import write_reports
from vulnscan.report_names import report_label


def test_short_report_names_are_reserved_and_legacy_reports_remain_visible(tmp_path):
    instant = datetime(2026, 12, 12, 21, 31, 19, tzinfo=UTC)
    prefix = f"vulnscan-{instant.astimezone():%Y-%m-%d-%H%M}"
    (tmp_path / f"{prefix}.csv").write_text("Keep this file", encoding="utf-8")
    inventory = Inventory(Path("synthetic.json"), ())
    context = CollectionContext("192.0.2.1", "Synthetic lab")

    def generate(_):
        return write_reports(inventory, (), output_dir=tmp_path, generated_at=instant, collection=context)

    with ThreadPoolExecutor(max_workers=3) as executor:
        exports = list(executor.map(generate, range(3)))
    assert {files.json.stem for files in exports} == {f"{prefix}-{number}" for number in (2, 3, 4)}
    assert (tmp_path / f"{prefix}.csv").read_text(encoding="utf-8") == "Keep this file"
    assert not list(tmp_path.glob("*.lock"))
    legacy = tmp_path / "vulnscan-20261212T210000000000Z-aaaaaaaaaaaa.json"
    legacy.write_text(exports[0].json.read_text(encoding="utf-8").replace("21:31:19", "21:00:00"), encoding="utf-8")
    assert saved_reports(tmp_path, "json") == [
        *(tmp_path / f"{prefix}-{number}.json" for number in (4, 3, 2)), legacy,
    ]
    label = report_label(instant, {"vantage": "Synthetic lab"})
    assert exports[0].label == label and label.endswith(" · Synthetic lab")
    assert label in exports[0].html.read_text(encoding="utf-8")
    with create_app(tmp_path).test_client() as browser:
        index = browser.get("/").text
        assert f">{label}</a>" in index and f">{legacy.name}</a>" not in index
        assert browser.get(f"/reports/{legacy.name}").status_code == 200
        assert label in browser.get(f"/reports/{exports[0].json.name}").text
