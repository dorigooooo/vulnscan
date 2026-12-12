"""Rate, error counts, and duration for local assessment stages."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from math import ceil
from time import perf_counter
from typing import TypeVar

from rich.console import Console
from rich.table import Table

T = TypeVar("T")


@dataclass
class Stage:
    """Measurements for one stage across repeated observations."""

    items: int = 0
    errors: Counter[str] = field(default_factory=Counter)
    durations: list[float] = field(default_factory=list)


class RunMetrics:
    """Collect independent samples without including client data in metrics."""

    def __init__(self) -> None:
        self.stages: defaultdict[str, Stage] = defaultdict(Stage)

    @contextmanager
    def measure(self, name: str, items: int = 0) -> Iterator[Stage]:
        stage = self.stages[name]
        stage.items += items
        start = perf_counter()
        try:
            yield stage
        except Exception as exc:
            stage.errors[type(exc).__name__] += 1
            raise
        finally:
            stage.durations.append(perf_counter() - start)

    def track(self, name: str, values: Iterable[T]) -> Iterator[T]:
        self.stages[name]
        for value in values:
            with self.measure(name, 1):
                yield value

    def snapshot(self) -> list[dict]:
        """Return rates and nearest-rank percentiles in seconds."""
        rows = []
        for name, stage in self.stages.items():
            times = sorted(stage.durations) or [0.0]
            total = sum(times)
            rows.append({
                "stage": name, "items": stage.items, "samples": len(stage.durations),
                "items_per_second": round(stage.items / total, 2) if total else 0.0,
                "errors": dict(sorted((kind, n) for kind, n in stage.errors.items() if n)),
                "total_seconds": round(total, 6),
                "p50_seconds": round(times[ceil(len(times) * 0.50) - 1], 6),
                "p95_seconds": round(times[ceil(len(times) * 0.95) - 1], 6),
            })
        return rows

    def print(self, *, stderr: bool = False) -> None:
        table = Table(title="Run health")
        for name in ("Stage", "Items/s", "Errors and skips", "Total (s)", "p50 (s)", "p95 (s)"):
            table.add_column(name)
        for row in self.snapshot():
            errors = ", ".join(f"{kind}: {n}" for kind, n in row["errors"].items()) or "-"
            table.add_row(row["stage"], f'{row["items_per_second"]:,.2f}', errors,
                          *(f"{row[key]:.6f}" for key in ("total_seconds", "p50_seconds", "p95_seconds")))
        Console(stderr=stderr).print(table)


HEALTH_TABLE = """
<section aria-labelledby="run-health">
<h2 id="run-health">Run health</h2>
{% if metrics %}
<table><thead><tr><th scope="col">Stage</th><th scope="col">Items/s</th><th scope="col">Errors and skips</th>
<th scope="col">Total (s)</th><th scope="col">p50 (s)</th><th scope="col">p95 (s)</th></tr></thead>
<tbody>{% for row in metrics %}
<tr><th scope="row">{{ row.stage }}</th><td>{{ row.items_per_second }}</td>
<td>{% for kind, n in row.errors.items() %}{{ kind }} ({{ n }}){% if not loop.last %}, {% endif %}
{% else %}&mdash;{% endfor %}</td>
<td>{{ row.total_seconds }}</td><td>{{ row.p50_seconds }}</td><td>{{ row.p95_seconds }}</td></tr>
{% endfor %}</tbody></table>
{% else %}<p>Run health measurements are unavailable for this report.</p>{% endif %}
</section>
"""
