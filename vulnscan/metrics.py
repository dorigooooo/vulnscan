"""Rate, error counts, and duration for local assessment stages."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from math import ceil
from time import perf_counter
from typing import TypeVar

from rich import box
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
        self.started = perf_counter()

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

    def print(self, *, stderr: bool = False, width: int | None = None) -> None:
        elapsed = perf_counter() - self.started
        console = Console(stderr=stderr, width=width, markup=False, highlight=False)
        measurements = self.snapshot()
        percentiles = any(row["samples"] > 1 for row in measurements)
        headings = ("Stage", "Rate", "Errors and skips", "Total", *(("p50", "p95") if percentiles else ()))
        rows = []
        for row in measurements:
            errors = ", ".join(f"{kind}: {n}" for kind, n in row["errors"].items()) or "-"
            quantiles = tuple(_milliseconds(row[key]) if row["samples"] > 1 else ""
                              for key in ("p50_seconds", "p95_seconds")) if percentiles else ()
            rows.append((row["stage"], _rate(row["items_per_second"]), errors,
                         _milliseconds(row["total_seconds"]), *quantiles))

        # Stack rows when a narrow display cannot fit the numbers side by side.
        widths = [max(len(heading), *(len(row[index]) for row in rows)) if rows else len(heading)
                  for index, heading in enumerate(headings)]
        table = Table(title="Run health", box=box.ASCII, padding=(0, 1))
        if sum(widths) + 3 * len(headings) + 1 <= console.width:
            for index, heading in enumerate(headings):
                numeric = index not in (0, 2)
                table.add_column(heading, no_wrap=numeric, justify="right" if numeric else "left",
                                 overflow="fold")
            for cells in rows:
                table.add_row(*cells)
        else:
            table.add_column("Stage details", overflow="fold")
            for stage, *values in rows:
                table.add_row("\n".join([stage, *(f"{heading} {value}" for heading, value in
                                                   zip(headings[1:], values, strict=True) if value and value != "-")]))
        console.print(table)
        console.print(f"Total run time {_milliseconds(elapsed)}", soft_wrap=True)


def _milliseconds(seconds: float) -> str:
    return f"{seconds * 1000:.1f}".removesuffix(".0") + " ms"


def _rate(items_per_second: float) -> str:
    count = round(items_per_second)
    units = ""
    for suffix in ("k", "M", "G", "T"):
        if count < 1000:
            break
        count = round(count / 1000)
        units = suffix
    return f"{count}{units}/s"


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
