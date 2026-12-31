"""Small SVG charts, built on the server from numbers, dates and fixed class names only.

Colours come from CSS classes (the page's CSP forbids inline styles). Every mark carries its
values in ``data-tip`` for the hover layer, and each page also offers the same data as a table.
"""

from __future__ import annotations

import math
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date

from markupsafe import Markup

WIDTH, HEIGHT = 520, 190
LEFT, RIGHT, TOP, BOTTOM = 36, 8, 14, 26
MAX_BAR = 24.0
GAP = 2.0
_SAFE_TEXT = re.compile(r"[A-Za-z0-9 :,./+\-]*")


@dataclass(frozen=True)
class Column:
    """One column. ``parts`` are (css class, value) from the baseline upwards."""

    label: str
    tip: str
    parts: tuple[tuple[str, int], ...]
    href: str | None = None


def _safe(text: str) -> str:
    """The SVG is marked as safe HTML, so anything beyond plain characters is a bug: refuse it."""
    if not _SAFE_TEXT.fullmatch(text):
        raise ValueError(f"unexpected characters in chart text: {text!r}")
    return text


def axis_step(maximum: int) -> int:
    """A clean whole-number step (1, 2, 5, 10, ...) that needs at most four gridlines."""
    raw = max(1, maximum) / 4
    base = 10 ** max(0, math.floor(math.log10(raw)))
    return next(int(base * m) for m in (1, 2, 5, 10) if base * m >= raw)


def _bar(css: str, x: float, y: float, w: float, h: float, *, rounded: bool) -> str:
    r = min(4.0, h, w / 2) if rounded else 0.0
    path = (
        f"M{x:.1f} {y + h:.1f}V{y + r:.1f}Q{x:.1f} {y:.1f} {x + r:.1f} {y:.1f}"
        f"H{x + w - r:.1f}Q{x + w:.1f} {y:.1f} {x + w:.1f} {y + r:.1f}V{y + h:.1f}Z"
    )
    return f'<path class="{_safe(css)}" d="{path}"/>'


def column_chart(columns: Sequence[Column], *, title: str) -> Markup:
    if not columns:
        return Markup("")
    totals = [sum(v for _, v in c.parts) for c in columns]
    step = axis_step(max(totals))
    top_value = step * max(1, math.ceil(max(totals) / step))
    plot_h, plot_w = HEIGHT - TOP - BOTTOM, WIDTH - LEFT - RIGHT
    base = TOP + plot_h
    band = plot_w / len(columns)
    bar_w = min(MAX_BAR, band * 0.6)
    out = [
        f'<svg class="chart" viewBox="0 0 {WIDTH} {HEIGHT}" role="group" '
        f'aria-label="{_safe(title)}">'
    ]
    for value in range(0, top_value + 1, step):
        y = base - plot_h * value / top_value
        css = "axis" if value == 0 else "grid"
        out.append(
            f'<line class="{css}" x1="{LEFT}" x2="{WIDTH - RIGHT}" y1="{y:.1f}" y2="{y:.1f}"/>'
            f'<text class="tick" x="{LEFT - 8}" y="{y + 4:.1f}" text-anchor="end">{value}</text>'
        )
    label_every = max(1, math.ceil(len(columns) * 52 / plot_w))
    for i, column in enumerate(columns):
        x = LEFT + band * i + (band - bar_w) / 2
        visible = [(css, v) for css, v in column.parts if v > 0]
        marks, y = [], float(base)
        for n, (css, value) in enumerate(visible):
            h = plot_h * value / top_value
            last = n == len(visible) - 1
            # the gap between stacked parts is taken from the lower part, so totals stay exact
            drawn = h if last else max(1.0, h - GAP)
            marks.append(_bar(css, x, y - drawn, bar_w, drawn, rounded=last))
            y -= h
        tip = _safe(column.tip)
        tag, attributes = "g", 'tabindex="0" role="img"'
        if column.href:
            tag, attributes = "a", f'href="{_safe(column.href)}"'
        out.append(
            f'<{tag} class="col" {attributes} aria-label="{tip}" data-tip="{tip}">'
            f'<rect class="hit" x="{LEFT + band * i:.1f}" y="{TOP}" width="{band:.1f}" '
            f'height="{plot_h}"/>{"".join(marks)}</{tag}>'
        )
        if (len(columns) - 1 - i) % label_every == 0:
            out.append(
                f'<text class="tick" x="{LEFT + band * (i + 0.5):.1f}" y="{HEIGHT - 8}" '
                f'text-anchor="middle">{_safe(column.label)}</text>'
            )
    out.append("</svg>")
    return Markup("".join(out))


def verdict_chart(days: Sequence[tuple[date, int, int]]) -> Markup:
    """PASS and FAIL reports per day."""
    return column_chart(
        [
            Column(
                label=f"{d:%d} {d:%b}",
                tip=f"{d:%Y-%m-%d}: {passed} pass, {failed} fail",
                parts=(("s-pass", passed), ("s-fail", failed)),
            )
            for d, passed, failed in days
        ],
        title="Completed reports per day",
    )


def findings_chart(points: Sequence[tuple[str, str, int, str]]) -> Markup:
    """Failed checks per report, oldest first: (axis label, full time, failed checks, link)."""
    return column_chart(
        [
            Column(label, f"{when}: {n} failed checks", (("s-count", n),), href)
            for label, when, n, href in points
        ],
        title="Failed checks per report",
    )
