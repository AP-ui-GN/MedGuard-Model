"""Small dependency-free SVG chart helpers (bar, grouped bar, line, heatmap).

Charts are generated only from measured result JSON files; no placeholder values.
"""
from __future__ import annotations

import math
from xml.sax.saxutils import escape

PALETTE = ["#2563eb", "#dc2626", "#16a34a", "#d97706", "#7c3aed", "#0891b2", "#be185d", "#4b5563"]


def _svg(width: int, height: int, body: list[str]) -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" font-family="Segoe UI, Arial, sans-serif" font-size="12">\n'
        '<rect width="100%" height="100%" fill="#ffffff"/>\n' + "\n".join(body) + "\n</svg>\n"
    )


def _nice_max(value: float) -> float:
    if value <= 0:
        return 1.0
    exponent = 10 ** math.floor(math.log10(value))
    for mult in (1, 2, 2.5, 5, 10):
        candidate = mult * exponent
        if candidate >= value:
            return candidate
    return 10 * exponent


def _legend(parts: list[str], names: list[str], x: float, y: float, gap: float = 16.0) -> None:
    cx = x
    for idx, name in enumerate(names):
        color = PALETTE[idx % len(PALETTE)]
        parts.append(f'<rect x="{cx:.1f}" y="{y - 10:.1f}" width="12" height="12" fill="{color}"/>')
        parts.append(f'<text x="{cx + 17:.1f}" y="{y:.1f}" fill="#374151">{escape(name)}</text>')
        cx += 17 + 6.8 * len(name) + gap


def bar_chart(title: str, categories: list[str], series: dict[str, list[float | None]], *,
              y_label: str = "", y_max: float | None = None, width: int = 840, height: int = 450,
              value_fmt: str = "{:.3f}", rotate_labels: bool = True) -> str:
    left, right, top, bottom = 72, 24, 74, 118
    plot_w, plot_h = width - left - right, height - top - bottom
    values = [v for vals in series.values() for v in vals if v is not None]
    if y_max is None:
        y_max = 1.0 if (not values or max(values) <= 1.0) else _nice_max(max(values))
    parts: list[str] = []
    parts.append(f'<text x="{width / 2:.1f}" y="28" text-anchor="middle" font-size="16" '
                 f'font-weight="600" fill="#111827">{escape(title)}</text>')
    _legend(parts, list(series.keys()), left, 54)
    for i in range(6):
        val = y_max * i / 5
        yy = top + plot_h * (1 - i / 5)
        parts.append(f'<line x1="{left}" y1="{yy:.1f}" x2="{left + plot_w}" y2="{yy:.1f}" stroke="#e5e7eb" stroke-width="1"/>')
        label = f"{val:.2f}" if y_max <= 1.0 else f"{val:.0f}"
        parts.append(f'<text x="{left - 8}" y="{yy + 4:.1f}" text-anchor="end" fill="#4b5563">{escape(label)}</text>')
    parts.append(f'<line x1="{left}" y1="{top}" x2="{left}" y2="{top + plot_h}" stroke="#374151" stroke-width="1.5"/>')
    parts.append(f'<line x1="{left}" y1="{top + plot_h}" x2="{left + plot_w}" y2="{top + plot_h}" stroke="#374151" stroke-width="1.5"/>')
    if y_label:
        parts.append(f'<text x="18" y="{top + plot_h / 2:.1f}" text-anchor="middle" fill="#374151" '
                     f'transform="rotate(-90 18 {top + plot_h / 2:.1f})">{escape(y_label)}</text>')
    n_cat, n_ser = max(len(categories), 1), max(len(series), 1)
    group_w = plot_w / n_cat
    inner = group_w * 0.78
    bar_w = inner / n_ser
    for ci, cat in enumerate(categories):
        gx = left + ci * group_w + (group_w - inner) / 2
        for si, (sname, vals) in enumerate(series.items()):
            v = vals[ci] if ci < len(vals) else None
            bx = gx + si * bar_w
            if v is None:
                continue
            bh = plot_h * (float(v) / y_max) if y_max else 0.0
            by = top + plot_h - bh
            color = PALETTE[si % len(PALETTE)]
            parts.append(f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w * 0.88:.1f}" height="{bh:.1f}" fill="{color}">'
                         f'<title>{escape(sname)} | {escape(str(cat))}: {escape(value_fmt.format(v))}</title></rect>')
            if bar_w >= 36:
                parts.append(f'<text x="{bx + bar_w * 0.44:.1f}" y="{by - 4:.1f}" text-anchor="middle" '
                             f'font-size="9" fill="#374151">{escape(value_fmt.format(v))}</text>')
        lx = left + ci * group_w + group_w / 2
        ly = top + plot_h + 16
        if rotate_labels:
            parts.append(f'<text x="{lx:.1f}" y="{ly:.1f}" text-anchor="end" fill="#374151" '
                         f'transform="rotate(-28 {lx:.1f} {ly:.1f})">{escape(str(cat))}</text>')
        else:
            parts.append(f'<text x="{lx:.1f}" y="{ly + 4:.1f}" text-anchor="middle" fill="#374151">{escape(str(cat))}</text>')
    return _svg(width, height, parts)


def line_chart(title: str, series: dict[str, list[list[float]]], *, x_label: str = "", y_label: str = "",
               width: int = 820, height: int = 490, diagonal: bool = False) -> str:
    left, right, top, bottom = 74, 28, 74, 66
    plot_w, plot_h = width - left - right, height - top - bottom

    def px(x: float) -> float:
        return left + plot_w * max(0.0, min(1.0, x))

    def py(y: float) -> float:
        return top + plot_h * (1.0 - max(0.0, min(1.0, y)))

    parts: list[str] = []
    parts.append(f'<text x="{width / 2:.1f}" y="28" text-anchor="middle" font-size="16" '
                 f'font-weight="600" fill="#111827">{escape(title)}</text>')
    _legend(parts, list(series.keys()), left, 54, gap=14.0)
    for i in range(6):
        t = i / 5
        yy = py(t)
        xx = px(t)
        parts.append(f'<line x1="{left}" y1="{yy:.1f}" x2="{left + plot_w}" y2="{yy:.1f}" stroke="#e5e7eb" stroke-width="1"/>')
        parts.append(f'<line x1="{xx:.1f}" y1="{top}" x2="{xx:.1f}" y2="{top + plot_h}" stroke="#f3f4f6" stroke-width="1"/>')
        parts.append(f'<text x="{left - 8}" y="{yy + 4:.1f}" text-anchor="end" fill="#4b5563">{t:.1f}</text>')
        parts.append(f'<text x="{xx:.1f}" y="{top + plot_h + 18:.1f}" text-anchor="middle" fill="#4b5563">{t:.1f}</text>')
    parts.append(f'<line x1="{left}" y1="{top}" x2="{left}" y2="{top + plot_h}" stroke="#374151" stroke-width="1.5"/>')
    parts.append(f'<line x1="{left}" y1="{top + plot_h}" x2="{left + plot_w}" y2="{top + plot_h}" stroke="#374151" stroke-width="1.5"/>')
    if diagonal:
        parts.append(f'<line x1="{px(0):.1f}" y1="{py(0):.1f}" x2="{px(1):.1f}" y2="{py(1):.1f}" '
                     'stroke="#9ca3af" stroke-width="1.2" stroke-dasharray="5 5"/>')
    if x_label:
        parts.append(f'<text x="{left + plot_w / 2:.1f}" y="{height - 14}" text-anchor="middle" fill="#374151">{escape(x_label)}</text>')
    if y_label:
        parts.append(f'<text x="18" y="{top + plot_h / 2:.1f}" text-anchor="middle" fill="#374151" '
                     f'transform="rotate(-90 18 {top + plot_h / 2:.1f})">{escape(y_label)}</text>')
    for si, (name, pts) in enumerate(series.items()):
        if len(pts) < 2:
            continue
        color = PALETTE[si % len(PALETTE)]
        d = " ".join(f"{'M' if i == 0 else 'L'}{px(p[0]):.1f},{py(p[1]):.1f}" for i, p in enumerate(pts))
        parts.append(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="2.2"/>')
    return _svg(width, height, parts)


def heatmap(title: str, matrix: list[list[float]], labels: list[str], *, width: int = 700, height: int = 600,
            value_fmt: str = "{:.0f}") -> str:
    cell = min(76, (width - 220) // max(len(labels), 1))
    left = 190
    top = 130
    parts: list[str] = []
    parts.append(f'<text x="{width / 2:.1f}" y="28" text-anchor="middle" font-size="16" '
                 f'font-weight="600" fill="#111827">{escape(title)}</text>')
    parts.append(f'<text x="{left + cell * len(labels) / 2:.1f}" y="{top - 62}" text-anchor="middle" '
                 'font-size="13" fill="#374151">Predicted label</text>')
    parts.append(f'<text x="22" y="{top + cell * len(labels) / 2:.1f}" text-anchor="middle" font-size="13" '
                 f'fill="#374151" transform="rotate(-90 22 {top + cell * len(labels) / 2:.1f})">True label</text>')
    max_val = max((max(row) for row in matrix), default=1) or 1
    for j, label in enumerate(labels):
        cx = left + j * cell + cell / 2
        parts.append(f'<text x="{cx:.1f}" y="{top - 10}" text-anchor="end" font-size="11" fill="#374151" '
                     f'transform="rotate(-35 {cx:.1f} {top - 10})">{escape(label)}</text>')
    for i, row in enumerate(matrix):
        cy = top + i * cell
        parts.append(f'<text x="{left - 10}" y="{cy + cell / 2 + 4:.1f}" text-anchor="end" fill="#374151">{escape(labels[i])}</text>')
        for j, value in enumerate(row):
            ratio = (float(value) / max_val) if max_val else 0.0
            r = int(round(248 + (29 - 248) * ratio))
            g = int(round(250 + (78 - 250) * ratio))
            b = int(round(252 + (216 - 252) * ratio))
            fill = f"#{r:02x}{g:02x}{b:02x}"
            text_fill = "#ffffff" if ratio > 0.55 else "#111827"
            cx = left + j * cell
            parts.append(f'<rect x="{cx}" y="{cy}" width="{cell - 2}" height="{cell - 2}" fill="{fill}" stroke="#ffffff"/>')
            parts.append(f'<text x="{cx + cell / 2 - 1:.1f}" y="{cy + cell / 2 + 4:.1f}" text-anchor="middle" '
                         f'fill="{text_fill}" font-weight="600">{escape(value_fmt.format(value))}</text>')
    return _svg(width, height, parts)
