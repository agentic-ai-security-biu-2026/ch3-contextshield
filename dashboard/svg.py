"""Draw the flow graph as inline SVG."""

from __future__ import annotations

import math
from html import escape

NODES = {
    "user": (70, 200),
    "intake": (250, 200),
    "flight": (470, 200),
    "summary": (790, 70),
    "hotel": (790, 330),
    "payments": (470, 370),
    "broker": (250, 60),
    "unknown": (250, 370),
}
ALWAYS = ("user", "intake", "flight", "summary", "hotel")
RADIUS = 46


def _edge(source: str, target: str, allowed: bool, edge: dict) -> str:
    (x1, y1), (x2, y2) = NODES[source], NODES[target]
    length = math.hypot(x2 - x1, y2 - y1)
    if length == 0:  # a self call is listed in the table only
        return ""
    ux, uy = (x2 - x1) / length, (y2 - y1) / length
    # Allowed and denied edges run side by side.
    side = 9 if allowed else -9
    ox, oy = -uy * side, ux * side
    start = (x1 + ux * RADIUS + ox, y1 + uy * RADIUS + oy)
    end = (x2 - ux * RADIUS + ox, y2 - uy * RADIUS + oy)
    mx, my = (start[0] + end[0]) / 2 + ox * 1.4, (start[1] + end[1]) / 2 + oy * 1.4
    kind = "allowed" if allowed else "denied"
    note = f" {edge['note']}" if edge["note"] else ""
    label = f"{edge['count']} {kind}{note}"
    data = ", ".join(sorted(edge["data"]))
    return (
        f'<g class="edge {kind}" data-edge="{source}-{target}">'
        f'<line x1="{start[0]:.0f}" y1="{start[1]:.0f}" x2="{end[0]:.0f}" y2="{end[1]:.0f}" '
        f'marker-end="url(#{kind})"/>'
        f'<text x="{mx:.0f}" y="{my:.0f}">{escape(label)}'
        f'<tspan x="{mx:.0f}" dy="13">{escape(data)}</tspan></text></g>'
    )


def graph(edges: dict[tuple[str, str, bool], dict]) -> str:
    used = {name for source, target, _ in edges for name in (source, target)}
    parts = ['<svg viewBox="0 0 900 430" role="img" aria-label="data flow graph"><defs>']
    for kind in ("allowed", "denied"):
        parts.append(
            f'<marker id="{kind}" class="{kind}" viewBox="0 0 10 10" refX="9" refY="5" '
            'markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0L10 5L0 10z"/></marker>'
        )
    parts.append("</defs>")
    parts += [_edge(*key, edge) for key, edge in sorted(edges.items())]
    for name, (x, y) in NODES.items():
        if name in ALWAYS or name in used:
            parts.append(
                f'<circle class="node" cx="{x}" cy="{y}" r="{RADIUS - 6}"/>'
                f'<text class="name" x="{x}" y="{y + 4}">{name}</text>'
            )
    parts.append("</svg>")
    return "".join(parts)
