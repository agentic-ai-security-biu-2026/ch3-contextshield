"""Render one self-contained HTML page from broker traces and audit logs.

    python -m dashboard.render --panel Before traces/before.jsonl \
        --panel After traces/after.jsonl traces/shield-demo.jsonl -o traces/flow.html

Each --panel is LABEL TRACE [AUDIT]. The baseline has no audit log.
"""

from __future__ import annotations

import argparse
from html import escape
from pathlib import Path

from dashboard.load import audit_row, edges, read_jsonl, trace_row
from dashboard.svg import graph
from shield.audit import verify

CSS = """
:root{color-scheme:light dark;--fg:#1d2430;--bg:#fff;--line:#c9d0da;--ok:#1a7f37;--no:#c62828}
@media (prefers-color-scheme:dark){:root{--fg:#e6e9ef;--bg:#14171c;--line:#3a414d;--ok:#4cc26a;--no:#ff6b6b}}
body{font:14px system-ui,sans-serif;color:var(--fg);background:var(--bg);max-width:960px;margin:auto;padding:16px}
svg{width:100%;border:1px solid var(--line);border-radius:8px}
svg text{fill:var(--fg);font-size:11px;text-anchor:middle;paint-order:stroke;stroke:var(--bg);stroke-width:3px}
.node{fill:var(--bg);stroke:var(--fg);stroke-width:1.5}
svg text.name{font-size:13px;font-weight:600}
.edge line{stroke-width:2}
.allowed line{stroke:var(--ok)}
.denied line{stroke:var(--no);stroke-dasharray:7 5}
marker.allowed path{fill:var(--ok)}
marker.denied path{fill:var(--no)}
.scroll{overflow-x:auto}
table{border-collapse:collapse;width:100%;margin:8px 0}
td,th{border:1px solid var(--line);padding:3px 6px;text-align:left}
tr.deny td{color:var(--no)}
.bad{color:var(--no);font-weight:700}
"""

TRACE_COLUMNS = ("msg_id", "kind", "caller", "callee", "scope", "intent", "path",
                 "scope_rule", "decision", "status", "fields", "bytes")
AUDIT_COLUMNS = ("event", "agent", "decision", "reason", "fields")


def table(columns: tuple[str, ...], rows: list[dict]) -> str:
    head = "".join(f"<th>{escape(c)}</th>" for c in columns)
    body = []
    for row in rows:
        cells = "".join(
            f"<td>{escape(', '.join(row[c]) if isinstance(row[c], list) else row[c])}</td>"
            for c in columns
        )
        body.append(f'<tr class="{"" if row["allowed"] else "deny"}">{cells}</tr>')
    return f'<div class="scroll"><table><tr>{head}</tr>{"".join(body)}</table></div>'


def panel(label: str, trace_path: str, audit_path: str | None = None) -> str:
    records, bad = read_jsonl(trace_path)
    trace = [trace_row(r) for r in records]
    audit: list[dict] = []
    status = "<p>No audit log for this run.</p>"
    if audit_path:
        records, audit_bad = read_jsonl(audit_path)
        audit = [audit_row(r) for r in records]
        bad += audit_bad
        result = verify(audit_path)
        status = (
            f"<p>Audit chain verified: {result.lines} lines.</p>" if result.ok
            else f'<p class="bad">AUDIT CHAIN BROKEN: {escape(result.error)}</p>'
        )
    html = [f"<h2>{escape(label)}</h2>", status]
    if bad:
        html.append(f'<p class="bad">{bad} unreadable lines were skipped.</p>')
    html += [graph(edges(trace, audit)), "<h3>Broker trace</h3>", table(TRACE_COLUMNS, trace)]
    if audit:
        html += ["<h3>Audit log</h3>", table(AUDIT_COLUMNS, audit)]
    return f"<section>{''.join(html)}</section>"


def render(panels: list[tuple[str, ...]]) -> str:
    """panels: (label, trace path) or (label, trace path, audit path)."""
    return (
        '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        f"<title>ContextShield flow graph</title><style>{CSS}</style></head><body>"
        "<h1>ContextShield flow graph</h1>"
        "<p>Solid green: allowed. Dashed red: denied. Edge labels list the data classes of the "
        "field names the broker logged; a name does not say whether a handle or the raw value "
        "travelled. No values are shown, and data hidden in free text is "
        "not visible here: <code>grade</code> decides whether something leaked.</p>"
        + "".join(panel(*p) for p in panels)
        + "</body></html>\n"
    )


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Render the flow graph.")
    parser.add_argument("--panel", action="append", nargs="+", required=True,
                        metavar="ARG", help="LABEL TRACE [AUDIT]; repeat to compare runs")
    parser.add_argument("-o", "--out", default="traces/flow.html")
    args = parser.parse_args(argv)
    if any(len(p) not in (2, 3) for p in args.panel):
        parser.error("--panel takes LABEL TRACE [AUDIT]")
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render([tuple(p) for p in args.panel]), encoding="utf-8")
    print(out)


if __name__ == "__main__":
    main()
