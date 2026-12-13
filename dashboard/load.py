"""Read trace and audit JSONL into rows that are safe to show.

Trace strings such as intent or field names are chosen by the sender, so only code-like
tokens are kept: a number smuggled into them never reaches the page.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from shield.audit import ACTORS, FIELDS, code

ALLOWED = ("allow", "allowed", "ok", "permit")


def read_jsonl(path: str | Path) -> tuple[list[dict], int]:
    """Return the records and the number of lines that could not be read."""
    records, bad = [], 0
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except (ValueError, RecursionError):  # agents control what gets logged
            record = None
        if isinstance(record, dict):
            records.append(record)
        else:
            bad += 1
    return records, bad


def is_allowed(decision: Any) -> bool:
    """Anything that is not clearly an allow is drawn as denied."""
    return decision is True or str(decision).lower() in ALLOWED


def token(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (bool, int)) and abs(value) < 100_000:
        return str(value)
    return code(value)


def actor(value: Any) -> str:
    return value if value in ACTORS else "unknown"


def field_names(value: Any) -> list[str]:
    names = value if isinstance(value, list) else []
    return [n if isinstance(n, str) and n in FIELDS else "other" for n in names]


def categories(names: list[str]) -> list[str]:
    return sorted({FIELDS.get(name, "other") for name in names})


def trace_row(record: dict) -> dict:
    row = {key: token(record.get(key)) for key in
           ("kind", "scope", "intent", "path", "scope_rule", "decision", "status")}
    size = record.get("bytes")
    row["bytes"] = str(size) if isinstance(size, int) else ""
    msg_id = str(record.get("msg_id", ""))
    row["msg_id"] = msg_id if re.fullmatch(r"[A-Za-z_\-]{1,32}-m\d{1,4}", msg_id) else ""
    row["caller"] = actor(record.get("caller"))
    row["callee"] = actor(record.get("callee"))
    row["fields"] = field_names(record.get("field_names"))
    row["allowed"] = is_allowed(record.get("decision"))
    return row


def audit_row(record: dict) -> dict:
    row = {key: token(record.get(key)) for key in ("event", "decision", "reason")}
    row["agent"] = actor(record.get("agent"))
    row["fields"] = field_names(record.get("fields"))
    row["allowed"] = is_allowed(record.get("decision"))
    return row


def edges(trace: list[dict], audit: list[dict]) -> dict[tuple[str, str, bool], dict]:
    """Group into (from, to, allowed) edges.

    Requests come from the trace, plus denied responses. USE calls are in the audit log
    only, so those are added from there (event "use").
    """
    found: dict[tuple[str, str, bool], dict] = {}

    def add(source: str, target: str, allowed: bool, names: list[str], note: str) -> None:
        edge = found.setdefault((source, target, allowed), {"count": 0, "data": Counter(), "note": note})
        edge["count"] += 1
        edge["data"].update(categories(names))

    for row in trace:
        if row["kind"] != "response":
            add(row["caller"], row["callee"], row["allowed"], row["fields"], "")
        elif not row["allowed"]:
            add(row["caller"], row["callee"], False, row["fields"], "response")
    for row in audit:
        if row["event"] == "use":
            add(row["agent"], "payments", row["allowed"], row["fields"], "use")
    return found
