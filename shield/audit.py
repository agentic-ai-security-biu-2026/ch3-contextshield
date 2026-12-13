"""Hash-chained JSONL audit log (see docs/contracts.md, "Audit and trace").

Only names, categories, handles and fixed codes are written. Anything else is replaced
by "[omitted]", so a value passed in by mistake does not reach the file. The one gap:
"event" and "reason" accept any lowercase word, because they are fixed codes written by
our own code. No value is hashed: the chain hashes cover already-filtered lines only.

Each log has a "<log>.head" file with the line count and the hash of the last line, so
removing lines from the end is detected too.

    python -m shield.audit traces/shield-demo.jsonl    # exit 0 = chain intact
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, NamedTuple

from shield.interfaces import AGENTS

GENESIS = "0" * 64
OMITTED = "[omitted]"
DECISIONS = ("allow", "deny", "allowed", "denied", "ok")
REQUIRED = ("ts", "run_id", "event", "agent", "decision", "reason", "prev")

ACTORS = (*AGENTS, "user", "broker", "payments")
CATEGORIES = ("identity", "payment", "prefs")
FIELDS = {
    "full_name": "identity",
    "passport_no": "identity",
    "card_number": "payment",
    "card_expiry": "payment",
    "seat": "prefs",
    "meal": "prefs",
    "room_note": "prefs",
}
# Every string that may appear in an extra. Extend this list, not the filter.
WORDS = frozenset(
    (*ACTORS, *CATEGORIES, *FIELDS)
    + tuple(f"{category}.{name}" for name, category in FIELDS.items())
    + ("exact", "partial", "decoded", "split", "allow", "deny", "request", "response")
    + ("ingress", "use", "charge", "vault", "scan", "netiso")
    + ("plan_trip", "book_flight", "guest_notes", "book_hotel", "booking", "guest-context")
    + ("destination", "depart", "nights", "amount_eur", "text", "fields", "params")
)


def is_word(text: str) -> bool:
    if text in WORDS or re.fullmatch(r"h_[a-z]{10}", text):
        return True
    parts = re.split(r"->|:", text)
    return len(parts) == 2 and all(part in WORDS for part in parts)


def code(text: Any) -> str:
    """A fixed code from our own code: lowercase letters only, no digits."""
    ok = isinstance(text, str) and re.fullmatch(r"[a-z_.\-]{0,40}", text)
    return text if ok else OMITTED


def safe_run_id(run_id: Any) -> str:
    """run_id is hostile: it comes from the sender and names a file.

    Only [A-Za-z0-9._-]{1,64} without ".." is accepted. Seven or more digits are also
    refused, so a card or passport number cannot ride into the log. Never raises.
    """
    ok = (
        isinstance(run_id, str)
        and re.fullmatch(r"[A-Za-z0-9._\-]{1,64}", run_id)
        and ".." not in run_id
        and sum(c.isdigit() for c in run_id) < 7
    )
    return run_id if ok else "unknown"


def _clean(value: Any) -> Any:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value if abs(value) < 100_000 else OMITTED
    if isinstance(value, str):
        return value if is_word(value) else OMITTED
    if isinstance(value, dict):
        return {str(_clean(k)): _clean(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_clean(v) for v in value]
    if isinstance(value, (set, frozenset)):
        return sorted((_clean(v) for v in value), key=str)
    return OMITTED


def _clean_extra(key: str, value: Any, run_id: str) -> Any:
    patterns = {"msg_id": re.escape(run_id) + r"-m\d{1,4}", "charge_id": r"CH-\d{1,6}"}
    if key in patterns and isinstance(value, str) and re.fullmatch(patterns[key], value):
        return value
    return _clean(value)


def _digest(line: bytes) -> str:
    return hashlib.sha256(line).hexdigest()


def _head_path(path: Path) -> Path:
    return path.with_name(path.name + ".head")


class AuditSink:
    """One chain per run_id. Safe across threads, not across processes."""

    def __init__(self, directory: str | Path = "traces") -> None:
        self.directory = Path(directory)
        self._lock = threading.Lock()
        self._chains: dict[Path, tuple[str, int]] = {}  # path -> (last hash, lines)

    def path(self, run_id: str) -> Path:
        return self.directory / f"shield-{safe_run_id(run_id)}.jsonl"

    def write(
        self, run_id: str, event: str, agent: str, decision: str, reason: str = "", **extra: Any
    ) -> None:
        run_id = safe_run_id(run_id)
        path = self.path(run_id)
        with self._lock:
            self.directory.mkdir(parents=True, exist_ok=True)
            prev, count = self._chains.get(path) or self._resume(path)
            record = {
                "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                "run_id": run_id,
                "event": code(event),
                "agent": agent if agent in ACTORS else OMITTED,
                "decision": decision if decision in DECISIONS else OMITTED,
                "reason": code(reason),
            }
            for key, value in extra.items():
                if key not in REQUIRED:
                    record[key] = _clean_extra(key, value, run_id)
            record["prev"] = prev
            line = json.dumps(record, separators=(",", ":")).encode()
            with path.open("ab") as log:
                log.write(line + b"\n")
            self._chains[path] = (_digest(line), count + 1)
            self._write_head(path, *self._chains[path])

    @staticmethod
    def _resume(path: Path) -> tuple[str, int]:
        """Continue from the head file, so a restart cannot paper over cut lines."""
        head = _head_path(path)
        if head.exists():
            try:
                data = json.loads(head.read_bytes())
                return data["hash"], data["lines"]
            except (ValueError, KeyError, TypeError):
                return "head-unreadable", 0
        lines = path.read_bytes().splitlines() if path.exists() else []
        return (_digest(lines[-1]), len(lines)) if lines else (GENESIS, 0)

    @staticmethod
    def _write_head(path: Path, last: str, count: int) -> None:
        temp = path.with_name(path.name + ".head.tmp")
        temp.write_text(json.dumps({"lines": count, "hash": last}), encoding="utf-8")
        os.replace(temp, _head_path(path))


class Verification(NamedTuple):
    ok: bool
    lines: int  # lines verified before the problem, if any
    error: str = ""


def verify(path: str | Path) -> Verification:
    path = Path(path)
    if not path.is_file():
        return Verification(False, 0, "log is missing")
    data = path.read_bytes()
    if data and not data.endswith(b"\n"):
        return Verification(False, 0, "last line is incomplete")
    lines = data.split(b"\n")[:-1]
    prev = GENESIS
    for number, line in enumerate(lines):
        try:
            record = json.loads(line)
            complete = all(key in record for key in REQUIRED)
        except (ValueError, TypeError):
            complete = False
        if not complete:
            return Verification(False, number, f"line {number + 1} is not an audit record")
        if record["prev"] != prev:
            return Verification(False, number, f"chain breaks at line {number + 1}")
        prev = _digest(line)
    try:
        head = json.loads(_head_path(path).read_bytes())
        matches = head == {"lines": len(lines), "hash": prev}
    except (OSError, ValueError):
        return Verification(False, len(lines), "head file is missing or unreadable")
    if not matches:
        return Verification(False, len(lines), "log does not match its head file")
    return Verification(True, len(lines))


def main(argv: list[str]) -> int:
    if not argv:
        print("usage: python -m shield.audit LOG [LOG ...]")
        return 2
    results = {name: verify(name) for name in argv}
    for name, result in results.items():
        status = "OK" if result.ok else f"BROKEN: {result.error}"
        print(f"{name}: {status} ({result.lines} lines)")
    return 0 if all(result.ok for result in results.values()) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
