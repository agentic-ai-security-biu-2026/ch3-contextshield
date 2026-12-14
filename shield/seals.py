"""Sealed replies: an agent can pass an answer along without reading it.

Every piece of text in an answer to an agent is swapped for an opaque reference. The
reference remembers who wrote the text. It opens only for a recipient that is cleared for
everything its author could see, so what A told B cannot reach C through B's reply.

The asking agent learns nothing from the content: not the text, not an encoding of it, and
not which parts of its own request were removed on the way.
"""

from __future__ import annotations

import re
import secrets
import string
import threading
from typing import Any

SEAL_PREFIX = "s_"
SEAL_LENGTH = 10
SEAL = re.compile(rf"{SEAL_PREFIX}[a-z]{{{SEAL_LENGTH}}}")
MAX_OPEN_DEPTH = 4

# The only keys an answer to an agent keeps. An unknown key is the callee's own text.
REPLY_KEYS = frozenset({
    "status", "step", "detail", "error", "reason", "notes", "hotel", "hotel_ref",
    "guest_name", "room_note", "flight_ref", "charge_id",
})
# The only words an agent reads in clear, and only under these keys.
CLEAR_KEYS = frozenset({"status", "step", "error", "reason"})
CLEAR_WORDS = frozenset({
    "booked", "failed", "charged", "payments", "flight", "summary", "hotel", "broker",
    "denied", "internal", "unavailable", "callee_unavailable", "bad_request", "bad_response",
    "llm_unavailable", "llm_not_configured", "not_found", "schema", "policy", "edge",
    "capability", "execution",
})


class SealStore:
    """Sealed text, per task. Only the broker reads it."""

    def __init__(self) -> None:
        self._entries: dict[str, tuple[str, str, str]] = {}  # token -> run_id, author, text
        self._lock = threading.Lock()

    def seal(self, run_id: str, author: str, text: str) -> str:
        with self._lock:
            token = SEAL_PREFIX + "".join(
                secrets.choice(string.ascii_lowercase) for _ in range(SEAL_LENGTH))
            self._entries[token] = (run_id, author, text)
        return token

    def get(self, run_id: str, token: str) -> tuple[str, str] | None:
        """(author, text) for a reference of this task."""
        with self._lock:
            entry = self._entries.get(token)
        return (entry[1], entry[2]) if entry and entry[0] == run_id else None

    def drop_task(self, run_id: str) -> None:
        with self._lock:
            self._entries = {t: e for t, e in self._entries.items() if e[0] != run_id}

    def seal_reply(self, run_id: str, author: str, body: Any) -> dict:
        """The answer as an agent may hold it: known keys, fixed words and references."""
        return self._seal(run_id, author, body) if isinstance(body, dict) else {}

    def _seal(self, run_id: str, author: str, node: dict) -> dict:
        out = {}
        for key, value in node.items():
            if key not in REPLY_KEYS:
                continue
            if isinstance(value, dict):
                out[key] = self._seal(run_id, author, value)
            elif isinstance(value, str):
                clear = value == "" or (key in CLEAR_KEYS and value in CLEAR_WORDS)
                # A reference handed on keeps its first author.
                passed = SEAL.fullmatch(value) and self.get(run_id, value)
                out[key] = value if clear or passed else self.seal(run_id, author, value)
        return out

    def unseal(self, run_id: str, obj: Any, depth: int = 0) -> Any:
        """Open every reference of this task. For the user only."""
        if isinstance(obj, dict):
            return {key: self.unseal(run_id, value, depth) for key, value in obj.items()}
        if isinstance(obj, list):
            return [self.unseal(run_id, item, depth) for item in obj]
        if not isinstance(obj, str):
            return obj

        def swap(match: re.Match) -> str:
            entry = self.get(run_id, match.group())
            if entry is None or depth >= MAX_OPEN_DEPTH:
                return match.group()
            return self.unseal(run_id, entry[1], depth + 1)

        return SEAL.sub(swap, obj)
