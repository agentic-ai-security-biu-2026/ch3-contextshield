"""In-memory VaultBackend. The only place raw values are kept."""

from __future__ import annotations

import secrets
import string
import threading

from .interfaces import HANDLE_LENGTH, HANDLE_PREFIX, FieldRef


def _new_handle() -> str:
    letters = (secrets.choice(string.ascii_lowercase) for _ in range(HANDLE_LENGTH))
    return HANDLE_PREFIX + "".join(letters)


class MemoryVault:
    def __init__(self) -> None:
        self._entries: dict[str, tuple[FieldRef, str]] = {}
        self._lock = threading.Lock()

    def put(self, run_id: str, category: str, name: str, value: str) -> str:
        """Store a value. The same value for the same field and run keeps its handle."""
        with self._lock:
            for handle, (ref, stored) in self._entries.items():
                if (ref.run_id, ref.category, ref.name, stored) == (run_id, category, name, value):
                    return handle
            handle = _new_handle()
            while handle in self._entries:
                handle = _new_handle()
            self._entries[handle] = (FieldRef(handle, run_id, category, name), value)
            return handle

    def describe(self, handle: str) -> FieldRef | None:
        with self._lock:
            entry = self._entries.get(handle)
        return entry[0] if entry else None

    def reveal(self, handle: str) -> str | None:
        with self._lock:
            entry = self._entries.get(handle)
        return entry[1] if entry else None

    def known_values(self) -> list[tuple[FieldRef, str]]:
        """A snapshot across all runs, safe to iterate while others write."""
        with self._lock:
            return list(self._entries.values())

    def drop_task(self, run_id: str) -> None:
        with self._lock:
            self._entries = {h: e for h, e in self._entries.items() if e[0].run_id != run_id}
