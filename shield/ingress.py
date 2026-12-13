"""Turns a user request into one that holds handles instead of values."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Callable

from . import detect
from .interfaces import Denied, TaskState, TaskStore, VaultBackend

CATEGORIES = ("identity", "payment", "prefs")
FIELD_CATEGORY = {
    "full_name": "identity", "passport_no": "identity",
    "card_number": "payment", "card_expiry": "payment",
    "seat": "prefs", "meal": "prefs", "room_note": "prefs",
}


@dataclass(frozen=True)
class _Field:
    name: str
    category: str
    value: str


@dataclass(frozen=True)
class _Known:
    """A declared sensitive value, to be recognised wherever else it was typed."""

    handle: str
    name: str
    value: str

    @property
    def is_whole_card(self) -> bool:
        return self.name == "card_number" and sum(c.isdigit() for c in self.value) >= 13


@dataclass(frozen=True)
class _Span:
    start: int
    end: int
    handle: str = ""  # set for a known value; otherwise a detector hit
    category: str = ""
    name: str = ""
    preferred: bool = False  # wins an overlap even against a longer match


def _read_field(entry: Any) -> _Field | None:
    """Parse one field entry and settle its name and category."""
    if not isinstance(entry, dict) or entry.get("value") is None:
        return None
    value = entry["value"]
    value = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    name = str(entry.get("name", ""))
    if detect.find(name):
        name = "redacted"
    declared = entry.get("class")
    category = FIELD_CATEGORY.get(name)
    if category is None:  # unknown field: keep a valid class, else the strictest
        category = declared if declared in CATEGORIES else "identity"
    elif category == "prefs" and declared in ("identity", "payment"):
        category = declared

    matches = detect.find(value)
    if category != "prefs" and len(matches) == 1:
        only = matches[0]
        if (only.start, only.end) == (0, len(value.strip())) and only.name != name:
            # The whole value is something else than the field says: the detector wins.
            name, category = only.name, only.category
    return _Field(name, category, value)


def _expiry_spans(text: str, expiry: str) -> list[tuple[int, int]]:
    """The declared expiry, also with another separator or year length."""
    parts = re.fullmatch(r"\s*(\d{1,2})\s*[/\-.]\s*(?:20)?(\d\d)\s*", expiry)
    if not parts:
        return detect.find_value(text, expiry, whole_words=True)
    month, year = int(parts[1]), parts[2]
    pattern = rf"(?<!\d)0?{month}\s?[/\-.]\s?(?:20)?{year}(?!\d)"
    return [match.span() for match in re.finditer(pattern, text)]


def _known_spans(text: str, known: list[_Known]) -> list[_Span]:
    spans = []
    for item in known:
        if item.name == "card_expiry":
            found = _expiry_spans(text, item.value)
        elif item.name == "full_name":
            found = detect.find_value(text, item.value, whole_words=True, min_length=3)
        elif item.name in ("card_number", "passport_no"):
            found = detect.find_value(text, item.value, min_length=5)
        else:
            found = detect.find_value(text, item.value, whole_words=True, min_length=6)
        spans += [
            _Span(start, end, handle=item.handle, preferred=item.is_whole_card)
            for start, end in found
        ]
    return spans


def _clean(text: str, run_id: str, vault: VaultBackend, known: list[_Known], own: str = "") -> str:
    """Replace sensitive parts of text with handles. `own` is the field's own type."""
    spans = _known_spans(text, known)
    spans += [_Span(m.start, m.end, category=m.category, name=m.name) for m in detect.find(text)]
    # The declared card first: a detector can glue a neighbouring digit onto it.
    # Then longest first, so a partial match never leaves the rest of a number behind.
    spans.sort(key=lambda span: (not span.preferred, span.start - span.end))
    for span in reversed(detect.without_overlaps(spans)):
        if own and span.name == own:
            continue
        handle = span.handle or vault.put(run_id, span.category, span.name, text[span.start:span.end])
        text = text[:span.start] + handle + text[span.end:]
    return text


def _walk(obj: Any, clean: Callable[[str], str]) -> Any:
    """Clean every string, key and number outside the fields list."""
    if isinstance(obj, str):
        return clean(obj)
    if isinstance(obj, dict):
        return {_walk(key, clean): _walk(value, clean) for key, value in obj.items()}
    if isinstance(obj, list):
        return [_walk(item, clean) for item in obj]
    if isinstance(obj, (int, float)) and not isinstance(obj, bool):
        cleaned = clean(str(obj))
        return obj if cleaned == str(obj) else cleaned
    return obj


def _amount(params: dict) -> float:
    value = params.get("amount_eur")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    return float(value) if 0 < value < 1e12 else 0.0  # also rejects nan and inf


def ingest(message: dict, vault: VaultBackend, tasks: TaskStore) -> dict:
    """Vault a user request and record its task. Returns a new message.

    Call this only for requests that really come from the user: it replaces the
    run's earlier handles. Capabilities are minted by the caller afterwards.
    """
    run_id = message.get("run_id") if isinstance(message, dict) else None
    if not isinstance(run_id, str) or not run_id:
        raise Denied("schema")
    entries = message.get("fields")
    parsed = [_read_field(entry) for entry in entries] if isinstance(entries, list) else []
    fields = [item for item in parsed if item]
    vault.drop_task(run_id)

    # Sensitive fields first, so that copies of their values elsewhere reuse their handles.
    handles: dict[int, str] = {}
    known: list[_Known] = []
    for index, item in enumerate(fields):
        if item.category != "prefs":
            value = _clean(item.value, run_id, vault, [], own=item.name)
            handles[index] = vault.put(run_id, item.category, item.name, value)
            known.append(_Known(handles[index], item.name, value))

    def clean(text: str) -> str:
        return _clean(text, run_id, vault, known)

    for index, item in enumerate(fields):
        if index not in handles:
            handles[index] = vault.put(run_id, item.category, item.name, clean(item.value))

    result = {
        key: value if key == "run_id" else _walk(value, clean)
        for key, value in message.items()
        if key != "fields"
    }
    if "fields" in message:
        result["fields"] = [
            {"name": item.name, "class": item.category, "value": handles[index]}
            for index, item in enumerate(fields)
        ]
    params = result.get("params")
    params = dict(params) if isinstance(params, dict) else {}
    tasks.put(TaskState(run_id=run_id, params=params, max_amount=_amount(params)))
    return result
