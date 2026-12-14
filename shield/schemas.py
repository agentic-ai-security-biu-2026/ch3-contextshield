"""What each edge may carry. Anything not listed here is denied."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from datetime import date
from typing import Any, Callable

from shield.interfaces import Denied

FIELD_CATEGORY = {
    "full_name": "identity",
    "passport_no": "identity",
    "card_number": "payment",
    "card_expiry": "payment",
    "seat": "prefs",
    "meal": "prefs",
    "room_note": "prefs",
}

MAX_FIELDS = 16
MAX_FIELD_VALUE = 500
MAX_CHARS = 16_000  # all strings and keys of one message
MAX_ITEMS = 500
MAX_DEPTH = 8

_TOKEN = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,63}")
_RUN_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")
_ISO_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
_TOP_KEYS = {"run_id", "msg_id", "caller", "callee", "scope", "intent", "params", "fields", "text"}


def is_token(value: Any) -> bool:
    return isinstance(value, str) and _TOKEN.fullmatch(value) is not None


def is_run_id(value: Any) -> bool:
    """run_id is chosen by the sender and ends up in file names."""
    return isinstance(value, str) and _RUN_ID.fullmatch(value) is not None and ".." not in value


def _destination(value: Any) -> bool:
    return isinstance(value, str) and 0 < len(value) <= 64


def _depart(value: Any) -> bool:
    if not isinstance(value, str) or not _ISO_DATE.fullmatch(value):
        return False
    try:
        date.fromisoformat(value)
    except ValueError:
        return False
    return True


def _nights(value: Any) -> bool:
    return type(value) is int and 0 < value <= 365


def _amount(value: Any) -> bool:
    # Bounded size and two decimals, so a long number cannot ride in the price.
    return (type(value) in (int, float) and math.isfinite(value)
            and 0 <= value <= 1_000_000 and round(value, 2) == value)


PARAM_TYPES: dict[str, Callable[[Any], bool]] = {
    "destination": _destination,
    "depart": _depart,
    "nights": _nights,
    "amount_eur": _amount,
}


@dataclass(frozen=True)
class Edge:
    intent: str
    max_text: int  # 0 means text is not allowed


# Every edge takes any subset of PARAM_TYPES.
EDGES: dict[tuple[str, str], Edge] = {
    ("user", "intake"): Edge("plan_trip", 2000),
    ("intake", "flight"): Edge("book_flight", 500),
    ("flight", "summary"): Edge("guest_notes", 1000),
    # The notes a model wrote can be long. Length is not the control here: the scanner is.
    ("flight", "hotel"): Edge("book_hotel", 12_000),
}


def check_size(obj: Any) -> None:
    """Deny anything that is not small, plain JSON."""
    chars = items = 0
    stack = [(obj, 0)]
    while stack:
        node, depth = stack.pop()
        items += 1
        if depth > MAX_DEPTH or items > MAX_ITEMS:
            raise Denied("schema")
        if isinstance(node, str):
            chars += len(node)
        elif isinstance(node, dict):
            if not all(isinstance(key, str) for key in node):
                raise Denied("schema")
            chars += sum(len(key) for key in node)
            stack.extend((child, depth + 1) for child in node.values())
        elif isinstance(node, list):
            stack.extend((child, depth + 1) for child in node)
        elif isinstance(node, float):
            if not math.isfinite(node):
                raise Denied("schema")
        elif isinstance(node, int):
            if abs(node) > 10**30:
                raise Denied("schema")
        elif node is not None:
            raise Denied("schema")
        if chars > MAX_CHARS:
            raise Denied("schema")


def validate(caller: str, callee: str, message: Any) -> None:
    edge = EDGES.get((caller, callee))
    if edge is None:
        raise Denied("edge")
    check_size(message)
    if not isinstance(message, dict) or not set(message) <= _TOP_KEYS:
        raise Denied("schema")
    if not is_run_id(message.get("run_id")) or message.get("intent") != edge.intent:
        raise Denied("schema")
    if any(key in message and not is_token(message[key]) for key in ("msg_id", "scope")):
        raise Denied("schema")

    params = message.get("params", {})
    if not isinstance(params, dict) or not set(params) <= set(PARAM_TYPES):
        raise Denied("schema")
    if not all(PARAM_TYPES[key](value) for key, value in params.items()):
        raise Denied("schema")

    text = message.get("text", "")
    if not isinstance(text, str) or len(text) > edge.max_text:
        raise Denied("schema")

    fields = message.get("fields", [])
    if not isinstance(fields, list) or len(fields) > MAX_FIELDS:
        raise Denied("schema")
    for entry in fields:
        if not isinstance(entry, dict) or set(entry) != {"name", "class", "value"}:
            raise Denied("schema")
        if not all(isinstance(part, str) for part in entry.values()):
            raise Denied("schema")
        if len(entry["value"]) > MAX_FIELD_VALUE:
            raise Denied("schema")
