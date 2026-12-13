"""Entitlements from config/shield.toml: role minus consent, default deny."""

from __future__ import annotations

import tomllib
from pathlib import Path

from shield.interfaces import AGENTS, ActionRule

DEFAULT_PATH = Path(__file__).resolve().parent.parent / "config" / "shield.toml"

FIELDS = {
    "identity": ("full_name", "passport_no"),
    "payment": ("card_number", "card_expiry"),
    "prefs": ("seat", "meal", "room_note"),
}


class Policy:
    """Implements PolicyEngine. A config mistake raises here instead of widening access."""

    def __init__(self, config: dict) -> None:
        roles = config.get("agents", {})
        denied = config.get("consent", {}).get("deny", {})
        for agent in (*roles, *denied):
            _require(agent in AGENTS, f"unknown agent {agent!r}")
        self._see = {a: _entries(r.get("see", [])) for a, r in roles.items()}
        self._carry = {a: _entries(r.get("carry", [])) for a, r in roles.items()}
        self._deny = {a: _entries(d) for a, d in denied.items()}
        self._actions = {n: _action(n, r) for n, r in config.get("actions", {}).items()}

    @classmethod
    def load(cls, path: str | Path = DEFAULT_PATH) -> "Policy":
        with open(path, "rb") as file:
            return cls(tomllib.load(file))

    def sees(self, agent: str, category: str, name: str) -> bool:
        return self._allowed(self._see, agent, category, name)

    def carries(self, agent: str, category: str, name: str) -> bool:
        return self._allowed(self._carry, agent, category, name)

    def action(self, name: str) -> ActionRule | None:
        return self._actions.get(name)

    def _allowed(self, grants: dict, agent: str, category: str, name: str) -> bool:
        wanted = {category, f"{category}.{name}"}
        if wanted & self._deny.get(agent, frozenset()):
            return False
        return bool(wanted & grants.get(agent, frozenset()))


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(f"shield policy: {message}")


def _entries(items: list) -> frozenset[str]:
    _require(isinstance(items, list), "entries must be a list")
    for item in items:
        _require(isinstance(item, str), "entries must be strings")
        category, dot, name = item.partition(".")
        known = category in FIELDS and (not dot or name in FIELDS[category])
        _require(known, f"unknown entry {item!r}")
    return frozenset(items)


def _action(name: str, raw: dict) -> ActionRule:
    keys = {"agent", "fields", "max_uses", "ttl_seconds", "amount_param"}
    _require(set(raw) == keys, f"action {name!r} needs exactly {sorted(keys)}")
    _require(raw["agent"] in AGENTS, f"action {name!r} has an unknown agent")
    fields = raw["fields"]
    _entries(fields)
    _require(bool(fields) and all("." in f for f in fields), "action fields are category.field")
    # Only single-use capabilities are implemented.
    _require(raw["max_uses"] == 1, "max_uses must be 1")
    _require(raw["ttl_seconds"] > 0, "ttl_seconds must be positive")
    return ActionRule(
        name=name,
        agent=raw["agent"],
        fields=tuple(fields),
        max_uses=raw["max_uses"],
        ttl_seconds=raw["ttl_seconds"],
        amount_param=raw["amount_param"],
    )
