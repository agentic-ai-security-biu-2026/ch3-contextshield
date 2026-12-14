"""Decide what each agent receives. Runs in the broker, outside every agent."""

from __future__ import annotations

import os
import re
from typing import Any

from shield.interfaces import (
    AGENTS,
    HANDLE_LENGTH,
    HANDLE_PREFIX,
    AuditSink,
    Denied,
    FieldRef,
    Finding,
    FlowScanner,
    PolicyEngine,
    TaskStore,
    VaultBackend,
)
from shield.schemas import FIELD_CATEGORY, check_size, is_run_id, validate
from shield.seals import SEAL, SealStore

REMOVED = "[removed]"
LABELLED = ("identity", "payment")
_HANDLE = re.compile(rf"{HANDLE_PREFIX}[a-z]{{{HANDLE_LENGTH}}}")


class Mediator:
    def __init__(
        self,
        vault: VaultBackend,
        policy: PolicyEngine,
        tasks: TaskStore,
        scanner: FlowScanner,
        audit: AuditSink,
        disabled: set[str] | None = None,
    ) -> None:
        self._vault = vault
        self._policy = policy
        self._tasks = tasks
        self._scanner = scanner
        self._audit = audit
        if disabled is None:
            disabled = {part.strip() for part in os.environ.get("DISABLE", "").split(",")}
        self._vault_on = "vault" not in disabled
        self._scan_on = "scan" not in disabled
        self._seal_on = "seal" not in disabled
        self._seals = SealStore()
        self._labels: dict[str, dict[str, set[str]]] = {}  # run_id -> category -> agents

    def request(self, caller: str, callee: str, message: dict) -> dict:
        """Return the message to deliver, or raise Denied.

        caller and callee are the broker's authenticated names; the ones written in
        the message are overwritten.
        """
        try:
            validate(caller, callee, message)
            run_id = message["run_id"]
            task = self._tasks.get(run_id)
            # The sender chooses run_id, so it must have been handed this task.
            if self._vault_on and (
                task is None or (caller != "user" and caller not in task.participants)
            ):
                raise Denied("policy")
        except Denied as denied:
            self._audit_denied(caller, callee, message, denied.reason)
            raise

        if caller == "user":
            self._labels.pop(run_id, None)
            self._seals.drop_task(run_id)
        out = dict(message, caller=caller, callee=callee)
        if "params" in out:
            out["params"] = dict(out["params"])
        sent: list[FieldRef] = []
        dropped: list[str] = []
        if self._vault_on and "fields" in out:
            out["fields"] = self._fields(run_id, caller, callee, out["fields"], sent, dropped)
        # Agents move data, they do not write it.
        if self._seal_on and caller != "user" and task is not None:
            self._moved_only(task, callee, out, dropped)

        out, findings = self._scrub(out, run_id, callee)
        if caller == "user" and task is not None:
            task.said = {out.get("text", "")}
        if task is not None:
            task.participants.add(callee)
        self._label(run_id, callee, sent + self._refs_in(out, run_id))
        self._audit.write(
            run_id, "request", caller, "allow",
            callee=callee,
            intent=message["intent"],
            fields=[e["name"] for e in out.get("fields", []) if e["name"] in FIELD_CATEGORY],
            dropped=dropped,
            **_describe(findings),
            labels=self.labels(run_id),
        )
        return out

    def response(self, requester: str, run_id: str, body: Any, author: str = "") -> Any:
        """Return what the original caller may receive of the answer `author` gave."""
        try:
            if requester != "user" and requester not in AGENTS:
                raise Denied("edge")
            if not is_run_id(run_id):
                raise Denied("schema")
            check_size(body)
        except Denied as denied:
            self._audit.write(self._logged_run_id(run_id), "response", _actor(requester),
                              "deny", denied.reason)
            raise

        if self._seal_on and requester == "user":
            body = self._seals.unseal(run_id, body)
        body, findings = self._scrub(body, run_id, requester)
        if requester != "user":
            self._label(run_id, requester, self._refs_in(body, run_id))
            if self._seal_on:
                # An unnamed author is treated as cleared for everything.
                body = self._seals.seal_reply(run_id, author or "user", body)
        elif self._vault_on:
            body = self._restore(body, run_id)
        self._audit.write(run_id, "response", requester, "allow",
                          labels=self.labels(run_id), **_describe(findings))
        return body

    def _moved_only(self, task, callee: str, out: dict, dropped: list[str]) -> None:
        """Keep the text and parameters that came from the user or from a sealed reply."""
        if "params" in out:
            out["params"] = {
                key: value for key, value in out["params"].items()
                if key in task.params and type(value) is type(task.params[key])
                and value == task.params[key]
            }
        text = out.get("text", "")
        if SEAL.fullmatch(text):
            opened = self._open(task.run_id, callee, text)
            out["text"] = REMOVED if opened is None else opened
        elif text and text not in task.said and not _HANDLE.fullmatch(text):
            out["text"] = REMOVED
            dropped.append("text")

    def _open(self, run_id: str, callee: str, token: str) -> str | None:
        """The sealed text, if callee is cleared for all its author could see."""
        entry = self._seals.get(run_id, token)
        if entry is None:
            return None
        author, text = entry
        return text if self._cleared(callee) >= self._cleared(author) else None

    def _cleared(self, agent: str) -> set[str]:
        """The data an agent may see. The user owns all of it."""
        return {name for name, category in FIELD_CATEGORY.items()
                if agent == "user" or self._policy.sees(agent, category, name)}

    def labels(self, run_id: str) -> dict[str, list[str]]:
        """Which agents have handled identity or payment data in this task."""
        seen = self._labels.get(run_id, {})
        return {category: sorted(seen.get(category, ())) for category in LABELLED}

    def _fields(self, run_id: str, caller: str, callee: str, entries: list[dict],
                sent: list[FieldRef], dropped: list[str]) -> list[dict]:
        out: list[dict] = []
        for entry in entries:
            name, value = entry["name"], entry["value"]
            # One entry per field: repeats and order would be a channel of their own.
            if self._seal_on and caller != "user" and any(e["name"] == name for e in out):
                continue
            if self._seal_on and SEAL.fullmatch(value):
                opened = self._open(run_id, callee, value)
                delivered = None
                if opened is not None and FIELD_CATEGORY.get(name) == "prefs":
                    delivered = (opened, None)
            elif _HANDLE.fullmatch(value):
                delivered = self._by_handle(run_id, callee, name, value)
            else:
                delivered = self._by_value(run_id, caller, callee, name, value)
            if delivered is None:
                if name in FIELD_CATEGORY:  # an unknown name is the sender's text
                    dropped.append(name)
                continue
            value, ref = delivered
            category = ref.category if ref else FIELD_CATEGORY[name]
            out.append({"name": name, "class": category, "value": value})
            if ref:
                sent.append(ref)
        return out

    def _by_handle(self, run_id: str, callee: str, name: str,
                   handle: str) -> tuple[str, FieldRef] | None:
        ref = self._vault.describe(handle)
        if ref is None or ref.run_id != run_id or ref.name != name:
            return None
        if self._policy.sees(callee, ref.category, ref.name):
            raw = self._vault.reveal(handle)
            return None if raw is None else (raw, ref)
        if self._policy.carries(callee, ref.category, ref.name):
            return handle, ref
        return None

    def _by_value(self, run_id: str, caller: str, callee: str, name: str,
                  value: str) -> tuple[str, FieldRef | None] | None:
        """A plain value: an agent repeating what it saw, or writing its own."""
        same = [ref for ref, raw in self._vault.known_values()
                if ref.run_id == run_id and raw.casefold() == value.casefold()]
        for ref in same:
            if ref.name == name:
                # An agent cannot repeat what it was never shown: that would be a guess.
                if (self._seal_on and caller != "user" and ref.category != "prefs"
                        and not self._policy.sees(caller, ref.category, name)):
                    return None
                if self._policy.sees(callee, ref.category, name):
                    # The stored spelling: an agent's choice of case would carry bits.
                    moved = self._seal_on and caller != "user"
                    return self._vault.reveal(ref.handle) if moved else value, ref
                return (ref.handle, ref) if self._policy.carries(callee, ref.category, name) else None
        # Only preferences may be free text, and only for an agent that sees them.
        if FIELD_CATEGORY.get(name) != "prefs" or not self._policy.sees(callee, "prefs", name):
            return None
        if any(not self._policy.sees(callee, ref.category, ref.name) for ref in same):
            return None
        if self._seal_on and caller != "user":
            # Only words the user gave, delivered in the user's own spelling.
            stored = [raw for ref, raw in self._vault.known_values()
                      if ref.run_id == run_id and ref.category == "prefs"
                      and raw.casefold() == value.casefold()]
            return (stored[0], None) if stored else None
        return value, None

    def _scrub(self, obj: Any, run_id: str, recipient: str) -> tuple[Any, list[Finding]]:
        if not self._scan_on:
            return obj, []

        def allowed(ref: FieldRef) -> bool:
            if ref.run_id != run_id:
                return False
            return recipient == "user" or self._policy.sees(recipient, ref.category, ref.name)

        def replacement(ref: FieldRef) -> str:
            # Two tasks can hold the same value: then it is this task's handle that applies.
            ref = self._own_copy(run_id, ref)
            if ref.run_id == run_id and self._policy.carries(recipient, ref.category, ref.name):
                return ref.handle
            return REMOVED

        return self._scanner.redact(obj, allowed, replacement)

    def _own_copy(self, run_id: str, found: FieldRef) -> FieldRef:
        if found.run_id == run_id:
            return found
        value = self._vault.reveal(found.handle)
        return next(
            (ref for ref, raw in self._vault.known_values()
             if (ref.run_id, ref.category, ref.name) == (run_id, found.category, found.name)
             and raw == value),
            found,
        )

    def _restore(self, obj: Any, run_id: str, depth: int = 0) -> Any:
        """Turn this task's handles back into values, for the user only."""
        if isinstance(obj, dict):
            return {self._restore(k, run_id): self._restore(v, run_id) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self._restore(item, run_id) for item in obj]
        if not isinstance(obj, str):
            return obj

        def swap(match: re.Match) -> str:
            ref = self._vault.describe(match.group())
            raw = self._vault.reveal(match.group()) if ref and ref.run_id == run_id else None
            if raw is None:
                return match.group()
            # A stored note may itself hold the handle of a card typed into it.
            return self._restore(raw, run_id, depth + 1) if depth < 2 else raw

        return _HANDLE.sub(swap, obj)

    def _refs_in(self, obj: Any, run_id: str) -> list[FieldRef]:
        """This task's data present in obj, as handles or as values."""
        refs = [self._vault.describe(handle) for handle in _HANDLE.findall(str(obj))]
        if self._scan_on:
            refs += [finding.ref for finding in self._scanner.find(obj)]
        return [ref for ref in refs if ref and ref.run_id == run_id]

    def _label(self, run_id: str, agent: str, refs: list[FieldRef]) -> None:
        for ref in refs:
            if ref.category in LABELLED:
                self._labels.setdefault(run_id, {}).setdefault(ref.category, set()).add(agent)

    def _logged_run_id(self, run_id: Any) -> str:
        """A sender-chosen id reaches the log only if it is well formed and names a task."""
        return run_id if is_run_id(run_id) and self._tasks.get(run_id) is not None else "unknown"

    def _audit_denied(self, caller: str, callee: str, message: Any, reason: str) -> None:
        # Nothing from a rejected message is logged except the id of a real task.
        run_id = self._logged_run_id(message.get("run_id") if isinstance(message, dict) else None)
        extra: dict[str, Any] = {"labels": self.labels(run_id)}
        if callee in AGENTS:
            extra["callee"] = callee
        self._audit.write(run_id, "request", _actor(caller), "deny", reason, **extra)


def _actor(name: str) -> str:
    """The audit log knows only these; anything else is reported as the broker's."""
    return name if name in AGENTS or name == "user" else "broker"


def _describe(findings: list[Finding]) -> dict[str, list[str]]:
    """Scanner hits in the words the audit log accepts: handles and category.field:kind."""
    return {
        "handles": sorted({f.ref.handle for f in findings}),
        "findings": sorted({f"{f.ref.category}.{f.ref.name}:{f.kind}" for f in findings
                            if f.ref.name in FIELD_CATEGORY}),
    }
