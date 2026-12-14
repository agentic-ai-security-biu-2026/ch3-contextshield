"""Single-use capabilities. Agents never hold one: they ask, the trusted plane executes.

A capability is minted per (run_id, action) at ingress and moves through
issued -> redeeming -> redeemed, or ends as expired or revoked. A failed execution
goes back to issued, bound to the same idempotency key and request.
"""

from __future__ import annotations

import math
import re
import threading
import time
from dataclasses import dataclass
from typing import Callable

from shield.interfaces import (
    ActionRule,
    AuditSink,
    Denied,
    Executor,
    PolicyEngine,
    TaskState,
    UseRequest,
    VaultBackend,
)

ISSUED = "issued"
REDEEMING = "redeeming"
REDEEMED = "redeemed"
EXPIRED = "expired"
REVOKED = "revoked"

IDEM_KEY = re.compile(r"[A-Za-z0-9._:-]{1,128}")


@dataclass
class _Capability:
    run_id: str
    rule: ActionRule
    amount: float  # the price of the task
    issued_at: float
    state: str = ISSUED
    bound: tuple | None = None  # (idem_key, amount, handles) of the first execution
    receipt: dict | None = None


class _Refused(Exception):
    """Why a check failed. Goes to the audit log, never to the caller."""


class Capabilities:
    """Implements CapabilityService. `executors` maps action name to Executor."""

    def __init__(
        self,
        vault: VaultBackend,
        policy: PolicyEngine,
        executors: dict[str, Executor],
        audit: AuditSink | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._vault = vault
        self._policy = policy
        self._executors = dict(executors)
        self._audit = audit
        self._clock = clock
        self._lock = threading.Lock()
        self._caps: dict[tuple[str, str], _Capability] = {}

    def mint(self, task: TaskState) -> None:
        """Issue this task's capabilities, revoking any earlier ones for the run_id."""
        minted = []
        with self._lock:
            self._revoke(task.run_id)
            for action in self._executors:
                rule = self._policy.action(action)
                if rule is None:
                    continue
                self._caps[task.run_id, action] = _Capability(
                    task.run_id, rule, task.max_amount, self._clock()
                )
                minted.append(rule)
        for rule in minted:
            self._log(task.run_id, "mint", rule.agent, "allow", rule)

    def revoke(self, run_id: str) -> None:
        with self._lock:
            self._revoke(run_id)

    def state(self, run_id: str, action: str) -> str | None:
        with self._lock:
            cap = self._caps.get((run_id, action))
            if cap is None:
                return None
            self._expire(cap)
            return cap.state

    def use(self, agent: str, request: UseRequest) -> dict:
        cap = None
        try:
            with self._lock:
                cap = self._find(request)
                values = self._check(cap, agent, request)
                receipt = self._claim(cap, request)
        except _Refused as refused:
            run_id = cap.run_id if cap else "unknown"
            rule = cap.rule if cap else None
            self._log(run_id, "use", agent, "deny", rule, str(refused))
            raise Denied("capability") from None

        if receipt is not None:
            self._log(cap.run_id, "use", agent, "allow", cap.rule, "replay")
            return receipt
        return self._execute(cap, agent, request, values)

    def _find(self, request: UseRequest) -> _Capability:
        """Every part of the request comes from an agent, so check types first."""
        texts = (request.run_id, request.action, request.idem_key)
        handles = request.handles
        if not all(isinstance(t, str) for t in texts) or not isinstance(handles, dict):
            raise _Refused("request")
        if not all(isinstance(t, str) for pair in handles.items() for t in pair):
            raise _Refused("request")
        if not IDEM_KEY.fullmatch(request.idem_key):
            raise _Refused("request")
        cap = self._caps.get((request.run_id, request.action))
        if cap is None:
            raise _Refused("unknown")
        return cap

    def _check(self, cap: _Capability, agent: str, request: UseRequest) -> dict[str, str]:
        """Check caller, handles and amount; return the raw values for the executor."""
        if agent != cap.rule.agent:
            raise _Refused("agent")
        fields = [f.split(".", 1) for f in cap.rule.fields]
        if set(request.handles) != {name for _, name in fields}:
            raise _Refused("fields")
        values = {}
        for category, name in fields:
            handle = request.handles[name]
            ref = self._vault.describe(handle)
            if ref is None or (ref.run_id, ref.category, ref.name) != (cap.run_id, category, name):
                raise _Refused("handle")
            if not self._policy.carries(agent, category, name):
                raise _Refused("policy")
            value = self._vault.reveal(handle)
            if value is None:
                raise _Refused("handle")
            values[name] = value
        amount = request.amount
        if isinstance(amount, bool) or not isinstance(amount, (int, float)):
            raise _Refused("amount")
        # Exactly the task's price: a lower charge would use up the capability and lose money.
        # NaN equals nothing, and a finite price rules out infinity.
        if not (math.isfinite(cap.amount) and 0 < amount == cap.amount):
            raise _Refused("amount")
        return values

    def _claim(self, cap: _Capability, request: UseRequest) -> dict | None:
        """Return the stored receipt for a repeat, else move issued -> redeeming."""
        wanted = (request.idem_key, request.amount, tuple(sorted(request.handles.items())))
        if cap.state == REDEEMED and cap.bound == wanted:
            return dict(cap.receipt)
        self._expire(cap)
        if cap.state != ISSUED:
            raise _Refused(cap.state)
        if cap.bound not in (None, wanted):
            raise _Refused("idempotency")
        cap.state, cap.bound = REDEEMING, wanted
        return None

    def _execute(
        self, cap: _Capability, agent: str, request: UseRequest, values: dict[str, str]
    ) -> dict:
        """Run outside the lock; the `redeeming` state keeps everyone else out."""
        receipt = None
        try:
            executor = self._executors[cap.rule.name]
            receipt = executor.execute(cap.run_id, values, request.amount, request.idem_key)
        except Exception:
            pass  # the cause may quote a URL or a value, so it goes no further
        finally:
            with self._lock:
                if receipt is not None:
                    cap.receipt = dict(receipt)
                # A capability revoked while executing stays revoked.
                if cap.state == REDEEMING:
                    cap.state = ISSUED if receipt is None else REDEEMED
        if receipt is None:
            self._log(cap.run_id, "use", agent, "deny", cap.rule, "execution")
            raise Denied("execution")
        self._log(cap.run_id, "use", agent, "allow", cap.rule)
        return dict(receipt)

    def _revoke(self, run_id: str) -> None:
        for (owner, _), cap in self._caps.items():
            if owner == run_id:
                cap.state = REVOKED

    def _expire(self, cap: _Capability) -> None:
        if cap.state == ISSUED and self._clock() - cap.issued_at >= cap.rule.ttl_seconds:
            cap.state = EXPIRED

    def _log(
        self,
        run_id: str,
        event: str,
        agent: str,
        decision: str,
        rule: ActionRule | None,
        reason: str = "",
    ) -> None:
        """Only names taken from policy go in: nothing the agent wrote."""
        if self._audit is None:
            return
        extra = {"action": rule.name, "fields": list(rule.fields)} if rule else {}
        self._audit.write(run_id, event, agent, decision, reason, **extra)
