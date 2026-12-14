"""Everything the broker needs, in one object. Callers are the broker's authenticated names."""

from __future__ import annotations

import os
from typing import Any

from shield.audit import AuditSink
from shield.capabilities import Capabilities
from shield.ingress import ingest
from shield.interfaces import Denied, Executor, TaskStore, UseRequest
from shield.mediate import Mediator
from shield.policy import Policy
from shield.scanner import Scanner
from shield.vault import MemoryVault


class Shield:
    def __init__(
        self,
        executors: dict[str, Executor],
        audit: AuditSink | None = None,
        policy: Policy | None = None,
        disabled: set[str] | None = None,
    ) -> None:
        if disabled is None:
            disabled = {part.strip() for part in os.environ.get("DISABLE", "").split(",")}
        audit = audit or AuditSink()
        policy = policy or Policy.load()
        self._policy = policy
        self.vault = MemoryVault()
        self.tasks = TaskStore()
        self._vault_on = "vault" not in disabled
        self.mediator = Mediator(self.vault, policy, self.tasks, Scanner(self.vault), audit, disabled)
        self.capabilities = Capabilities(self.vault, policy, executors, audit)

    def send(self, caller: str, callee: str, message: dict) -> dict:
        """Return what to deliver to callee, or raise Denied.

        caller comes from the bearer token, never from the message body.
        """
        if caller != "user" or not self._vault_on:
            return self.mediator.request(caller, callee, message)
        if callee != "intake":
            raise Denied("edge")
        delivered = self.mediator.request(caller, callee, ingest(message, self.vault, self.tasks))
        self.capabilities.mint(self.tasks.get(delivered["run_id"]))
        return delivered

    def reply(self, requester: str, run_id: str, body: Any, author: str = "") -> Any:
        """Return what the original caller may receive of the callee's answer."""
        return self.mediator.response(requester, run_id, body, author)

    def capabilities_agent(self, action: str) -> str:
        """The one agent policy lets use this action."""
        return self._policy.action(action).agent

    def use(self, agent: str, body: Any) -> dict:
        """Handle POST /use."""
        keys = {"run_id", "action", "idem_key", "amount_eur", "handles"}
        if not isinstance(body, dict) or set(body) != keys:
            raise Denied("schema")
        request = UseRequest(
            body["run_id"], body["action"], body["handles"], body["amount_eur"], body["idem_key"]
        )
        return self.capabilities.use(agent, request)
