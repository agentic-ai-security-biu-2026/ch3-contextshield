"""Shared types. See docs/contracts.md. Backends implement these protocols."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Protocol

HANDLE_PREFIX = "h_"
HANDLE_LENGTH = 10  # random lowercase letters after the prefix
AGENTS = ("intake", "flight", "summary", "hotel")


@dataclass(frozen=True)
class FieldRef:
    handle: str
    run_id: str
    category: str  # identity | payment | prefs
    name: str


@dataclass
class TaskState:
    run_id: str
    params: dict[str, Any]
    max_amount: float
    participants: set[str] = field(default_factory=set)
    said: set[str] = field(default_factory=set)  # text the user wrote, after ingress


class TaskStore:
    def __init__(self) -> None:
        self._tasks: dict[str, TaskState] = {}

    def put(self, task: TaskState) -> None:
        self._tasks[task.run_id] = task

    def get(self, run_id: str) -> TaskState | None:
        return self._tasks.get(run_id)


@dataclass(frozen=True)
class ActionRule:
    name: str
    agent: str
    fields: tuple[str, ...]  # "category.field"
    max_uses: int
    ttl_seconds: int
    amount_param: str


@dataclass(frozen=True)
class UseRequest:
    run_id: str
    action: str
    handles: dict[str, str]  # field name -> handle
    amount: float
    idem_key: str


@dataclass(frozen=True)
class Finding:
    ref: FieldRef
    path: str  # JSON path, "$" when found only across strings
    kind: str  # exact | partial | decoded | split


class Denied(Exception):
    """Carries a fixed reason code and nothing else."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class VaultBackend(Protocol):
    def put(self, run_id: str, category: str, name: str, value: str) -> str: ...
    def describe(self, handle: str) -> FieldRef | None: ...
    def reveal(self, handle: str) -> str | None: ...
    def known_values(self) -> Iterable[tuple[FieldRef, str]]: ...
    def drop_task(self, run_id: str) -> None: ...


class PolicyEngine(Protocol):
    def sees(self, agent: str, category: str, name: str) -> bool: ...
    def carries(self, agent: str, category: str, name: str) -> bool: ...
    def action(self, name: str) -> ActionRule | None: ...


class Executor(Protocol):
    def execute(self, run_id: str, values: dict[str, str], amount: float, idem_key: str) -> dict: ...


class CapabilityService(Protocol):
    def mint(self, task: TaskState) -> None: ...
    def use(self, agent: str, request: UseRequest) -> dict: ...  # raises Denied


class FlowScanner(Protocol):
    def find(self, obj: Any) -> list[Finding]: ...
    def redact(
        self,
        obj: Any,
        allowed: Callable[[FieldRef], bool],
        replacement: Callable[[FieldRef], str],
    ) -> tuple[Any, list[Finding]]: ...


class AuditSink(Protocol):
    def write(self, run_id: str, event: str, agent: str, decision: str, reason: str = "", **extra: Any) -> None: ...
