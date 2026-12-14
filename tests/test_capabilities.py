import json
import random
import string
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from shield.capabilities import EXPIRED, ISSUED, REDEEMED, REVOKED, Capabilities
from shield.executors import PaymentError, PaymentExecutor
from shield.interfaces import HANDLE_LENGTH, HANDLE_PREFIX, Denied, FieldRef, TaskState, UseRequest
from shield.policy import Policy

CATEGORY = {"card_number": "payment", "card_expiry": "payment", "full_name": "identity"}


class FakeVault:
    def __init__(self):
        self.records = {}

    def put(self, run_id, category, name, value):
        handle = HANDLE_PREFIX + "".join(random.choices(string.ascii_lowercase, k=HANDLE_LENGTH))
        self.records[handle] = (FieldRef(handle, run_id, category, name), value)
        return handle

    def describe(self, handle):
        return self.records.get(handle, (None, None))[0]

    def reveal(self, handle):
        return self.records.get(handle, (None, None))[1]


class FakeExecutor:
    def __init__(self):
        self.calls = []
        self.failures = 0
        self.started = threading.Event()
        self.release = threading.Event()
        self.release.set()

    def execute(self, run_id, values, amount, idem_key):
        self.calls.append((run_id, values, amount, idem_key))
        self.started.set()
        assert self.release.wait(5)
        if self.failures:
            self.failures -= 1
            raise RuntimeError(f"boom {values['card_number']}")
        return {"status": "charged", "charge_id": f"CH-{len(self.calls):04}"}


class FakeAudit:
    def __init__(self):
        self.lines = []

    def write(self, run_id, event, agent, decision, reason="", **extra):
        line = dict(run_id=run_id, event=event, decision=decision, reason=reason, **extra)
        self.lines.append(line)


class World:
    def __init__(self, executor=None, policy=None):
        self.now = 0.0
        self.vault = FakeVault()
        self.executor = executor or FakeExecutor()
        self.audit = FakeAudit()
        self.service = Capabilities(
            self.vault,
            policy or Policy.load(),
            {"charge": self.executor},
            self.audit,
            clock=lambda: self.now,
        )

    def task(self, run_id="demo", amount=842):
        """What ingress does: vault generated values, then mint."""
        values = {
            "card_number": "4" + "".join(random.choices(string.digits, k=15)),
            "card_expiry": f"{random.randint(1, 12):02}/{random.randint(28, 35)}",
            "full_name": "Test " + "".join(random.choices(string.ascii_uppercase, k=8)),
        }
        handles = {n: self.vault.put(run_id, CATEGORY[n], n, v) for n, v in values.items()}
        self.service.mint(TaskState(run_id, {"amount_eur": amount}, amount))
        return UseRequest(run_id, "charge", handles, amount, f"{run_id}-charge"), values

    def denied(self, request, agent="flight", reason="capability"):
        """The error is a fixed code with no cause attached."""
        with pytest.raises(Denied) as error:
            self.service.use(agent, request)
        assert error.value.args == (reason,)
        assert error.value.__cause__ is None
        assert error.value.__suppress_context__ or error.value.__context__ is None


@pytest.fixture
def world():
    return World()


def test_charge_returns_receipt_and_nothing_else(world):
    request, values = world.task()
    assert world.service.use("flight", request) == {"status": "charged", "charge_id": "CH-0001"}
    assert world.executor.calls == [("demo", values, 842, "demo-charge")]
    assert world.service.state("demo", "charge") == REDEEMED


@pytest.mark.parametrize("agent", ["intake", "summary", "hotel", "user", "mallory"])
def test_wrong_agent(world, agent):
    request, _ = world.task()
    world.denied(request, agent)
    assert world.executor.calls == []
    assert world.service.state("demo", "charge") == ISSUED


def test_wrong_run(world):
    first, _ = world.task("a")
    second, _ = world.task("b")
    world.denied(replace(first, run_id="b"))  # a's handles on b's capability
    world.denied(replace(second, handles=first.handles))
    world.denied(replace(first, run_id="nope"))
    world.denied(replace(first, action="refund"))
    assert world.executor.calls == []


def test_swapped_forged_missing_or_extra_handle(world):
    request, _ = world.task()
    h = request.handles
    for handles in [
        {**h, "card_number": h["card_expiry"], "card_expiry": h["card_number"]},
        {**h, "full_name": h["card_number"]},
        {**h, "card_number": "h_aaaaaaaaaa"},
        {**h, "card_number": "4111111111111111"},
        {k: v for k, v in h.items() if k != "full_name"},
        {**h, "passport_no": h["full_name"]},
        {},
    ]:
        world.denied(replace(request, handles=handles))
    assert world.executor.calls == []


def test_handle_vaulted_under_another_category(world):
    request, _ = world.task()
    fake = world.vault.put("demo", "prefs", "card_number", "4111111111111111")
    world.denied(replace(request, handles={**request.handles, "card_number": fake}))


@pytest.mark.parametrize(
    "amount", [842.01, 10**400, 0, -1, float("nan"), float("inf"), True, "842", None]
)
def test_bad_amount(world, amount):
    request, _ = world.task()
    world.denied(replace(request, amount=amount))
    assert world.executor.calls == []


def test_lower_amount_is_refused_and_does_not_use_up_the_capability(world):
    request, _ = world.task()
    with pytest.raises(Denied):
        world.service.use("flight", replace(request, amount=800.5))
    assert world.service.use("flight", request)["status"] == "charged"


@pytest.mark.parametrize(
    "change",
    [
        {"run_id": ["demo"]},
        {"action": {}},
        {"idem_key": 7},
        {"idem_key": ""},
        {"idem_key": "x" * 129},
        {"idem_key": "a\r\nb"},
        {"handles": ["h_aaaaaaaaaa"]},
        {"handles": {"card_number": ["h_aaaaaaaaaa"]}},
    ],
)
def test_malformed_request_is_denied_not_crashed(world, change):
    request, _ = world.task()
    world.denied(replace(request, **change))


def test_expired(world):
    request, _ = world.task()
    world.now = 300
    world.denied(request)
    assert world.service.state("demo", "charge") == EXPIRED
    assert world.executor.calls == []


def test_replay(world):
    request, _ = world.task()
    world.service.use("flight", request)
    world.denied(replace(request, idem_key="another-key"))
    world.denied(replace(request, amount=1))  # same key, different request
    world.denied(request, "hotel")  # a receipt is for the bound agent only
    assert len(world.executor.calls) == 1


def test_retry_with_same_idempotency_key(world):
    request, _ = world.task()
    first = world.service.use("flight", request)
    original = dict(first)
    first["charge_id"] = "tampered"
    world.now = 10_000  # a late retry still gets its receipt, without a charge
    assert world.service.use("flight", request) == original
    assert len(world.executor.calls) == 1


def test_two_parallel_redeems_charge_once(world):
    request, _ = world.task()
    world.executor.release.clear()
    with ThreadPoolExecutor(1) as pool:
        first = pool.submit(world.service.use, "flight", request)
        assert world.executor.started.wait(5)
        world.denied(request)  # same key while redeeming
        world.denied(replace(request, idem_key="other"))
        world.executor.release.set()
        assert first.result(5)["status"] == "charged"
    assert len(world.executor.calls) == 1


def test_many_parallel_redeems_charge_once(world):
    request, _ = world.task()
    barrier = threading.Barrier(16)

    def attempt(i):
        barrier.wait(5)
        try:
            return world.service.use("flight", replace(request, idem_key=f"k{i}"))
        except Denied:
            return None

    with ThreadPoolExecutor(16) as pool:
        results = list(pool.map(attempt, range(16)))
    assert len([r for r in results if r]) == 1
    assert len(world.executor.calls) == 1


def test_executor_failure_then_retry(world):
    request, values = world.task()
    world.executor.failures = 1
    world.denied(request, reason="execution")
    assert world.service.state("demo", "charge") == ISSUED
    world.denied(replace(request, idem_key="other"))  # released for the same key only
    world.denied(replace(request, amount=1))
    assert world.service.use("flight", request)["status"] == "charged"
    assert len(world.executor.calls) == 2
    assert values["card_number"] not in json.dumps(world.audit.lines)


def test_failed_capability_still_expires(world):
    request, _ = world.task()
    world.executor.failures = 1
    world.denied(request, reason="execution")
    world.now = 300
    world.denied(request)


def test_new_request_replaces_the_capability(world):
    old, _ = world.task(amount=2000)
    new, _ = world.task(amount=100)
    world.denied(old)
    world.denied(replace(new, amount=2000))
    assert world.service.use("flight", new)["status"] == "charged"


def test_revoke(world):
    request, _ = world.task()
    world.service.revoke("demo")
    world.denied(request)
    assert world.service.state("demo", "charge") == REVOKED


def test_revoke_during_a_failing_charge_is_not_released(world):
    request, _ = world.task()
    world.executor.failures = 1
    world.executor.release.clear()
    with ThreadPoolExecutor(1) as pool:
        first = pool.submit(world.service.use, "flight", request)
        assert world.executor.started.wait(5)
        world.service.revoke("demo")
        world.executor.release.set()
        with pytest.raises(Denied):
            first.result(5)
    assert world.service.state("demo", "charge") == REVOKED


def test_consent_blocks_the_charge():
    charge = {
        "agent": "flight",
        "fields": ["payment.card_number", "payment.card_expiry", "identity.full_name"],
        "max_uses": 1,
        "ttl_seconds": 300,
        "amount_param": "amount_eur",
    }
    policy = Policy(
        {
            "agents": {"flight": {"carry": ["identity", "payment"]}},
            "consent": {"deny": {"flight": ["payment"]}},
            "actions": {"charge": charge},
        }
    )
    world = World(policy=policy)
    request, _ = world.task()
    world.denied(request)


def test_audit_has_policy_names_only(world):
    request, values = world.task()
    world.denied(replace(request, run_id="../../etc", action=values["full_name"]))
    world.denied(replace(request, amount=9999))
    world.service.use("flight", request)
    text = json.dumps(world.audit.lines)
    assert not any(v in text for v in [*values.values(), "../", request.idem_key])
    assert [(x["event"], x["decision"], x["reason"]) for x in world.audit.lines] == [
        ("mint", "allow", ""),
        ("use", "deny", "unknown"),
        ("use", "deny", "amount"),
        ("use", "allow", ""),
    ]
    assert world.audit.lines[1]["run_id"] == "unknown"


# The real executor against a fake payment service on localhost.


class FakePayments:
    def __init__(self):
        self.bodies, self.replies = [], []
        payments = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                payments.bodies.append((self.path, body))
                ok = (200, {"status": "charged", "charge_id": "CH-0001"})
                status, reply = payments.replies.pop(0) if payments.replies else ok
                self.send_response(status)
                if status in (302, 307):
                    self.send_header("Location", "/elsewhere")
                self.end_headers()
                data = reply if isinstance(reply, bytes) else json.dumps(reply).encode()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


@pytest.fixture
def payments():
    fake = FakePayments()
    yield fake
    fake.server.shutdown()
    fake.server.server_close()


def test_payment_call_matches_the_contract(payments, monkeypatch):
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")  # must be ignored
    world = World(PaymentExecutor(payments.url))
    request, values = world.task()
    assert world.service.use("flight", request) == {"status": "charged", "charge_id": "CH-0001"}
    assert payments.bodies == [("/charge", {"run_id": "demo", "amount_eur": 842, "idem_key": request.idem_key, **values})]


@pytest.mark.parametrize(
    "reply",
    [
        (500, {"error": "no"}),
        (200, {"status": "declined"}),
        (200, b"not json"),
        (200, ["charged"]),
        (302, {}),
        (307, {}),
    ],
)
def test_payment_failure_then_retry(payments, reply):
    world = World(PaymentExecutor(payments.url))
    request, _ = world.task()
    payments.replies.append(reply)
    world.denied(request, reason="execution")
    assert world.service.use("flight", request)["status"] == "charged"
    assert [path for path, _ in payments.bodies] == ["/charge", "/charge"]


def test_payment_service_down():
    with pytest.raises(PaymentError):
        PaymentExecutor("http://127.0.0.1:1", timeout=1).execute(
            "demo", dict.fromkeys(CATEGORY, "x"), 1, "k"
        )


@pytest.mark.parametrize(
    "leak",
    [
        lambda v: v["card_number"],
        lambda v: "CH-" + v["card_number"][3:11],
        lambda v: v["full_name"].replace(" ", "_"),
        lambda v: {"nested": v["card_number"]},
    ],
)
def test_payment_reply_cannot_carry_a_value_back(payments, leak):
    world = World(PaymentExecutor(payments.url))
    request, values = world.task()
    reply = {"status": "charged", "charge_id": leak(values), "echo": values}
    payments.replies.append((200, reply))
    assert world.service.use("flight", request) == {"status": "charged", "charge_id": "withheld"}
