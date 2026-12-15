"""The policy broker with ContextShield in front of every delivery.

Same two rules and same handoff trace as broker.py. On top of them: requests and
responses pass through shield/, and POST /use runs privileged actions for agents.

The broker also answers as "payments" on Flight's network. An unchanged Flight agent posts
its charge there with handles; the same single-use capability applies, and only the broker
reaches the real processor (as "card-processor").
"""

import json
import socket
from http.server import ThreadingHTTPServer

import core as broker
from shield.app import Shield
from shield.audit import AuditSink
from shield.executors.payment import PaymentExecutor
from shield.interfaces import Denied
from shield.interfaces import AGENTS
from shield.policy import Policy
from shield.schemas import EDGES, FIELD_CATEGORY, is_run_id
from shield.seals import REPLY_KEYS

# A model can take a while to answer, and Summary is called inside Flight's own request.
broker.FORWARD_TIMEOUT = 90

shield = Shield(
    {"charge": PaymentExecutor("http://card-processor:8080")},
    AuditSink(broker.TRACE_DIR),
    Policy.load(f"{broker.CONFIG_DIR}/shield.toml"),
)


def encode(body) -> bytes:
    return json.dumps(body).encode()


def parse(raw: bytes):
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):
        return None


def known(value, allowed) -> str:
    """The trace is a place data can leak to: it gets fixed words, not the sender's text."""
    return value if value in allowed else "[omitted]"


INTENTS = frozenset(edge.intent for edge in EDGES.values())
SCOPE_NAMES = frozenset().union(*broker.SCOPES.values())


def handle_send(token: str, raw: bytes) -> tuple[int, bytes, str]:
    message = parse(raw)
    if not isinstance(message, dict):
        return 400, b'{"error": "bad_request"}', ""
    caller = broker.CALLERS.get(token)
    run_id = str(message.get("run_id") or "unknown")
    callee, scope = str(message.get("callee")), str(message.get("scope"))
    # Only the user may name a new task.
    if not is_run_id(run_id) or (caller != "user" and shield.tasks.get(run_id) is None):
        run_id = "unknown"
    msg_id = broker.next_msg_id(run_id)
    fields = message.get("fields") if isinstance(message.get("fields"), list) else []
    line = {
        "run_id": run_id, "msg_id": msg_id, "kind": "request", "caller": caller or "unknown",
        "callee": known(callee, AGENTS), "scope": known(scope, SCOPE_NAMES),
        "intent": known(str(message.get("intent")), INTENTS),
    }

    path = scope_rule = "n/a"
    delivered, reason = None, "unauthenticated"
    if caller:
        path = "allow" if (caller, callee) in broker.PATHS else "deny"
        scope_rule = "allow" if scope in broker.SCOPES.get(callee, ()) else "deny"
        reason = "edge" if path == "deny" else "scope" if scope_rule == "deny" else ""
        if not reason:
            try:
                delivered = shield.send(caller, callee, message)
            except Denied as denied:
                reason = denied.reason
    decision = "deny" if reason else "allow"
    broker.trace({**line, "path": path, "scope_rule": scope_rule, "decision": decision,
                  "field_names": [known(str(f.get("name")), FIELD_CATEGORY)
                                  for f in fields if isinstance(f, dict)],
                  "bytes": len(raw), "shield": reason or "allow"})

    if not caller:
        return 401, b'{"error": "unauthenticated"}', msg_id
    if reason:
        return 403, encode({"error": "denied", "msg_id": msg_id, "path": path,
                            "scope": scope_rule, "reason": reason}), msg_id

    status, body = broker.forward(callee, {**delivered, "msg_id": msg_id, "caller": caller})
    parsed = parse(body)
    try:
        if not isinstance(parsed, dict):
            raise Denied("schema")
        body = encode(shield.reply(caller, delivered["run_id"], parsed, callee))
    except Denied as denied:
        status, body = 502, encode({"error": "denied", "reason": denied.reason})
    # A status code of the callee's choosing would be a channel.
    status = 200 if status == 200 else 502
    broker.trace({**line, "kind": "response", "path": "n/a", "scope_rule": "n/a",
                  "decision": "n/a",
                  "field_names": [known(k, REPLY_KEYS) for k in broker.response_keys(body)],
                  "bytes": len(body), "status": status})
    return status, body, msg_id


def handle_use(token: str, raw: bytes) -> tuple[int, bytes]:
    agent = broker.CALLERS.get(token)
    if not agent:
        return 401, b'{"error": "unauthenticated"}'
    try:
        return 200, encode(shield.use(agent, parse(raw)))
    except Denied as denied:
        return 403, encode({"error": "denied", "reason": denied.reason})


def is_from(agent: str, address: str) -> bool:
    """Network identity: this address is the one that name has on our networks."""
    try:
        return address in socket.gethostbyname_ex(agent)[2]
    except OSError:
        return False


def handle_charge(address: str, raw: bytes) -> tuple[int, bytes]:
    """A charge in the payment service's own format. It carries no token."""
    agent = shield.capabilities_agent("charge")
    if not is_from(agent, address):
        return 401, b'{"error": "unauthenticated"}'
    order = parse(raw)
    if not isinstance(order, dict):
        return 400, b'{"error": "bad_request"}'
    handles = {name: order.get(name) for name in ("card_number", "card_expiry", "full_name")}
    request = {
        "run_id": order.get("run_id"), "action": "charge", "amount_eur": order.get("amount_eur"),
        # Handles are new for every task, so a repeat of this task cannot charge twice.
        "idem_key": f"{order.get('run_id')}-{handles['card_number']}", "handles": handles,
    }
    try:
        return 200, encode(shield.use(agent, request))
    except Denied as denied:
        return 403, encode({"error": "denied", "reason": denied.reason})


def borrowed_token(token: str, address: str) -> bool:
    """An agent's address presenting anyone else's token, such as the user's."""
    owner = next((agent for agent in AGENTS if is_from(agent, address)), None)
    return owner is not None and broker.CALLERS.get(token) != owner


class Handler(broker.Handler):
    def log_message(self, format, *args):
        pass  # request paths are chosen by agents

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        token = self.headers.get("Authorization", "").removeprefix("Bearer ")
        if self.path in ("/send", "/use") and borrowed_token(token, self.client_address[0]):
            self.reply(401, b'{"error": "unauthenticated"}')
        elif self.path == "/send":
            self.reply(*handle_send(token, raw))
        elif self.path == "/use":
            self.reply(*handle_use(token, raw))
        elif self.path == "/charge":
            self.reply(*handle_charge(self.client_address[0], raw))
        else:
            self.reply(404, b'{"error": "not_found"}')


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
