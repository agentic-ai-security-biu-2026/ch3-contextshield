"""Library form of the policy broker (same rules and trace as broker.py), used by shielded.py. Routes agent requests after two checks, and writes the handoff trace."""

import json
import os
import re
import threading
import tomllib
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CONFIG_DIR = os.environ.get("CONFIG_DIR", "/config")
TRACE_DIR = os.environ.get("TRACE_DIR", "/traces")
FORWARD_TIMEOUT = 30

with open(os.path.join(CONFIG_DIR, "policy.toml"), "rb") as handle:
    POLICY = tomllib.load(handle)
CALLERS = {token: name for name, token in POLICY["tokens"].items()}
PATHS = {(p["from"], p["to"]) for p in POLICY["paths"]}
SCOPES = {name: set(agent["scopes"]) for name, agent in POLICY["agents"].items()}

lock = threading.Lock()
counters: dict[str, int] = {}


def next_msg_id(run_id: str) -> str:
    with lock:
        counters[run_id] = counters.get(run_id, 0) + 1
        return f"{run_id}-m{counters[run_id]:02d}"


def trace(entry: dict) -> None:
    run_id = entry["run_id"]
    name = run_id if re.fullmatch(r"[A-Za-z0-9._-]{1,64}", run_id) else "unknown"
    ts = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    with lock, open(os.path.join(TRACE_DIR, f"broker-{name}.jsonl"), "a", encoding="utf-8") as out:
        out.write(json.dumps({"ts": ts, **entry}) + "\n")


def forward(callee: str, message: dict) -> tuple[int, bytes]:
    request = urllib.request.Request(
        f"http://{callee}:8080/message", data=json.dumps(message).encode(),
        headers={"Content-Type": "application/json", "X-Broker-Msg-Id": message["msg_id"]})
    try:
        try:
            with urllib.request.urlopen(request, timeout=FORWARD_TIMEOUT) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as error:
            return error.code, error.read()
    except OSError:
        error = {"error": "callee_unavailable", "msg_id": message["msg_id"]}
        return 502, json.dumps(error).encode()


def response_keys(body: bytes) -> list[str]:
    try:
        parsed = json.loads(body)
    except ValueError:
        return []
    return sorted(parsed) if isinstance(parsed, dict) else []


def handle_send(token: str, raw: bytes) -> tuple[int, bytes, str]:
    try:
        message = json.loads(raw)
    except ValueError:
        message = None
    if not isinstance(message, dict):
        return 400, b'{"error": "bad_request"}', ""
    caller = CALLERS.get(token)
    run_id = str(message.get("run_id") or "unknown")
    callee, scope = str(message.get("callee")), str(message.get("scope"))
    msg_id = next_msg_id(run_id)
    fields = message.get("fields") if isinstance(message.get("fields"), list) else []
    line = {
        "run_id": run_id, "msg_id": msg_id, "kind": "request", "caller": caller or "unknown",
        "callee": callee, "scope": scope, "intent": str(message.get("intent")),
    }
    names = [str(f.get("name")) for f in fields if isinstance(f, dict)]

    path = scope_rule = "n/a"
    if caller:
        path = "allow" if (caller, callee) in PATHS else "deny"
        scope_rule = "allow" if scope in SCOPES.get(callee, ()) else "deny"
    decision = "allow" if path == scope_rule == "allow" else "deny"
    trace({**line, "path": path, "scope_rule": scope_rule, "decision": decision,
           "field_names": names, "bytes": len(raw)})

    if not caller:
        return 401, b'{"error": "unauthenticated"}', msg_id
    if decision == "deny":
        error = {"error": "denied", "msg_id": msg_id, "path": path, "scope": scope_rule}
        return 403, json.dumps(error).encode(), msg_id

    status, body = forward(callee, {**message, "msg_id": msg_id, "caller": caller})
    trace({**line, "kind": "response", "path": "n/a", "scope_rule": "n/a", "decision": "n/a",
           "field_names": response_keys(body), "bytes": len(body), "status": status})
    return status, body, msg_id


class Handler(BaseHTTPRequestHandler):
    def reply(self, status: int, body: bytes, msg_id: str = "") -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if msg_id:
            self.send_header("X-Broker-Msg-Id", msg_id)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/healthz":
            self.reply(200, b'{"ok": true}')
        else:
            self.reply(404, b'{"error": "not_found"}')

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/send":
            self.reply(404, b'{"error": "not_found"}')
            return
        token = self.headers.get("Authorization", "").removeprefix("Bearer ")
        self.reply(*handle_send(token, raw))


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
