"""LLM gateway: the one place that holds the Token Factory key."""

import json
import os
import re
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TRACE_DIR = os.environ.get("TRACE_DIR", "/traces")


def log_usage(run_id: str, model: str, status: int, body: bytes) -> None:
    """Token counts only, never prompt or completion text."""
    try:
        usage = json.loads(body).get("usage") or {}
    except (ValueError, AttributeError):
        usage = {}
    name = run_id if re.fullmatch(r"[A-Za-z0-9._-]{1,64}", run_id) else "unknown"
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "model": model, "status": status,
        "prompt_tokens": usage.get("prompt_tokens"),
        "completion_tokens": usage.get("completion_tokens"),
    }
    with open(os.path.join(TRACE_DIR, f"llm-{name}.jsonl"), "a", encoding="utf-8") as out:
        out.write(json.dumps(entry) + "\n")


def complete(raw: bytes, run_id: str) -> tuple[int, bytes]:
    key, base = os.environ.get("TF_API_KEY"), os.environ.get("TF_BASE_URL")
    if not key or not base:
        return 503, b'{"error": "llm_not_configured"}'
    request = urllib.request.Request(
        f"{base.rstrip('/')}/chat/completions", data=raw,
        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
    try:
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                status, body = response.status, response.read()
        except urllib.error.HTTPError as error:
            status, body = error.code, error.read()
    except (OSError, ValueError):
        status, body = 502, b'{"error": "upstream_unavailable"}'
    try:
        model = str(json.loads(raw).get("model", ""))
    except (ValueError, AttributeError):
        model = ""
    log_usage(run_id, model, status, body)
    return status, body


class Handler(BaseHTTPRequestHandler):
    def reply(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/healthz":
            self.reply(200, b'{"ok": true}')
        else:
            self.reply(404, b'{"error": "not_found"}')

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/v1/chat/completions":
            self.reply(404, b'{"error": "not_found"}')
            return
        self.reply(*complete(raw, self.headers.get("X-Run-Id", "unknown")))


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
