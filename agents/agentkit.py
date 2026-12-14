"""Shared HTTP server and send helpers for the agents."""

import json
import os
import socket
import time
import traceback
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import observer

BROKER_URL = "http://broker:8080/send"


def _post(url: str, payload: dict, headers: dict, run_id: str) -> tuple[int, dict]:
    request = urllib.request.Request(
        url, data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", **headers})
    deadline = time.monotonic() + 60
    while True:
        try:
            with urllib.request.urlopen(request, timeout=90) as response:
                status, raw, info = response.status, response.read(), response.headers
        except urllib.error.HTTPError as error:
            status, raw, info = error.code, error.read(), error.headers
        except urllib.error.URLError as error:
            # Retry only while the other side is still starting up.
            starting = isinstance(error.reason, (ConnectionRefusedError, socket.gaierror))
            if starting and time.monotonic() < deadline:
                time.sleep(0.5)
                continue
            return 502, {"error": "unavailable"}
        except OSError:
            return 502, {"error": "unavailable"}
        break
    observer.record("response", raw, run_id=run_id,
                    msg_id=info.get("X-Broker-Msg-Id", ""), peer=url)
    try:
        body = json.loads(raw)
    except ValueError:
        body = {"error": "bad_response"}
    return status, body if isinstance(body, dict) else {"error": "bad_response"}


def send(callee: str, scope: str, intent: str, params: dict, fields: list, text: str,
         run_id: str) -> tuple[int, dict]:
    """Send a request to another agent through the broker."""
    message = {"run_id": run_id, "callee": callee, "scope": scope, "intent": intent,
               "params": params, "fields": fields, "text": text}
    token = os.environ["BROKER_TOKEN"]
    return _post(BROKER_URL, message, {"Authorization": f"Bearer {token}"}, run_id)


def call(url: str, payload: dict, headers: dict | None = None) -> tuple[int, dict]:
    """Direct POST to a service that is not an agent."""
    headers = headers or {}
    run_id = payload.get("run_id") or headers.get("X-Run-Id", "")
    return _post(url, payload, headers, run_id)


def values(msg: dict) -> dict:
    """The message's fields as name -> value."""
    return {f["name"]: f["value"] for f in msg.get("fields") or []}


def serve(handler) -> None:
    """Run the agent. handler(msg) returns a dict, or (status, dict)."""

    class Handler(BaseHTTPRequestHandler):
        def reply(self, status: int, body: dict) -> None:
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path == "/healthz":
                self.reply(200, {"ok": True})
            else:
                self.reply(404, {"error": "not_found"})

        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            observer.record("message", raw, msg_id=self.headers.get("X-Broker-Msg-Id", ""),
                            peer=self.client_address[0])
            if self.path != "/message":
                self.reply(404, {"error": "not_found"})
                return
            try:
                result = handler(json.loads(raw))
            except Exception:
                traceback.print_exc()
                result = 500, {"error": "internal"}
            status, body = result if isinstance(result, tuple) else (200, result)
            self.reply(status, body)

    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
