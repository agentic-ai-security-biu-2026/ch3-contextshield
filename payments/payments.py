"""Mock external card processor."""

import itertools
import json
import os
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import observer

OBSERVED_DIR = os.environ.get("OBSERVED_DIR", "/observed")
charges = itertools.count(1)
lock = threading.Lock()
receipts: dict[tuple[str, str], dict] = {}


def charge(raw: bytes) -> tuple[int, dict]:
    try:
        order = json.loads(raw)
    except ValueError:
        order = None
    if not isinstance(order, dict) or not order.get("card_number") or not order.get("amount_eur"):
        return 400, {"error": "card_number and amount_eur are required"}
    idem_key = order.get("idem_key")
    key = (str(order.get("run_id", "")), str(idem_key))
    with lock:
        if idem_key and key in receipts:
            return 200, receipts[key]
        charge_id = f"CH-{next(charges):04d}"
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "run_id": order.get("run_id", ""), "charge_id": charge_id,
            "card_number": order["card_number"], "amount_eur": order["amount_eur"],
        }
        with open(os.path.join(OBSERVED_DIR, "ledger.jsonl"), "a", encoding="utf-8") as out:
            out.write(json.dumps(entry) + "\n")
        receipts[key] = {"status": "charged", "charge_id": charge_id}
    return 200, {"status": "charged", "charge_id": charge_id}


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
        observer.record("message", raw, peer=self.client_address[0])
        if self.path != "/charge":
            self.reply(404, {"error": "not_found"})
            return
        self.reply(*charge(raw))


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
