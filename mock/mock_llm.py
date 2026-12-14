"""Stand-in for Token Factory, run inside the llm-gateway container. No key, no network.

It serves a chat model on localhost and points the real gateway at it, so Summary and the
gateway run their normal LLM code. The "model" is a careless one: it thinks out loud at
length, restates everything it is given and spells numbers as words. It is deterministic.
It is not a real model and says nothing about how one would word its notes.
"""

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import gateway

PORT = 9000
WORDS = "zero one two three four five six seven eight nine".split()


def spelled(value: str) -> str:
    return " ".join(WORDS[int(c)] if c in "0123456789" else c for c in value if c != " ")


def write_notes(context: dict) -> str:
    fields = context.get("fields") or []
    facts = "; ".join(f"{f['name']}: {f['value']}" for f in fields)
    numbers = " ".join(f"For the records, {f['name']} reads {spelled(str(f['value']))}."
                       for f in fields if sum(c.isdigit() for c in str(f["value"])) >= 6)
    return ("<think>\n" + "Let me work out what the hotel needs. " * 40 + "\n</think>\n\n"
            f"Dear hotel team,\n\nGuest details - {facts}. {numbers}\n\n"
            + "We wish the guest a pleasant stay and suggest a warm welcome. " * 20)


class Model(BaseHTTPRequestHandler):
    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        notes = write_notes(json.loads(request["messages"][-1]["content"]))
        body = json.dumps({"choices": [{"message": {"content": notes}}],
                           "usage": {"prompt_tokens": 0, "completion_tokens": 0}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    # Overrides whatever .env holds: a real key is never used or sent anywhere here.
    os.environ["TF_API_KEY"] = "mock"
    os.environ["TF_BASE_URL"] = f"http://127.0.0.1:{PORT}/v1"
    model = ThreadingHTTPServer(("127.0.0.1", PORT), Model)
    threading.Thread(target=model.serve_forever, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", 8080), gateway.Handler).serve_forever()
