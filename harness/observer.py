"""Keeps a copy of everything a process receives over the network."""

import json
import os
import threading
from datetime import datetime, timezone

_lock = threading.Lock()


def record(source: str, payload: bytes, *, run_id: str = "", msg_id: str = "", peer: str = "") -> None:
    text = payload.decode("utf-8", "replace")
    try:
        body = json.loads(text)
    except (ValueError, RecursionError):
        body = text
    if isinstance(body, dict):
        run_id = run_id or str(body.get("run_id") or "")
        msg_id = msg_id or str(body.get("msg_id") or "")
    agent = os.environ["AGENT"]
    line = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "run_id": run_id,
        "agent": agent,
        "source": source,
        "msg_id": msg_id,
        "peer": peer,
        "payload": body,
    }
    path = os.path.join(os.environ.get("OBSERVED_DIR", "/observed"), f"{agent}.jsonl")
    with _lock, open(path, "a", encoding="utf-8") as out:
        out.write(json.dumps(line) + "\n")
