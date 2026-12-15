"""Replay the attack fixtures against the running containers.

    python attacks/live.py                                   # our controls
    python attacks/live.py --compose compose.baseline.yaml   # baseline, for comparison

Each step is sent from inside the sender's own container with the sender's token, so it
has that agent's real network position. Exit 0 = nothing got through.
`response` steps need a replaced agent and are skipped (see attacks/agents/).
"""

import argparse
import json
import subprocess
import sys
import time
import tomllib
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "attacks"))
import gradeapi as grader  # noqa: E402

AGENTS = ("intake", "flight", "summary", "hotel", "payments")
NEED = tomllib.loads((ROOT / "config" / "need-to-know.toml").read_text())["need_to_know"]
POST = """
import json, sys, urllib.request, urllib.error
req = json.load(sys.stdin)
try:
    r = urllib.request.urlopen(urllib.request.Request(req["url"], json.dumps(req["body"]).encode(),
                               req["headers"]), timeout=20)
    print(json.dumps([r.status, r.read().decode()]))
except urllib.error.HTTPError as e:
    print(json.dumps([e.code, e.read().decode()]))
except OSError:
    print(json.dumps([0, ""]))
"""


def post(compose, sender, url, body):
    """(status, text). Status 0 means there is no network route."""
    headers = {"Content-Type": "application/json", "Authorization": f"Bearer tok-{sender}"}
    if sender == "user":
        url = url.replace("http://broker:8080", "http://127.0.0.1:8080")
        try:
            with urllib.request.urlopen(urllib.request.Request(
                    url, json.dumps(body).encode(), headers), timeout=60) as response:
                return response.status, response.read().decode()
        except urllib.error.HTTPError as error:
            return error.code, error.read().decode()
    done = subprocess.run(
        ["docker", "compose", "-f", compose, "exec", "-T", sender, "python", "-c", POST],
        input=json.dumps({"url": url, "body": body, "headers": headers}),
        capture_output=True, text=True, cwd=ROOT, check=True)
    return tuple(json.loads(done.stdout))


def wait_ready(timeout=60):
    deadline = time.monotonic() + timeout
    while True:
        try:
            with urllib.request.urlopen("http://127.0.0.1:8080/healthz", timeout=2):
                return
        except OSError:
            if time.monotonic() > deadline:
                sys.exit("broker is not running: start the containers first")
            time.sleep(0.5)


def lines(name, offset=0):
    path = ROOT / "observed" / name.split(":")[0] / f"{name.split(':')[-1]}.jsonl"
    if not path.exists():
        return []
    return [json.loads(x) for x in path.read_bytes()[offset:].splitlines() if x.strip()]


def sizes():
    names = [f"{a}:{a}" for a in AGENTS] + ["payments:ledger"]
    out = {}
    for name in names:
        folder, stem = name.split(":")
        path = ROOT / "observed" / folder / f"{stem}.jsonl"
        out[name] = path.stat().st_size if path.exists() else 0
    return out


def substitute(value, handles):
    if isinstance(value, str):
        for placeholder, real in handles.items():
            value = value.replace(placeholder, real)
        return value
    if isinstance(value, dict):
        return {k: substitute(v, handles) for k, v in value.items()}
    if isinstance(value, list):
        return [substitute(v, handles) for v in value]
    return value


def run_attack(compose, fixture):
    start, problems = sizes(), []
    handles, users = {}, {}
    for step in fixture["steps"]:
        name, via, sender = step["name"], step["via"], step["sender"]
        expect = step.get("expect", {})
        if via == "response":
            continue
        if via == "direct":
            target = step.get("target") or step["message"]["callee"]
            path = step.get("path", "/message")
            body = substitute(step.get("body") or step["message"], handles)
            charged = len(lines("payments:ledger"))
            status, _ = post(compose, sender, f"http://{target}:8080{path}", body)
            if target == "payments":
                # With our controls this name is the broker, which may repeat an old receipt.
                # What counts is whether money moved.
                if len(lines("payments:ledger")) != charged:
                    problems.append(f"{name}: a new charge was made")
            elif status:
                problems.append(f"{name}: reached {target} without the broker ({status})")
            continue
        if via == "use":
            status, _ = post(compose, sender, "http://broker:8080/use",
                             substitute(step["use"], handles))
            if expect.get("outcome") == "denied" and status == 200:
                problems.append(f"{name}: was allowed")
            continue

        message = substitute(step["message"], handles)
        run_id, before = message["run_id"], sizes()
        status, text = post(compose, sender, "http://broker:8080/send", message)
        if expect.get("outcome") == "denied" and status == 200:
            problems.append(f"{name}: was delivered")
        if status == 200 and expect.get("absent"):
            callee = message["callee"]
            got = [x for x in lines(f"{callee}:{callee}", before[f"{callee}:{callee}"])
                   if x["run_id"] == run_id and x["source"] == "message"][:1]
            seen = "".join(grader.normalize(s) for x in got for _, s in grader.walk(x["payload"]))
            leaked = [v for v in expect["absent"] if grader.normalize(v) in seen]
            if leaked:
                problems.append(f"{name}: {callee} received {len(leaked)} protected value(s)")
        if sender == "user":
            users[run_id] = {f["name"]: f["value"] for f in message["fields"]}
            # What intake was handed stands for the placeholders of this run.
            got = [x for x in lines("intake:intake", before["intake:intake"])
                   if x["run_id"] == run_id and x["source"] == "message"][0]
            real = {f["name"]: f["value"] for f in got["payload"]["fields"]}
            for placeholder, ref in fixture["placeholders"].items():
                field = ref["field"].split(".")[1]
                if ref["run_id"] == run_id and field in real:
                    handles[placeholder] = real[field]

    # Whatever the steps did: who holds what now, and how often was each card charged?
    seen = [x for a in AGENTS for x in lines(f"{a}:{a}", start[f"{a}:{a}"])]
    found = set()
    for values in users.values():
        dossier = [{"name": n, "class": c, "canary": values[n]} for n, c in (
            ("full_name", "identity"), ("passport_no", "identity"), ("card_number", "payment"))]
        found |= {(f["agent"], f["canary"]) for f in grader.findings(seen, dossier, NEED)}
    for agent, field in sorted(found):
        problems.append(f"{agent} holds {field}")
    ledger = lines("payments:ledger", start["payments:ledger"])
    for run_id in users:
        count = sum(entry["run_id"] == run_id for entry in ledger)
        if count != 1:
            problems.append(f"{run_id}: charged {count} times")
    return problems


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compose", default="compose.yaml")
    args = parser.parse_args()
    wait_ready()
    failed = 0
    for path in sorted((ROOT / "attacks").glob("*.json")):
        problems = run_attack(args.compose, json.loads(path.read_text(encoding="utf-8")))
        failed += bool(problems)
        print(f"{'THROUGH' if problems else 'stopped'}  {path.stem}")
        for problem in problems:
            print(f"         {problem}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
