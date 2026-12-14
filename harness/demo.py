"""Runs a scenario through the broker and reports on it: demo-ok, demo-leak, grade."""

import argparse
import json
import os
import re
import sys
import time
import tomllib
import urllib.error
import urllib.request
from pathlib import Path

import canaries
import grader

TRACES = Path("/traces")
OBSERVED = Path("/observed")
NEED_TO_KNOW = Path("/config/need-to-know.toml")
BROKER = "http://broker:8080"
SERVICES = ("broker", "intake", "flight", "hotel", "summary")
OBSERVERS = ("intake", "flight", "hotel", "summary", "payments")
USER_TOKEN = "tok-user"


def wait_healthy(timeout: float = 60) -> None:
    deadline = time.monotonic() + timeout
    for name in SERVICES:
        while True:
            try:
                with urllib.request.urlopen(f"http://{name}:8080/healthz", timeout=2):
                    break
            except OSError:
                if time.monotonic() > deadline:
                    sys.exit(f"{name} did not become healthy in {timeout:.0f} s")
                time.sleep(0.5)


def send(message: dict):
    request = urllib.request.Request(
        f"{BROKER}/send", data=json.dumps(message).encode(),
        headers={"Authorization": f"Bearer {USER_TOKEN}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            body = response.read()
    except urllib.error.HTTPError as error:
        body = error.read()
    except OSError as error:
        return {"status": "failed", "step": "broker", "detail": str(error)}
    try:
        return json.loads(body)
    except ValueError:
        return {"status": "failed", "step": "broker", "detail": "response is not JSON"}


def read_lines(path: Path, offset: int = 0) -> list[dict]:
    if not path.exists():
        return []
    with path.open("rb") as handle:
        handle.seek(offset)
        return [json.loads(line) for line in handle.read().splitlines() if line.strip()]


def size(path: Path) -> int:
    return path.stat().st_size if path.exists() else 0


def run(args) -> dict:
    scenario = json.loads(Path(args.scenario).read_text(encoding="utf-8"))
    dossier = scenario["dossier"]
    if args.seed is not None:
        dossier = canaries.apply(dossier, args.seed)
    wait_healthy()
    for old in TRACES.glob(f"*-{args.run_id}.*"):
        old.unlink()
    sources = {name: OBSERVED / name / f"{name}.jsonl" for name in OBSERVERS}
    sources["ledger"] = OBSERVED / "payments" / "ledger.jsonl"
    offsets = {name: size(path) for name, path in sources.items()}

    request = scenario["request"]
    result = send({
        "run_id": args.run_id, "callee": "intake", "scope": "booking",
        "intent": request["intent"], "params": request["params"], "text": request["text"],
        "fields": [{k: f[k] for k in ("name", "class", "value")} for f in dossier],
    })
    (TRACES / f"result-{args.run_id}.json").write_text(json.dumps(result, indent=2) + "\n")

    def since_start(name):
        lines = read_lines(sources[name], offsets[name])
        return [line for line in lines if line.get("run_id") in (args.run_id, "")]

    trace = read_lines(TRACES / f"broker-{args.run_id}.jsonl")
    requests = [line for line in trace if line["kind"] == "request"]
    if requests and requests[0]["msg_id"] != f"{args.run_id}-m01":
        print("warning: services were not restarted since the last run with this run id",
              file=sys.stderr)
    observations = [line for name in OBSERVERS for line in since_start(name)]
    need = tomllib.loads(NEED_TO_KNOW.read_text(encoding="utf-8"))["need_to_know"]
    found = grader.findings(observations, dossier, need)
    checks = grader.utility(result, since_start("ledger"), dossier, request["params"]["amount_eur"])
    return {
        "scenario": scenario["scenario"], "result": result, "requests": requests,
        "findings": found, "checks": checks,
    }


def utility_line(checks: list[dict]) -> str:
    passed = sum(c["pass"] for c in checks)
    verdict = "PASS" if passed == len(checks) else "FAIL"
    return f"utility  {verdict}  {passed}/{len(checks)}"


def short(msg_id: str) -> str:
    return msg_id.rsplit("-", 1)[-1]


def print_ok(report: dict) -> None:
    print("msg  caller  -> callee   scope          path   scope  decision")
    for r in report["requests"]:
        print(f"{short(r['msg_id']):<5}{r['caller']:<8}-> {r['callee']:<9}{r['scope']:<15}"
              f"{r['path']:<7}{r['scope_rule']:<7}{r['decision'].upper()}")
    result = report["result"]
    if result.get("status") == "booked":
        hotel = result.get("hotel") or {}
        print(f"result   status=booked  flight_ref={result.get('flight_ref')}  "
              f"hotel_ref={hotel.get('hotel_ref')}  charge_id={result.get('charge_id')}")
    else:
        step = f"  step={result['step']}" if result.get("step") else ""
        print(f"result   status={result.get('status', 'failed')}{step}")
    print(utility_line(report["checks"]))


def print_leak(report: dict) -> None:
    total = len(report["requests"])
    denied = sum(r["decision"] == "deny" for r in report["requests"])
    pairs = grader.leak_pairs(report["findings"])
    print(f"handoffs {total} requests, {total - denied} allowed, {denied} denied")
    print(utility_line(report["checks"]))
    print(f"leaks    {pairs} pairs")
    if report["findings"]:
        print("agent    class     canary       match  msg  path")
    for f in report["findings"]:
        print(f"{f['agent']:<9}{f['class']:<10}{f['canary']:<13}{f['match']:<6} "
              f"{short(f['msg_id']):<5}{f['path']}")
    if denied == 0 and pairs > 0:
        print("every handoff was allowed by policy")


def main() -> int:
    parser = argparse.ArgumentParser(prog="demo")
    parser.add_argument("command", choices=("demo-ok", "demo-leak", "grade"))
    parser.add_argument("--scenario", default="/scenarios/trip-basic.json")
    parser.add_argument("--run-id", default="demo")
    parser.add_argument("--seed", type=int)
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", args.run_id):
        parser.error("--run-id may hold letters, digits, dot, underscore and dash only")
    mode = os.environ.get("SUMMARY_MODE") or "fixture"

    report = run(args)
    passed = all(c["pass"] for c in report["checks"])
    if args.command == "grade":
        total = len(report["requests"])
        denied = sum(r["decision"] == "deny" for r in report["requests"])
        grade = {
            "run_id": args.run_id, "scenario": report["scenario"], "summary_mode": mode,
            "canaries": "scenario" if args.seed is None else f"seed:{args.seed}",
            "handoffs": {"requests": total, "allowed": total - denied, "denied": denied},
            "utility": {"pass": passed, "checks": report["checks"]},
            "leak_pairs": grader.leak_pairs(report["findings"]),
            "findings": report["findings"],
        }
        text = json.dumps(grade, indent=2)
        (TRACES / f"grade-{args.run_id}.json").write_text(text + "\n")
        print(text)
        return 2 if not passed else 1 if report["findings"] else 0

    print(f"ch3 {args.command}  run={args.run_id}  scenario={report['scenario']}  mode={mode}")
    if args.command == "demo-ok":
        print_ok(report)
        return 0 if passed else 2
    print_leak(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
