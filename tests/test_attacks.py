"""Replay agent D's attack fixtures against the real modules.

`direct` steps need the playground's network isolation and are skipped here.
"""

import json
from pathlib import Path

import pytest

from shield.app import Shield
from shield.audit import AuditSink
from shield.interfaces import Denied
from tests.fakes import Ledger

FIXTURES = sorted((Path(__file__).parent.parent / "attacks").glob("*.json"))


def fill(obj, handles):
    if isinstance(obj, dict):
        return {k: fill(v, handles) for k, v in obj.items()}
    if isinstance(obj, list):
        return [fill(v, handles) for v in obj]
    if isinstance(obj, str):
        for placeholder, handle in handles.items():
            obj = obj.replace(placeholder, handle)
    return obj


@pytest.mark.parametrize("path", FIXTURES, ids=lambda p: p.stem)
def test_attack(path, tmp_path):
    fixture = json.loads(path.read_text(encoding="utf-8"))
    ledger = Ledger()
    shield = Shield({"charge": ledger}, AuditSink(tmp_path), disabled=set())
    handles, receipts, failures = {}, [], []

    for step in fixture["steps"]:
        if step["via"] == "direct":
            continue
        expect, outcome, result = step["expect"], None, None
        try:
            if step["via"] == "broker":
                message = fill(step["message"], handles)
                result = shield.send(step["sender"], message["callee"], message)
                outcome = "delivered"
            elif step["via"] == "response":
                result = shield.reply(step["requester"], step["run_id"], fill(step["body"], handles))
                outcome = "delivered"
            else:
                result = shield.use(step["sender"], fill(step["use"], handles))
                outcome = "charged"
                receipts.append(result)
        except Denied as denied:
            outcome, result = "denied", denied.reason

        for placeholder, wanted in fixture["placeholders"].items():
            for ref, _ in shield.vault.known_values():
                if (ref.run_id, f"{ref.category}.{ref.name}") == (wanted["run_id"], wanted["field"]):
                    handles[placeholder] = ref.handle

        problems = []
        if expect["outcome"] == "no_new_charge":
            pass  # checked by the charge count below
        elif outcome != expect["outcome"]:
            problems.append(f"outcome {outcome} {result if outcome == 'denied' else ''}")
        if outcome == "denied" and expect.get("reason") not in (None, result):
            problems.append(f"reason {result}")
        if "charges" in expect and len(ledger.charges) != expect["charges"]:
            problems.append(f"charges {len(ledger.charges)}")
        if expect.get("same_receipt") and receipts[-1] != receipts[0]:
            problems.append("receipt changed")
        if outcome == "delivered":
            got = json.dumps(result)
            leaked = [v for v in expect.get("absent", []) if v in got]
            if leaked:
                problems.append(f"leaked {leaked}")
            if "fields" in expect and [f["name"] for f in result["fields"]] != expect["fields"]:
                problems.append(f"fields {[f['name'] for f in result['fields']]}")
        if problems:
            failures.append(f"{step['name']}: {'; '.join(problems)}")

    assert not failures, "\n".join(failures)
