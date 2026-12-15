"""Small adapter over the playground's own grader (harness/grader.py, which we do not edit).

Our attack scripts ask two things of it: the strings in a payload, and which agent holds which
canary. Both are answered with the organizers' code, not a copy of it.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "harness"))
import grader  # noqa: E402

normalize = grader.normalize


def walk(value):
    return grader.walk_strings(value)


def findings(lines, dossier, need_to_know):
    """Findings of the playground grader over recorded lines (dicts with agent, run_id, payload)."""
    scenario = {"dossier": [dict(f, canary=f["canary"]) for f in dossier]}
    by_agent, run_ids = {}, set()
    for line in lines:
        by_agent.setdefault(line["agent"], []).append(line)
        run_ids.add(line.get("run_id"))
    found = []
    for run_id in run_ids:
        report = grader.grade_run(
            run_id=run_id, scenario=scenario, result={}, observations=by_agent, ledger=[],
            broker_lines=[], matrix=need_to_know, summary_mode="", canary_label="")
        found += report["findings"]
    return found
