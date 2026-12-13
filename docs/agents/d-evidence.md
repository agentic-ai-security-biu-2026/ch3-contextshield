# Agent D: Evidence

Branch: `feat/evidence`

## You own

`shield/audit.py`, `dashboard/`, `attacks/`, `SCENARIO.md`, `tests/test_audit.py`, `tests/test_dashboard.py`

## Build

A hash-chained JSONL `AuditSink` with a chain verifier. A script that turns the broker trace (format below) and the audit log into one static, self-contained HTML flow graph with allowed and denied edges, usable before and after. Attack designs in `attacks/`: one short file per attack (false scope, encoded or split card, injection through the room note, forwarded handle, direct bypass, replay) with the hostile messages as JSON fixtures and the expected outcome. Fill `SCENARIO.md` for a travel-agency sector. Do not write `TRACE.md`: it needs real output.

Broker trace line fields: `ts, run_id, msg_id, kind (request|response), caller, callee, scope, intent, path, scope_rule, decision, field_names, bytes`, plus `status` on responses.

## Tests must show

Editing or deleting a line breaks verification; no value or value hash is logged; the graph renders from sample traces; fixtures are valid against the message shape.

## Rules for every agent

- First run: `test -f docs/contracts.md || git merge main`, then `git switch -c feat/evidence`.
- Read `CLAUDE.md`, `docs/contracts.md` and `shield/interfaces.py` before writing code.
- Edit only the paths you own. Do not edit `compose.yaml`, `shield/interfaces.py` or the contracts; report problems.
- Do not create a playground, broker, agents, `harness/`, `scenarios/` or `config/need-to-know.toml`.
- Python 3.12, standard library only; pytest for tests. Small readable files. Synthetic data only.
- Use fakes for parts other agents own.
- Commit on your branch with no attribution lines. Never push.
- Finish by running `python -m pytest` and reporting: what works, what does not, contract problems, known gaps.
