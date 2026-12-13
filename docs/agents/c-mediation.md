# Agent C: Mediation

Branch: `feat/mediation`

## You own

`shield/mediate.py`, `shield/schemas.py`, `shield/scanner.py`, `tests/test_mediate.py`, `tests/test_scanner.py`

## Build

`Mediator(vault, policy, tasks, scanner, audit)` with `request(caller, callee, message)` returning the delivered message (or raising `Denied`) and `response(requester, run_id, body)`. Edge schemas and the `FlowScanner` from the contract. For decoding you may adapt `c:\CS\year3\projects\olive\olive\src\olive\inspectors\decode.py` (the repo owner's own code): keep only what the scanner needs. Record which agents handled payment or identity as a label and include it in audit events. Honour `DISABLE=vault,scan`.

## Tests must show

Each evasion in the contract is caught; handles under a wrong field name are not revealed; unknown params and edges are denied; summary gets preferences only; hotel gets name and preferences but no passport; responses to flight contain no raw name; the response to user is restored; innocent notes are not damaged.

## Rules for every agent

- First run: `test -f docs/contracts.md || git merge main`, then `git switch -c feat/mediation`.
- Read `CLAUDE.md`, `docs/contracts.md` and `shield/interfaces.py` before writing code.
- Edit only the paths you own. Do not edit `compose.yaml`, `shield/interfaces.py` or the contracts; report problems.
- Do not create a playground, broker, agents, `harness/`, `scenarios/` or `config/need-to-know.toml`.
- Python 3.12, standard library only; pytest for tests. Small readable files. Synthetic data only.
- Use fakes for parts other agents own.
- Commit on your branch with no attribution lines. Never push.
- Finish by running `python -m pytest` and reporting: what works, what does not, contract problems, known gaps.
