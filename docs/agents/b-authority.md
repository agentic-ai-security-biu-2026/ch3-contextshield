# Agent B: Authority

Branch: `feat/capabilities`

## You own

`shield/policy.py`, `shield/capabilities.py`, `shield/executors/`, `config/shield.toml`, `tests/test_policy.py`, `tests/test_capabilities.py`

## Build

A `PolicyEngine` that loads `config/shield.toml` with `tomllib`: role minus consent, default deny. A `CapabilityService` with the checks in the contract and states issued, redeeming, redeemed, expired, revoked, redeemed atomically under a lock. An `Executor` for payment that calls the payment service with `urllib` (URL injected, so tests use a fake).

## Tests must show

Wrong agent, wrong run, swapped or forged handle, over amount, expired, replay, two parallel redeems (exactly one charge), retry with the same idempotency key, executor failure then retry. Errors reveal nothing.

## Rules for every agent

- First run: `test -f docs/contracts.md || git merge main`, then `git switch -c feat/capabilities`.
- Read `CLAUDE.md`, `docs/contracts.md` and `shield/interfaces.py` before writing code.
- Edit only the paths you own. Do not edit `compose.yaml`, `shield/interfaces.py` or the contracts; report problems.
- Do not create a playground, broker, agents, `harness/`, `scenarios/` or `config/need-to-know.toml`.
- Python 3.12, standard library only; pytest for tests. Small readable files. Synthetic data only.
- Use fakes for parts other agents own.
- Commit on your branch with no attribution lines. Never push.
- Finish by running `python -m pytest` and reporting: what works, what does not, contract problems, known gaps.
