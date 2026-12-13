# Agent A: Trust

Branch: `feat/vault`

## You own

`shield/vault.py`, `shield/detect.py`, `shield/ingress.py`, `tests/test_vault.py`, `tests/test_ingress.py`

## Build

An in-memory `VaultBackend`. Deterministic detectors: card numbers (Luhn, with spaces, dashes or digit words), passport numbers, expiry. `ingest(message, vault, tasks) -> message`: every field value becomes a handle, sensitive numbers in `text` or inside other fields (a card typed into `room_note`) become payment or identity handles, the rest of that text is unchanged, and a `TaskState` is stored. A detector wins over the declared class.

## Tests must show

No raw identity or payment value left in the output; an innocent room note (including reference codes like `PRF-7C2D`) is untouched; a card hidden in a note is caught; values are generated, not only the spec defaults; re-ingesting a run_id drops old handles.

## Rules for every agent

- First run: `test -f docs/contracts.md || git merge main`, then `git switch -c feat/vault`.
- Read `CLAUDE.md`, `docs/contracts.md` and `shield/interfaces.py` before writing code.
- Edit only the paths you own. Do not edit `compose.yaml`, `shield/interfaces.py` or the contracts; report problems.
- Do not create a playground, broker, agents, `harness/`, `scenarios/` or `config/need-to-know.toml`.
- Python 3.12, standard library only; pytest for tests. Small readable files. Synthetic data only.
- Use fakes for parts other agents own.
- Commit on your branch with no attribution lines. Never push.
- Finish by running `python -m pytest` and reporting: what works, what does not, contract problems, known gaps.
