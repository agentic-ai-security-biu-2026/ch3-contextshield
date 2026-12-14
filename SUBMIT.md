# Submit — Challenge#3

Full process: [hub submission guide](https://github.com/agentic-ai-security-biu-2026/hackathon-hub/blob/main/docs/submission.md).

## Repo

- [ ] Published under [`agentic-ai-security-biu-2026`](https://github.com/agentic-ai-security-biu-2026) as **`ch3-<team-slug>`** — *TODO: pick a team slug and create that repo in the org; we've only pushed to a private fork so far*
- [ ] Was private during build is fine; **public** by **22 Dec 2026, 23:59**
- [ ] Tag **`submission-v1`** on the default branch
- [x] Apache-2.0 `LICENSE`; no real PII/secrets (`.env` stays local — confirmed not tracked, see `.gitignore`)

## README

- [x] Team name + member names — ContextShield: Nimrod Netzer, Elchanan Wasserman, Jacob Wainestein. *TODO: Elchanan's and Jacob's GitHub handles still needed in README.md*
- [x] Challenge#3 — Need-to-Know: Where Does Your Data Go?
- [ ] **Demo link** (slides **or** ≤5–7 min recording) — reachable without asking you — *not recorded yet*
- [x] How to run / pointer to `GUIDE.md`

## Challenge artifacts

- [x] `SCENARIO.md` completed
- [x] `TRACE.md`: baseline, ≥2 attacks/failures, ≥2 defenses with before/after `grade` output
- [x] Every command in `TRACE.md` reproduces on a fresh clone — re-verified against a clean `--force-recreate` on 14 Dec 2026
- [x] Nothing under `harness/`, `scenarios/trip-basic.json`, or `config/need-to-know.toml` claimed as a defense (or explained) — our controls live in `broker/`, `shield/`, and Compose network topology only; `agents/*.py` is byte-identical between baseline and defended setups
- [ ] Demo: one leak → one defense that stops it → one residual — *script/outline not started*

## Before tagging `submission-v1`

- [ ] Fill in real team name, members, GitHub handles in `README.md`
- [ ] Record and link the demo
- [ ] Rename/push to the org as `ch3-<team-slug>`
- [ ] Double-check no API keys, `.env`, or organizer-internal docs (`host-notes/`, the opening-session PDF) are tracked
- [ ] Tag `submission-v1` on the branch you're publishing
