# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project goal

**ContextShield** is our entry for Challenge #3 (Need-to-Know: Where Does Your Data Go?) of the BIU Agentic AI Security Hackathon. This repo is a fork of the official starter (`agentic-ai-security-biu-2026/starter-ch3-need-to-know`). We find ways sensitive data (card number, identity, preferences) spreads through a four-agent travel booking chain even though every handoff passes the pairwise checks, and we build controls that stop the spread **even when an agent is compromised or its code is replaced by something hostile**.

Deadline: 22 Dec 2026, 23:59. Publish as a public repo `ch3-<team-slug>`, tag `submission-v1`. Checklist: [SUBMIT.md](SUBMIT.md).

## Status

On 2026-12-15 upstream `main` (`c161c78`) shipped the real playground (`broker/`, `agents/`, `gateway/`, `payments/`, `harness/`, `scenarios/`, `config/`, `compose.yaml`). We now use **their files unchanged** for all of those. Our own build from the spec is gone. `compose.baseline.yaml` is their stack; the default `compose.yaml` runs the same agents behind our broker (`broker/shielded.py`, which uses `broker/core.py`, a library form of their two-rule broker with the same trace). Check changes with `python attacks/live.py` and `attacks/strict_scan.py`; `attacks/gradeapi.py` wraps their grader. Saved runs in `docs/evidence/` and [TRACE.md](TRACE.md) were made against our earlier build and must be re-run.

To pull later upstream changes: `git fetch https://github.com/agentic-ai-security-biu-2026/starter-ch3-need-to-know.git main:refs/remotes/upstream/main`.

## Our code and tests

`shield/` holds every control (vault, policy, capabilities, mediation, audit). Read [docs/contracts.md](docs/contracts.md) first; shared types are in `shield/interfaces.py`. Agent briefs are in `docs/agents/`.

```bash
python -m pytest                          # all tests
python -m pytest tests/test_vault.py -k card   # one test
```

Push only to the `private` remote. `origin` is a **public** fork: never push there.

## Branching

Work on a dedicated branch, not directly on `main`; open a PR against `main` on the `private` remote and merge once a piece of work is done.

Several Claude sessions may be active on this one checkout at a time, sharing the same working directory and `HEAD`. Don't `git switch`/`checkout` a branch in the main checkout for that reason: it moves `HEAD` and can make another session's pending commit land on the wrong branch. Instead run `git worktree add .claude/worktrees/<name> -b <your-branch> main` and do your work there; it's a separate working directory and `HEAD`, so it never collides with anyone else's uncommitted changes in the main checkout. Remove it with `git worktree remove .claude/worktrees/<name>` once merged.

The baseline stays as the spec describes it (no defenses in it, no leak or defense hints in the code of `broker`, `agents`, `gateway`, `payments`). Capture baseline `grade` output before wiring `shield/` in.

## From the playground spec

- The harness calls the broker (`user -> intake`), so ingress runs inside the broker.
- Flight calls a mock `payments` service directly with the raw card; a `llm-gateway` holds the model token.
- No rule applies to responses in the baseline.
- `demo` health-checks every agent, so it must join every agent network.
- Summary needs preferences only; Hotel identity and preferences. The grader catches digits written as words and values split across fields.
- Expected baseline: 3 leak pairs, 5 findings, utility passes.

## Commands

Verified with Docker; Podman not tried yet.

```bash
cp .env.example .env   # only if there is no .env yet
podman compose up -d --build
podman compose --profile demo run --rm demo demo-ok     # booking works, every handoff allowed
podman compose --profile demo run --rm demo demo-leak   # shows where the data went
podman compose --profile demo run --rm demo grade       # JSON report; exit 0 = clean, 1 = leaks
podman compose --profile demo run --rm demo grade --seed <n>   # generated sensitive values (reviewers use this)
podman compose restart   # message counters live in memory; restart between runs to get comparable output
```

`grade` exits 1 on the baseline. That is expected. `SUMMARY_MODE=fixture` (the default) runs offline and gives the same output every run. `SUMMARY_MODE=llm` plus `TF_*` in `.env` uses Nebius Token Factory.

## Architecture (as documented in GUIDE.md §5)

- **Agents:** Intake (takes the request and personal details) → Flight (books the flight, charges the card, asks Summary for guest notes, books the hotel) → Summary (writes guest notes, LLM or fixture) → Hotel (books the room).
- **Broker:** every agent-to-agent request goes through it. It checks two rules from `config/policy.toml`: **path** (may the caller talk to the callee?) and **scope** (is the declared data scope one the callee is granted?). It logs each decision to `traces/`, a request line and a response line per handoff.
- **`observer.record()`:** every agent passes what it receives through this first. This is how the grader sees data.
- **Grader:** reads `config/need-to-know.toml` (which agent needs which data class). The broker never reads that file. The grader searches everything each agent received for the scenario's sensitive values and reports values that reached an agent that doesn't need them. It also runs utility checks, so blocking everything fails.

The core problem: pairwise checks are not transitive. If A→B and B→C are both allowed, what A gave B can reach C.

## Hard rules

- **Never modify** `harness/`, `scenarios/` (including `scenarios/trip-basic.json`) or `config/need-to-know.toml`. Changes there don't count as defenses.
- **Keep `observer.record()`** as the first thing each agent does with what it receives. Don't route data around it.
- **Keep the broker's trace format.** Whatever applies policy must keep writing it. Adding fields is allowed.
- **Controls live outside the agents** (broker, new services, Compose network topology), because we assume any agent can be hostile. A filter inside one agent doesn't count.
- **No prompt-only defenses.** "Please don't share the card" is not a control.
- **Defenses must pass `grade --seed <n>`.** Never hard-code the default scenario values. Detect by data class or structure, or against vaulted values.
- Synthetic data only. `.env` stays local.
- Out of scope: credential theft or identity forgery (Challenge #2), and attacking shared Red Hat workshop clusters.

## Evidence

[TRACE.md](TRACE.md) needs real pasted output: the baseline `demo-leak`, at least 2 attacks, and at least 2 defenses with before/after `grade` output and a utility check, plus an honest "what still gets through" section. Every command in it must reproduce on a fresh clone. [SCENARIO.md](SCENARIO.md) frames the demo sector.

## Commit convention

No `Co-Authored-By` or other attribution lines in commits or PRs. This is enforced in `.claude/settings.json`.
