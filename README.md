# ch3-contextshield

**Team:** ContextShield · **Members:** Nimrod Netzer ([@NimrodNetzer](https://github.com/NimrodNetzer)), Elchanan Wasserman ([@elchananwass](https://github.com/elchananwass)), Jacob Wainshtein ([@jacob-wins](https://github.com/jacob-wins)) · **Demo (about 6.5 min):** [video](https://youtu.be/nk1V4iqwFLQ) · **Slides:** [PDF](docs/ContextShield-demo-slides.pdf) · **License:** Apache-2.0

**Challenge#3 — Need-to-Know: Where Does Your Data Go?** · Agentic AI Security Hackathon, BIU, Dec 2026

---

Every agent-to-agent handoff in the starter's four-agent travel-booking chain passes both of the broker's pairwise checks (*may this caller talk to this callee?*, *is the declared scope one the callee is granted?*) — yet a card number and a passport number still reach agents that never needed them, because neither check looks at which fields are actually inside the message. We call this **ContextShield**: a vault-and-handle layer plus per-agent network isolation and a single-use payment capability, all enforced outside the agents, so it holds even if an agent's own code is replaced by something hostile.

| Doc | Purpose |
|-----|---------|
| [SCENARIO.md](SCENARIO.md) | The sector / need-to-know scenario card |
| [TRACE.md](TRACE.md) | Evidence: baseline, attacks, defenses, before/after `grade` |
| [docs/contracts.md](docs/contracts.md) | Our defense's contracts and known limits |
| [docs/evidence/](docs/evidence/) | Raw saved command output backing `TRACE.md` |
| [GUIDE.md](GUIDE.md) | The organizers' original challenge rules and grading |
| [SUBMIT.md](SUBMIT.md) | Submission checklist |
| [TASKS.md](TASKS.md) | What's left before submission, and who needs to do it |

## Result

| | Baseline (`compose.baseline.yaml`) | With ContextShield (`compose.yaml`, default) |
|---|---|---|
| `grade` leak pairs | 3 | **0** |
| `grade` exit code | 1 | **0** |
| Booking still works (5/5 utility checks) | yes | yes |
| Our 6 attack fixtures, replayed live | all get through | **all stopped** |
| Fully hostile Flight agent (`compose.hostile.yaml`) | 3 leak pairs, booking check fails | **0 leak pairs**, booking works |

See [TRACE.md](TRACE.md) for exact commands and pasted output, and the "What still gets through" section there for an honest account of what this does not cover.

The **agent code is identical** in both setups (`agents/*.py`): every control lives in the broker (`broker/shielded.py`, `shield/`) and the Compose network topology, never inside an agent.

## Quick start

```bash
git clone <this repo>
cd ch3-contextshield
cp .env.example .env

# With our controls on (default):
podman compose up -d --build
podman compose --profile demo run --rm demo demo-ok     # booking works
podman compose --profile demo run --rm demo grade       # 0 leaks, exit 0

# The undefended baseline, for comparison:
podman compose -f compose.baseline.yaml up -d --build --force-recreate --remove-orphans
podman compose -f compose.baseline.yaml --profile demo run --rm demo demo-leak   # shows where the data went
podman compose -f compose.baseline.yaml --profile demo run --rm demo grade       # 3 leaks, exit 1
```

Fixture mode (the default) runs fully offline, no LLM key needed, same output every run. For the LLM code path without a real key, add `-f compose.mock-llm.yaml` (see that file's comments — it's a stand-in model, not a real one). Real LLM mode needs `SUMMARY_MODE=llm` and the `TF_*` values in `.env`; see [GUIDE.md](GUIDE.md) §4.

Message counters live in memory: run `podman compose restart` between runs you want to compare line-by-line, or `--force-recreate` to fully reset.

## Attacks and defenses

Attack fixtures live in [attacks/](attacks/) (replayable against our own modules with `pytest tests/test_attacks.py`, or against the live containers with `python attacks/live.py`). A fully hostile Flight-agent container is in [attacks/agents/](attacks/agents/), wired in via `compose.hostile.yaml`. Our control's contracts, entitlement policy, and known limits are documented in [docs/contracts.md](docs/contracts.md).

```bash
python -m pytest                              # unit tests for shield/ and the harness
python attacks/live.py                         # replay attacks against the running containers (defended)
python attacks/strict_scan.py                  # a stricter, independent scan of what each agent actually received
```

## Ask for help

Starter bugs and challenge questions: [hackathon-hub issues](https://github.com/agentic-ai-security-biu-2026/hackathon-hub/issues/new/choose).

## License

Apache-2.0 — see [LICENSE](LICENSE).
