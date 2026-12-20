# Tasks — what's left before submission

Everything that didn't need input from one of us is done: the playground, all
three defenses, the attack evidence, `TRACE.md`/`SCENARIO.md`, and the HTML
write-up. What's below is what only a person on the team can finish — deadline
**22 Dec 2026, 23:59**.

## Blocking submission

- [x] **Demo — recorded and linked** (<https://youtu.be/nk1V4iqwFLQ>, 4:14, in `README.md` and `SUBMIT.md`, plus slides at `docs/ContextShield-demo-slides.pdf`). It was to show:
      one leak (baseline `demo-leak`), one defense stopping it (`grade`
      before/after), and one residual risk named honestly. The HTML write-up
      (`https://claude.ai/artifact/XvZBtZuXvtczxQekvnwSaD`) and `TRACE.md`
      already have the material; this is about recording/narrating it, or
      building slides from it. **Owner: whoever can screen-record.**
- [ ] **Pick a team slug and publish the repo** under
      [`agentic-ai-security-biu-2026`](https://github.com/agentic-ai-security-biu-2026)
      as `ch3-<team-slug>` (e.g. `ch3-contextshield`, pending the slug being
      free). Right now everything only lives on Nimrod's private remote. This
      needs whoever has org access / creates the repo to decide the exact slug
      and do the push. **Owner: decide together, then whoever has org
      permissions executes.**
- [ ] **Tag `submission-v1`** on the branch that becomes the public repo's
      default branch, once the above is done. Do this last, right before the
      deadline, from whatever commit is final.
- [ ] **Repo must go public by the deadline.** Private during build is fine;
      it has to flip to public before 22 Dec 2026 23:59.

## Resolved, not open items

- **GitHub handles — Elchanan, Jacob.** Not actually blocking: they're already
  collaborators on the GitHub repo, so attribution doesn't depend on the
  `README.md` placeholders being filled in. Left as a cosmetic nice-to-have,
  not a submission blocker.
- **Nebius Token Factory key.** The key is a promo code that needs card-linked
  billing activation and nobody has gotten it working — treating this as a
  dead end rather than something to keep chasing. `compose.mock-llm.yaml` is
  our actual, final answer for exercising `SUMMARY_MODE=llm`: a fully offline
  stand-in model that still shows 0 leak pairs end to end. No real-LLM run is
  planned or required before submission.

## Not blocking, but worth doing if there's time

- [ ] **Podman.** Everything's verified on Docker Desktop only; Podman is
      untested. Compose files don't use anything Docker-specific that we know
      of, but nobody's actually run them on Podman.
- [ ] **The collusion attack** (two hostile agents, Summary + Hotel) — reasoned
      about and documented as a residual risk in `TRACE.md`'s "What still gets
      through," but never actually built or run as a real attack.

## Final pre-tag checklist (do these in order, right before tagging)

1. Record/link the demo in `README.md` and `SUBMIT.md`.
2. Confirm no secrets, `.env`, or organizer-internal docs (`host-notes/`, the
   opening-session PDF) are tracked — `git ls-files` and eyeball it.
3. Push the final state to the new org repo as `ch3-<team-slug>`.
4. Flip the repo to public.
5. Tag `submission-v1` on the default branch.
6. Open the submission per the
   [hub submission guide](https://github.com/agentic-ai-security-biu-2026/hackathon-hub/blob/main/docs/submission.md).

See [SUBMIT.md](SUBMIT.md) for the full itemized checklist this summarizes.
