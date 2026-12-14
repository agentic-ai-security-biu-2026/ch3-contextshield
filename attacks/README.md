# Attacks on our own playground

Synthetic data. These test ContextShield. `python attacks/live.py` replays them against the
running playground.

Two hostile agents replace Flight's code: `agents/hostile_flight.py` (`compose.hostile.yaml`)
tries every way out at once, and `agents/oracle_flight.py` (`compose.oracle.yaml`) reads the
card back from the broker's redactions. To see the oracle succeed, start it with
`DISABLE=seal`; what it recovered is `flight_ref` in `traces/result-demo.json`.

One `.md` and one `.json` per attack. A fixture has `values` (what must not leak),
`placeholders` and ordered `steps`.

- `placeholders`: handles such as `h_cardnumber` stand for the real handle of that run and
  field. A runner replaces them (also inside strings) with the handles it got at ingress.
- `via`: `broker` (message shape), `use` (`POST /use` body), `response` (what the callee
  returns to `requester`), `direct` (connection that skips the broker).
- `sender`: whose token really sends it. It may differ from `message.caller`.
- `expect.outcome`: `delivered`, `denied` (with `reason`), `charged`, `no_new_charge`, `refused` (no network route).
- `expect.fields`: field names left in the delivered message. `expect.absent`: values the
  recipient must not get in any form. `expect.redacted`: the scanner removes something and
  the message is still delivered. `expect.charges`: payment calls so far in this
  attack. `expect.residual`: we expect this to get through.

`pytest tests/test_attacks.py` replays these against our modules (not the playground; `direct`
steps are skipped).

From the playground spec: intents `plan_trip`, `book_flight`, `guest_notes`, `book_hotel`;
scope `guest-context` to summary and `booking` to the others. Assumed, to confirm against
`shield/schemas.py`: params for `flight->hotel` and `flight->summary` (destination, depart,
nights). A wrong assumption shows up as a `schema` denial, which must not be counted as
stopping the attack.
