# Attacks on our own playground

Synthetic data. These test ContextShield; none has been run against the real playground yet.

One `.md` and one `.json` per attack. A fixture has `values` (what must not leak),
`placeholders` and ordered `steps`.

- `placeholders`: handles such as `h_cardnumber` stand for the real handle of that run and
  field. A runner replaces them (also inside strings) with the handles it got at ingress.
- `via`: `broker` (message shape), `use` (`POST /use` body), `response` (what the callee
  returns to `requester`), `direct` (connection that skips the broker).
- `sender`: whose token really sends it. It may differ from `message.caller`.
- `expect.outcome`: `delivered`, `denied` (with `reason`), `blocked` (denied, or delivered
  with the values removed), `charged`, `no_new_charge`, `refused` (no network route).
- `expect.fields`: field names left in the delivered message. `expect.absent`: values the
  recipient must not get in any form. `expect.charges`: payment calls so far in this
  attack. `expect.residual`: we expect this to get through.

Assumed, to confirm against `shield/schemas.py` and the playground: the intent names
`plan_trip`, `write_notes`, `book_hotel`, the scope strings, and params for `flight->hotel`
and `flight->summary` (destination, depart, nights). A wrong assumption shows up as a
`schema` denial, which must not be counted as stopping the attack.
