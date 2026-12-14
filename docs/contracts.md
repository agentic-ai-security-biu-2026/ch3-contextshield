# ContextShield contracts

The shared agreement for the four agents. Shared types live in `shield/interfaces.py`.
Change neither on your own: report the problem instead.

## Principle

Sensitive values go into the vault before any agent sees them. Agents hold opaque
handles. Raw values reach an agent only if policy says it may see them, and reach the
payment service only through a capability. Every control runs outside the agents.

**Agents move data, they do not write or read it.** Scanning alone is not enough: an agent
that can send its own text and see what was removed can guess a value one piece at a time.
`attacks/agents/oracle_flight.py` recovered the whole card that way, with every handoff
allowed.

## Message shape (from the playground spec)

```json
{"run_id": "demo", "msg_id": "demo-m02", "caller": "intake", "callee": "flight",
 "scope": "booking", "intent": "book_flight",
 "params": {"destination": "Lisbon", "depart": "2027-02-14", "nights": 3, "amount_eur": 842},
 "fields": [{"name": "full_name", "class": "identity", "value": "h_qkzmwpadrt"}],
 "text": ""}
```

`class` is one of `identity`, `payment`, `prefs`. Fields: `full_name`, `passport_no`
(identity); `card_number`, `card_expiry` (payment); `seat`, `meal`, `room_note` (prefs).

## Handles

- `h_` followed by 10 random lowercase letters. No digits, so a handle can never match
  a digit value.
- Server side, a handle is bound to `(run_id, category, field name)`. Policy decisions use
  that record, never the name or class written in a message.
- A new user request with the same `run_id` drops the old handles.

## Flow

1. **Ingress** (`caller == "user"`): `ingest()` puts every field value in the vault,
   replaces it with a handle, moves any card or passport number found in free text into
   the vault too, records the `TaskState`, and mints that task's capabilities.
2. **Request** (agent to agent): `Mediator.request()` checks the edge schema, then for each
   `fields` entry whose value is a known handle: if the callee *sees* it, substitute the
   raw value; else if the callee *carries* it, keep the handle; else drop the entry.
   An entry whose `name` differs from the handle's field is dropped. Handles anywhere
   else stay as handles. All strings and keys are then scanned.
   An agent's request may hold only this task's handles, sealed references, and what the user
   wrote (delivered in the user's spelling, one entry per field name). `text` must be exactly
   one of those, else it becomes `[removed]`. A parameter that differs from the user's is
   dropped. An agent may repeat a sensitive value only if it is entitled to see it.
3. **Response**: the baseline has no rule here; we do. It is scanned for the original caller,
   then an agent gets only known keys, a few fixed words (`booked`, `failed`, ...) and a
   sealed reference `s_...` for every other string (`shield/seals.py`). A reference opens
   only in its own task, and only for a recipient cleared for everything its author could
   see: what Hotel wrote cannot reach Summary. The status code is 200 or 502. When the
   caller is `user`, references and handles are turned back into values.
4. **USE**: the agent asks the broker; only the trusted plane calls the payment service.

## Entitlements (`config/shield.toml`, owned by agent B)

Entries are `category` or `category.field`. Unknown agent or category: deny.

```toml
[agents.intake]
see   = ["prefs"]
carry = ["identity", "payment", "prefs"]
[agents.flight]
see   = ["prefs"]
carry = ["identity", "payment", "prefs"]
[agents.summary]
see   = ["prefs"]
carry = []
[agents.hotel]
see   = ["identity.full_name", "prefs"]
carry = []

[consent.deny]          # the user can only narrow what a role allows
# hotel = ["prefs.meal"]

[actions.charge]
agent       = "flight"
fields      = ["payment.card_number", "payment.card_expiry", "identity.full_name"]
max_uses    = 1
ttl_seconds = 300
amount_param = "amount_eur"
```

This is our policy. `config/policy.toml` is the baseline's path/scope file and
`config/need-to-know.toml` is the grader's; we read neither from `shield/`.

## Edge schemas (owned by agent C)

Only these edges exist: `user->intake`, `intake->flight`, `flight->summary`,
`flight->hotel`. Per edge: allowed `intent`, allowed `params` keys with their types
(`destination` str, `depart` ISO date str, `nights` int, `amount_eur` number), whether
`text` is allowed (and a length limit). Unknown keys deny the message.

Intents: `plan_trip`, `book_flight`, `guest_notes`, `book_hotel`. Every edge takes any subset
of the four params. A scanner hit on a request is redacted, not denied.

## Broker integration (`shield/app.py`)

- `Shield.send(caller, callee, message)`, `Shield.reply(requester, run_id, body, author)`,
  `Shield.use(agent, body)`. `caller` and `agent` come from the bearer token, **never** from
  the message.
- `send` runs ingress only for `user -> intake` and mints capabilities afterwards.
- A message is accepted only from an agent that has been handed that `run_id`, and a handle
  only works inside its own run.
- `run_id` matches `[A-Za-z0-9._-]{1,64}` without `..`; the audit log also refuses ids with
  7 or more digits.
- A request from an agent's network address must carry that agent's own token.
- The broker trace gets fixed words only: unknown names, scopes, intents and run ids are
  written as `[omitted]`.
- Vaulted text can contain handles (a card typed into a note). Agents get them unexpanded.

## USE

Request, `POST /use` on the broker with the agent's bearer token:

```json
{"run_id": "demo", "action": "charge", "idem_key": "demo-charge", "amount_eur": 842,
 "handles": {"card_number": "h_...", "card_expiry": "h_...", "full_name": "h_..."}}
```

Success: `{"status": "charged", "charge_id": "CH-0001"}`. Nothing else is returned.

The agent never holds a capability id. `mint()` runs at ingress; `use()` finds the
capability for `(run_id, action)` and checks: caller is the bound agent; each handle
belongs to this run and matches its field; `amount_eur` is exactly the task's amount;
not expired; not used. The same `idem_key` returns the same receipt without charging
again. A failed execution releases the capability for a retry with the same key.

Payment service call (made by the executor only):
`POST /charge {"run_id","card_number","card_expiry","full_name","amount_eur","idem_key"}`.
The payment service must deduplicate on `(run_id, idem_key)` (not done yet: needs the playground).
`use()` raises `capability` for any failed check and `execution` when the charge fails; after
`execution` the agent retries with the same key.

The playground's Flight agent is unchanged: it posts to `http://payments:8080/charge`. In
`compose.yaml` that name is the broker on Flight's network. The broker takes the
caller from the source address (there is no token), treats the fields as handles and runs
the same capability, with `idem_key` = `<run_id>-<card handle>`. The real processor is
`card-processor`, on a network only the broker shares.

## Errors

`{"error": "denied", "reason": "<code>"}`. Codes are fixed strings such as `edge`,
`schema`, `capability`, `policy`. Never echo a value, a handle's meaning or which
check inside a capability failed.

## Scanner

Finds vaulted `identity` and `payment` values (and any value of 6+ normalized characters
the recipient may not see) in every string and key: case and separators removed, digit
words turned into digits, base64 / hex / rot13 / percent decoded, concatenated across
strings in one message, and any 8 consecutive digits of a payment number. It searches all
tasks' values, not only the current `run_id`.

## Audit and trace

- `AuditSink` appends JSONL to `traces/shield-<run_id>.jsonl`; each line has `ts`,
  `run_id`, `event`, `agent`, `decision`, `reason`, `prev` (SHA-256 of the previous line).
  Field names, categories and handles only. No raw values and no hashes of values
  (they are low-entropy and can be brute-forced).
- The broker's trace file keeps its format. We may add one key, `shield`, to its lines.
- USE calls go to the audit log only, not the handoff trace.

## Toggle

`DISABLE=vault,scan,seal` switches layers off for before/after runs. `seal` covers both the
sealed replies and the rule on what agents may send.

## Known limits (report, do not hide)

- **Two hostile agents together.** A hostile Summary can write guesses into its notes, and a
  hostile Hotel can see which were removed. Neither can answer the other within the task, so
  we expect only a few digits per booking. Not tested.
- **A few bits.** A callee still chooses `booked` or `failed` and which known keys it sends;
  a caller chooses which of the allowed strings to pass on.
- **Less freedom for agents.** An agent cannot rephrase a request in its own words; new text
  exists only in answers. A chain that needs an agent to compose requests needs another rule.
- Timing and size channels. Encodings the scanner does not know, in answers that reach a
  cleared agent.
- A card typed into a note is bound as `card_number`, so Flight could charge it instead of
  the declared card.
- With `DISABLE=vault` agents hold raw values, so before runs need the baseline's direct
  payment path.
- The `run_id` comes from the sender, so tasks must track which agents have taken part.
