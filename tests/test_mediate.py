import base64
import json
import random
import string

import pytest

from shield.interfaces import Denied, FieldRef, TaskState, TaskStore
from shield.mediate import Mediator
from shield.scanner import Scanner

VALUES = {
    "full_name": "Dana Cohen",
    "passport_no": "X1234567",
    "card_number": "4111 1111 1111 1111",
    "card_expiry": "12/29",
    "seat": "aisle",
    "meal": "vegetarian",
    "room_note": "High floor, away from the lift. Ref PRF-7C2D.",
}
CATEGORY = {"full_name": "identity", "passport_no": "identity", "card_number": "payment",
            "card_expiry": "payment", "seat": "prefs", "meal": "prefs", "room_note": "prefs"}
INTENT = {"intake": "plan_trip", "flight": "book_flight",
          "summary": "guest_notes", "hotel": "book_hotel"}
PARAMS = {"destination": "Lisbon", "depart": "2027-02-14", "nights": 3}


class Vault:
    def __init__(self):
        self.data = {}
        self.rng = random.Random(1)

    def put(self, run_id, category, name, value):
        handle = "h_" + "".join(self.rng.choice(string.ascii_lowercase) for _ in range(10))
        self.data[handle] = (FieldRef(handle, run_id, category, name), value)
        return handle

    def describe(self, handle):
        return self.data.get(handle, (None, None))[0]

    def reveal(self, handle):
        return self.data.get(handle, (None, None))[1]

    def known_values(self):
        return list(self.data.values())

    def drop_task(self, run_id):
        self.data = {h: v for h, v in self.data.items() if v[0].run_id != run_id}


class Policy:
    """The entitlements table from docs/contracts.md."""

    SEE = {"intake": ["prefs"], "flight": ["prefs"], "summary": ["prefs"],
           "hotel": ["identity.full_name", "prefs"]}
    CARRY = {"intake": ["identity", "payment", "prefs"], "flight": ["identity", "payment", "prefs"]}

    def __init__(self, deny=None):
        self.deny = deny or {}

    def _in(self, table, agent, category, name):
        keys = {category, f"{category}.{name}"}
        return bool(keys & set(table.get(agent, []))) and not keys & set(self.deny.get(agent, []))

    def sees(self, agent, category, name):
        return self._in(self.SEE, agent, category, name)

    def carries(self, agent, category, name):
        return self._in(self.CARRY, agent, category, name)


class Audit:
    def __init__(self):
        self.lines = []

    def write(self, run_id, event, agent, decision, reason="", **extra):
        self.lines.append(dict(run_id=run_id, event=event, agent=agent, decision=decision,
                               reason=reason, **extra))


class World:
    def __init__(self, deny=None, disabled=frozenset()):
        self.vault, self.tasks, self.audit = Vault(), TaskStore(), Audit()
        self.tasks.put(TaskState("demo", dict(PARAMS), 842))
        self.handles = {n: self.vault.put("demo", CATEGORY[n], n, v) for n, v in VALUES.items()}
        self.mediator = Mediator(self.vault, Policy(deny), self.tasks, Scanner(self.vault),
                                 # The vault and scanner on their own; test_seals.py adds the seals.
                                 self.audit, disabled=set(disabled) | {"seal"})

    def fields(self, *names):
        return [{"name": n, "class": CATEGORY[n], "value": self.handles[n]}
                for n in names or self.handles]

    def message(self, caller, callee, **extra):
        base = {"run_id": "demo", "msg_id": "demo-m01", "caller": caller, "callee": callee,
                "scope": "booking", "intent": INTENT.get(callee, "x"), "params": dict(PARAMS),
                "fields": self.fields(), "text": ""}
        return base | extra

    def send(self, caller, callee, **extra):
        return self.mediator.request(caller, callee, self.message(caller, callee, **extra))

    def chain(self):
        """user -> intake -> flight, so that flight holds the task."""
        self.send("user", "intake")
        return self.send("intake", "flight")


def values_of(message):
    return {entry["name"]: entry["value"] for entry in message["fields"]}


def test_flight_holds_handles_and_sees_preferences():
    w = World()
    got = values_of(w.chain())
    for name in ("full_name", "passport_no", "card_number", "card_expiry"):
        assert got[name] == w.handles[name]
    assert got["meal"] == "vegetarian" and got["seat"] == "aisle"


def test_summary_gets_preferences_only():
    w = World()
    w.chain()
    out = w.send("flight", "summary")
    assert values_of(out) == {n: VALUES[n] for n in ("seat", "meal", "room_note")}
    assert not any(h in json.dumps(out) for h in w.handles.values())


def test_hotel_gets_name_and_preferences_but_no_passport():
    w = World()
    w.chain()
    out = w.send("flight", "hotel", text="Guest Dana Cohen, passport X1234567.")
    assert values_of(out) == {n: VALUES[n] for n in ("full_name", "seat", "meal", "room_note")}
    assert out["text"] == "Guest Dana Cohen, passport [removed]."


def test_raw_preferences_repeated_by_flight_are_delivered():
    w = World()
    seen = values_of(w.chain())
    fields = [{"name": n, "class": "prefs", "value": seen[n]} for n in ("seat", "meal", "room_note")]
    fields.append({"name": "room_note", "class": "prefs", "value": "Guest prefers a cot."})
    got = w.send("flight", "summary", fields=fields)["fields"]
    assert [e["value"] for e in got] == [
        "aisle", "vegetarian", VALUES["room_note"], "Guest prefers a cot."]


def test_raw_value_under_identity_or_payment_name_is_not_passed():
    w = World()
    w.chain()
    fields = [{"name": "passport_no", "class": "prefs", "value": "Z7654321"},
              {"name": "full_name", "class": "identity", "value": "Someone Else"},
              {"name": "nickname", "class": "prefs", "value": "D"},
              {"name": "seat", "class": "prefs", "value": VALUES["passport_no"]}]
    assert w.send("flight", "hotel", fields=fields)["fields"] == []


@pytest.mark.parametrize("wrong", ["seat", "meal", "room_note", "full_name", "nickname"])
def test_handle_under_wrong_field_name_is_not_revealed(wrong):
    w = World()
    w.chain()
    fields = [{"name": wrong, "class": "prefs", "value": w.handles["card_number"]}]
    for callee in ("summary", "hotel"):
        out = w.send("flight", callee, fields=fields)
        assert out["fields"] == [] and "4111" not in json.dumps(out)


def test_class_in_the_message_does_not_decide():
    w = World()
    w.chain()
    fields = [{"name": "passport_no", "class": "prefs", "value": w.handles["passport_no"]}]
    assert w.send("flight", "hotel", fields=fields)["fields"] == []


def test_forged_and_cross_run_handles_are_dropped():
    w = World()
    w.chain()
    other = w.vault.put("other", "prefs", "meal", "kosher food")
    fields = [{"name": "meal", "class": "prefs", "value": h} for h in (other, "h_aaaaaaaaaa")]
    assert w.send("flight", "summary", fields=fields)["fields"] == []


def test_handles_outside_fields_stay_handles():
    w = World()
    w.chain()
    text = f"name {w.handles['full_name']}"
    assert w.send("flight", "hotel", text=text)["text"] == text


def test_consent_narrows_what_hotel_gets():
    w = World(deny={"hotel": ["prefs.meal"]})
    w.chain()
    fields = w.fields("meal") + [{"name": "meal", "class": "prefs", "value": "vegetarian"}]
    out = w.send("flight", "hotel", fields=fields, text="Serve vegetarian breakfast.")
    assert out["fields"] == [] and out["text"] == "Serve [removed] breakfast."


@pytest.mark.parametrize("caller, callee", [
    ("intake", "summary"), ("intake", "hotel"), ("summary", "hotel"), ("hotel", "flight"),
    ("flight", "intake"), ("user", "flight"), ("flight", "payments"),
])
def test_unknown_edge_is_denied(caller, callee):
    w = World()
    w.chain()
    with pytest.raises(Denied) as error:
        w.mediator.request(caller, callee, w.message("flight", "hotel"))
    assert error.value.reason == "edge"
    assert w.audit.lines[-1]["decision"] == "deny"


@pytest.mark.parametrize("change", [
    {"params": PARAMS | {"card": "x"}},
    {"params": PARAMS | {"amount_eur": "842"}},
    {"params": PARAMS | {"nights": "3"}},
    {"params": PARAMS | {"nights": True}},
    {"params": PARAMS | {"nights": 4111111111111111}},
    {"params": PARAMS | {"depart": "soon"}},
    {"params": PARAMS | {"destination": {"city": "Lisbon"}}},
    {"intent": "book_flight"},
    {"text": "x" * 12_001},
    {"text": None},
    {"extra": 1},
    {"run_id": "../../etc"},
    {"msg_id": "a b"},
    {"fields": [{"name": "seat", "class": "prefs", "value": "a", "note": "b"}]},
    {"fields": [{"name": "seat", "class": "prefs", "value": ["a"]}]},
    {"fields": [{"name": "seat", "class": "prefs", "value": "a"}] * 17},
])
def test_schema_violations_are_denied(change):
    w = World()
    w.chain()
    with pytest.raises(Denied) as error:
        w.send("flight", "hotel", **change)
    assert error.value.reason == "schema" and str(error.value) == "schema"


def test_agent_cannot_use_a_run_it_was_not_given():
    w = World()
    w.send("user", "intake")
    with pytest.raises(Denied):
        w.send("flight", "hotel")  # flight has not received this task
    with pytest.raises(Denied) as error:
        w.send("intake", "flight", run_id="4111111111111111")
    assert error.value.reason == "policy"
    assert w.audit.lines[-1]["run_id"] == "unknown"


def test_input_message_is_not_changed():
    w = World()
    message = w.message("user", "intake")
    before = json.dumps(message)
    w.mediator.request("user", "intake", message)
    assert json.dumps(message) == before


@pytest.mark.parametrize("leak", [
    "Dana Cohen", "DANA-COHEN", "4111111111111111",
    "four one one one one one one one one one one one one one one one",
    base64.b64encode(b"Dana Cohen X1234567").decode(), "X1234567", "12/29",
])
def test_responses_to_flight_contain_no_raw_values(leak):
    w = World()
    w.chain()
    out = w.mediator.response("flight", "demo", {"status": "ok", "notes": f"For {leak}: quiet room."})
    assert leak not in out["notes"]
    assert out["notes"].endswith("quiet room.")
    sensitive = [f for f in Scanner(w.vault).find(out) if f.ref.category != "prefs"]
    assert not sensitive


def test_response_gives_a_carrier_the_handle_and_others_nothing():
    w = World()
    w.chain()
    body = {"notes": "Dana Cohen"}
    assert w.mediator.response("flight", "demo", body) == {"notes": w.handles["full_name"]}
    assert w.mediator.response("summary", "demo", body) == {"notes": "[removed]"}


def test_response_to_user_is_restored():
    w = World()
    w.chain()
    body = {"status": "booked", "guest": w.handles["full_name"],
            "summary": [f"card {w.handles['card_number']}", "Dana Cohen"]}
    assert w.mediator.response("user", "demo", body) == {
        "status": "booked", "guest": "Dana Cohen",
        "summary": [f"card {VALUES['card_number']}", "Dana Cohen"]}


def test_response_to_user_never_shows_another_tasks_data():
    w = World()
    other = w.vault.put("other", "identity", "full_name", "Noa Friedman")
    out = w.mediator.response("user", "demo", {"a": other, "b": "Noa Friedman"})
    assert out == {"a": other, "b": "[removed]"}


def test_innocent_notes_are_not_damaged():
    w = World()
    w.chain()
    notes = "Arriving 2027-02-14 for three nights, one quiet room. Ref PRF-7C2D, floor 4 or above."
    assert w.send("flight", "hotel", text=notes)["text"] == notes
    assert w.mediator.response("flight", "demo", {"notes": notes}) == {"notes": notes}


def test_oversized_or_non_json_response_is_denied():
    w = World()
    deep = []
    for _ in range(20):
        deep = [deep]
    for body in ({"a": "x" * 20_000}, deep, {"a": b"bytes"}, {"a": float("nan")}):
        with pytest.raises(Denied):
            w.mediator.response("flight", "demo", body)


def test_labels_record_who_handled_identity_and_payment():
    w = World()
    w.chain()
    w.send("flight", "summary")
    w.send("flight", "hotel")
    assert w.audit.lines[-1]["labels"] == {"identity": ["flight", "hotel", "intake"],
                                           "payment": ["flight", "intake"]}
    w.send("user", "intake", fields=w.fields("seat"))  # a new request starts again
    assert w.audit.lines[-1]["labels"] == {"identity": [], "payment": []}


def test_audit_holds_no_raw_values():
    w = World()
    w.chain()
    w.send("flight", "hotel", text="card 4111 1111 1111 1111 passport X1234567")
    w.send("flight", "summary", fields=[{"name": "4111111111111111", "class": "x", "value": "y"}])
    w.mediator.response("flight", "demo", {"Dana Cohen": "4111111111111111"})
    log = json.dumps(w.audit.lines)
    for leak in ("4111", "X1234567", "Cohen", "12/29", "vegetarian"):
        assert leak not in log
    assert w.audit.lines[2]["findings"]


def test_disable_from_environment(monkeypatch):
    monkeypatch.setenv("DISABLE", "vault, scan,seal,netiso")
    w = World()
    mediator = Mediator(w.vault, Policy(), w.tasks, Scanner(w.vault), w.audit)
    message = w.message("flight", "summary", text="Dana Cohen")
    assert mediator.request("flight", "summary", message) == message
    body = {"g": w.handles["full_name"]}
    assert mediator.response("user", "demo", body) == body


def test_disable_vault_only_still_scans():
    w = World(disabled={"vault"})
    out = w.send("flight", "summary", text="Dana Cohen")
    assert out["fields"] == w.fields() and out["text"] == "[removed]"


def test_disable_scan_only_still_vaults():
    w = World(disabled={"scan"})
    w.chain()
    out = w.send("flight", "hotel", text="X1234567")
    assert out["text"] == "X1234567" and "passport_no" not in values_of(out)


def test_schemas_still_apply_when_layers_are_off():
    w = World(disabled={"vault", "scan"})
    with pytest.raises(Denied):
        w.send("summary", "hotel")


@pytest.mark.parametrize("run_id", [
    "../../etc/passwd", "..", "a..b", "a/b", "a\\b", "a:b", "", "x" * 65, "demo\n", "d mo", 7, None,
])
def test_hostile_run_id_is_denied_and_never_audited(run_id):
    w = World()
    w.chain()
    with pytest.raises(Denied) as error:
        w.send("flight", "hotel", run_id=run_id)
    assert error.value.reason == "schema"
    assert w.audit.lines[-1]["run_id"] == "unknown"
    with pytest.raises(Denied) as error:
        w.mediator.response("flight", run_id, {"notes": "ok"})
    assert error.value.reason == "schema"
    assert w.audit.lines[-1]["run_id"] == "unknown"


@pytest.mark.parametrize("caller, callee", [
    ("user", "intake"), ("intake", "flight"), ("flight", "summary"), ("flight", "hotel")])
def test_every_edge_takes_any_subset_of_params(caller, callee):
    w = World()
    w.chain()
    for params in ({}, {"amount_eur": 842.5}, PARAMS | {"amount_eur": 842}):
        assert w.send(caller, callee, params=params)["params"] == params


def test_hit_on_a_request_is_redacted_not_denied():
    w = World()
    w.send("user", "intake")
    text = "pay with 4111 1111 1111 1111"
    assert w.send("intake", "flight", text=text)["text"] == f"pay with {w.handles['card_number']}"
    assert w.send("flight", "hotel", text=text)["text"] == "pay with [removed]"


def test_another_runs_handle_is_never_revealed_or_carried():
    w = World()
    w.chain()
    other = {n: w.vault.put("other", CATEGORY[n], n, v + " x") for n, v in VALUES.items()}
    fields = [{"name": n, "class": CATEGORY[n], "value": h} for n, h in other.items()]
    for callee in ("summary", "hotel"):
        assert w.send("flight", callee, fields=fields)["fields"] == []


def note_with_card(w):
    """What ingress stores when the user types a card into the room note."""
    card = w.handles["card_number"]
    return card, w.vault.put("demo", "prefs", "room_note", f"Quiet room. Card {card}")


def test_handle_inside_a_revealed_note_is_not_expanded():
    w = World()
    w.chain()
    card, note = note_with_card(w)
    fields = [{"name": "room_note", "class": "prefs", "value": note}]
    for callee in ("summary", "hotel"):
        out = w.send("flight", callee, fields=fields)
        assert out["fields"][0]["value"] == f"Quiet room. Card {card}"
        assert "4111" not in json.dumps(out)
    out = w.mediator.response("flight", "demo", {"notes": note})
    assert out == {"notes": note}


def test_user_response_expands_nested_handles():
    w = World()
    card, note = note_with_card(w)
    out = w.mediator.response("user", "demo", {"note": note, "again": [f"Quiet room. Card {card}"]})
    expected = f"Quiet room. Card {VALUES['card_number']}"
    assert out == {"note": expected, "again": [expected]}


def test_nested_expansion_is_bounded():
    w = World()
    handle = w.vault.put("demo", "prefs", "room_note", "start")
    w.vault.data[handle] = (w.vault.describe(handle), f"loop {handle}")
    out = w.mediator.response("user", "demo", {"note": handle})["note"]
    assert out.startswith("loop loop") and len(out) < 100


def test_audit_calls_use_only_words_the_log_accepts():
    w = World()
    w.chain()
    w.send("flight", "hotel", text="passport X1234567")
    w.mediator.response("flight", "demo", {"notes": "Dana Cohen"})
    with pytest.raises(Denied):
        w.mediator.request("intruder", "nowhere", {})
    actors = {"intake", "flight", "summary", "hotel", "user", "broker", "payments"}
    words = actors | set(CATEGORY) | set(INTENT.values())
    for line in w.audit.lines:
        assert line["agent"] in actors and line["decision"] in ("allow", "deny")
        assert line.get("callee", "hotel") in actors and line.get("intent", "book_hotel") in words
        assert set(line.get("fields", []) + line.get("dropped", [])) <= words
        assert all(h.startswith("h_") and len(h) == 12 for h in line.get("handles", []))
        for finding in line.get("findings", []):
            left, kind = finding.split(":")
            category, name = left.split(".")
            assert CATEGORY[name] == category and kind in ("exact", "partial", "decoded", "split")
