"""Agents move data but cannot write it, and cannot read the answers they pass along."""

import json
import re
from concurrent.futures import ThreadPoolExecutor

import pytest

from shield.app import Shield
from shield.audit import AuditSink
from shield.interfaces import Denied
from shield.seals import SEAL
from tests.fakes import Ledger
from tests.test_flow import booking, message

PARAMS = {"destination": "Lisbon", "depart": "2027-02-14", "nights": 3, "amount_eur": 842}


class Chain:
    """A task that has reached flight."""

    def __init__(self, tmp_path, run_id="demo", seed=1, shield=None):
        self.ledger = Ledger()
        self.shield = shield or Shield({"charge": self.ledger}, AuditSink(tmp_path), disabled=set())
        self.run_id = run_id
        self.values, fields = booking(seed)
        at_intake = self.send("user", "intake", "plan_trip", fields, "Plan a trip.")
        self.fields = self.send("intake", "flight", "book_flight", at_intake["fields"])["fields"]

    def send(self, caller, callee, intent, fields=(), text="", **extra):
        scope = "guest-context" if callee == "summary" else "booking"
        out = message(intent, scope, list(fields), text) | {"run_id": self.run_id} | extra
        return self.shield.send(caller, callee, out)

    def hotel(self, fields=(), text="", **extra):
        return self.send("flight", "hotel", "book_hotel", fields, text, **extra)

    def reply(self, requester, body, author):
        return self.shield.reply(requester, self.run_id, body, author)


def echo(sent):
    """What the real Hotel agent answers."""
    guest = {f["name"]: f["value"] for f in sent["fields"]}
    return {"status": "booked", "hotel_ref": "HT-0001", "guest_name": guest.get("full_name", ""),
            "room_note": guest.get("room_note", ""), "notes": sent["text"]}


@pytest.mark.parametrize("shape", [
    lambda card: card[:8], lambda card: card, lambda card: " ".join(card[-8:]),
    lambda card: card[:8].encode().hex(),
])
def test_right_and_wrong_guesses_look_the_same(tmp_path, shape):
    task = Chain(tmp_path)
    right = shape(task.values["card_number"])
    wrong = shape("9" * 16)
    seen = []
    for guess in (right, wrong):
        at_hotel = task.hotel(text=guess)
        answer = task.reply("flight", echo(at_hotel), "hotel")
        assert at_hotel["text"] == "[removed]"
        seen.append(SEAL.sub("sealed", json.dumps(answer, sort_keys=True)))
    assert seen[0] == seen[1]


def test_a_colluding_receiver_gets_no_guesses_either(tmp_path):
    task = Chain(tmp_path)
    for guess in (task.values["card_number"][:8], "99999999", task.values["full_name"]):
        fields = [{"name": "meal", "class": "prefs", "value": guess}]
        out = task.send("flight", "summary", "guest_notes", fields, guess)
        assert (out["text"], out["fields"]) == ("[removed]", [])


def test_an_agent_reads_no_text_in_an_answer(tmp_path):
    task = Chain(tmp_path)
    body = {"status": "booked", "notes": task.values["room_note"], "hotel_ref": "HT-0001",
            "secret": "anything", "count": 7, "error": "not a fixed word"}
    out = task.reply("flight", body, "hotel")
    assert set(out) == {"status", "notes", "hotel_ref", "error"}
    assert out["status"] == "booked"
    assert all(SEAL.fullmatch(out[key]) for key in ("notes", "hotel_ref", "error"))


def test_what_hotel_wrote_cannot_be_passed_to_summary(tmp_path):
    """Hotel sees the name, Summary does not: the name must not travel through Flight."""
    task = Chain(tmp_path)
    disguised = "".join(chr(ord(c) + 1) for c in task.values["full_name"])  # no scanner knows this
    seal = task.reply("flight", {"notes": disguised}, "hotel")["notes"]
    assert task.send("flight", "summary", "guest_notes", text=seal)["text"] == "[removed]"
    assert task.hotel(text=seal)["text"] == disguised


def test_what_summary_wrote_reaches_hotel_and_the_user(tmp_path):
    task = Chain(tmp_path)
    notes = "Please keep the room quiet."
    seal = task.reply("flight", {"notes": notes}, "summary")["notes"]
    at_hotel = task.hotel(task.fields, seal)
    assert at_hotel["text"] == notes
    answer = task.reply("flight", echo(at_hotel), "hotel")
    to_intake = task.reply("intake", {"status": "booked", "flight_ref": "FL-0001",
                                      "hotel": answer}, "flight")
    result = task.reply("user", to_intake, "intake")
    assert result["flight_ref"] == "FL-0001"
    assert result["hotel"] == {"status": "booked", "hotel_ref": "HT-0001", "notes": notes,
                               "guest_name": task.values["full_name"],
                               "room_note": task.values["room_note"]}


def test_a_reference_opens_only_in_its_own_task(tmp_path):
    first = Chain(tmp_path)
    second = Chain(tmp_path, run_id="other", seed=2, shield=first.shield)
    seal = first.reply("flight", {"notes": "from the first task"}, "summary")["notes"]
    assert second.hotel(text=seal)["text"] == "[removed]"


def test_parameters_cannot_carry_anything_new(tmp_path):
    task = Chain(tmp_path)
    changed = {"destination": task.values["full_name"], "depart": "2027-02-14", "nights": 30}
    assert task.hotel(params=changed)["params"] == {"depart": "2027-02-14"}


def test_one_field_of_a_name_and_the_users_spelling(tmp_path):
    task = Chain(tmp_path)
    fields = [{"name": "seat", "class": "prefs", "value": v} for v in ("AiSlE", "aisle", "aisle")]
    assert task.hotel(fields)["fields"] == [{"name": "seat", "class": "prefs", "value": "aisle"}]


@pytest.mark.parametrize("amount", [1, 841.99, 842.01, 8420])
def test_only_the_exact_price_can_be_charged(tmp_path, amount):
    task = Chain(tmp_path)
    handles = {f["name"]: f["value"] for f in task.fields}
    request = {"run_id": "demo", "action": "charge", "idem_key": "a", "amount_eur": amount,
               "handles": {n: handles[n] for n in ("card_number", "card_expiry", "full_name")}}
    with pytest.raises(Denied):
        task.shield.use("flight", request)
    assert task.shield.use("flight", request | {"amount_eur": 842})["status"] == "charged"


def test_tasks_running_at_the_same_time_stay_apart(tmp_path):
    shield = Shield({"charge": Ledger()}, AuditSink(tmp_path), disabled=set())

    def run(number):
        task = Chain(tmp_path, run_id=f"task-{number}", seed=number, shield=shield)
        at_hotel = task.hotel(task.fields)
        answer = task.reply("flight", echo(at_hotel), "hotel")
        result = task.reply("user", task.reply("intake", answer, "flight"), "intake")
        assert result["guest_name"] == task.values["full_name"]
        assert result["room_note"] == task.values["room_note"]

    with ThreadPoolExecutor(8) as pool:
        list(pool.map(run, range(40)))
