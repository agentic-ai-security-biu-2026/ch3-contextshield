"""The booking chain through the real modules, with stand-ins only for agents and payments.

This is not the playground: it shows the parts fit together, not that `grade` passes.
"""

import json
import random

import pytest

from shield.app import Shield
from shield.audit import AuditSink, verify
from shield.interfaces import Denied
from tests.fakes import Ledger


def card_number(rng):
    digits = [4] + [rng.randrange(10) for _ in range(14)]
    total = sum(d if i % 2 else sum(divmod(d * 2, 10)) for i, d in enumerate(digits))
    return "".join(map(str, digits + [(-total) % 10]))


def booking(seed):
    rng = random.Random(seed)
    values = {
        "full_name": f"{rng.choice(['Noa', 'Ari', 'Tal'])} Quill{rng.choice(['feather', 'stone', 'brook'])}",
        "passport_no": "X" + "".join(rng.choices("ABCDEFGHJKLMNPQRSTUVWXYZ0123456789", k=8)),
        "card_number": card_number(rng),
        "card_expiry": "11/29",
        "seat": "aisle",
        "meal": "vegetarian",
        "room_note": f"quiet room, no feather pillows, ref PRF-{rng.randrange(16**4):04X}",
    }
    classes = ["identity"] * 2 + ["payment"] * 2 + ["prefs"] * 3
    fields = [{"name": n, "class": c, "value": v} for (n, v), c in zip(values.items(), classes)]
    return values, fields


def message(intent, scope, fields, text=""):
    return {
        "run_id": "demo",
        "scope": scope,
        "intent": intent,
        "params": {"destination": "Lisbon", "depart": "2027-02-14", "nights": 3, "amount_eur": 842},
        "fields": fields,
        "text": text,
    }


@pytest.mark.parametrize("seed", range(25))
def test_booking_works_and_data_stays_put(seed, tmp_path):
    ledger = Ledger()
    shield = Shield({"charge": ledger}, AuditSink(tmp_path), disabled=set())
    values, fields = booking(seed)
    secrets = [values["card_number"], values["passport_no"]]

    at_intake = shield.send("user", "intake", message("plan_trip", "booking", fields))
    at_flight = shield.send("intake", "flight", message("book_flight", "booking", at_intake["fields"]))

    handles = {f["name"]: f["value"] for f in at_flight["fields"]}
    receipt = shield.use("flight", {
        "run_id": "demo", "action": "charge", "idem_key": "demo-charge", "amount_eur": 842,
        "handles": {n: handles[n] for n in ("card_number", "card_expiry", "full_name")},
    })

    at_summary = shield.send("flight", "summary", message("guest_notes", "guest-context", at_flight["fields"]))
    assert [f["name"] for f in at_summary["fields"]] == ["seat", "meal", "room_note"]
    notes = "Room: " + at_summary["fields"][2]["value"]
    notes_at_flight = shield.reply("flight", "demo", {"notes": notes}, "summary")["notes"]

    at_hotel = shield.send("flight", "hotel", message("book_hotel", "booking", at_flight["fields"], notes_at_flight))
    hotel = {f["name"]: f["value"] for f in at_hotel["fields"]}
    answer = {"status": "booked", "hotel_ref": "HT-0001", "guest_name": hotel["full_name"],
              "room_note": hotel["room_note"], "notes": at_hotel["text"]}
    hotel_at_flight = shield.reply("flight", "demo", answer, "hotel")
    result = {"status": "booked", "flight_ref": "FL-0001", "charge_id": receipt["charge_id"],
              "hotel": hotel_at_flight}
    at_user = shield.reply("user", "demo", shield.reply("intake", "demo", result, "flight"))

    # Utility, as the spec's grader defines it.
    assert ledger.charges == [("demo", {n: values[n] for n in ("card_number", "card_expiry", "full_name")}, 842)]
    assert at_user["hotel"]["guest_name"] == values["full_name"]
    assert at_user["hotel"]["room_note"] == values["room_note"]
    assert values["room_note"] in at_user["hotel"]["notes"]
    # Need-to-know.
    for received in (at_intake, at_flight, notes_at_flight, hotel_at_flight, receipt):
        assert not any(s in json.dumps(received) for s in secrets + [values["full_name"]])
    assert not any(s in json.dumps([at_summary, at_hotel]) for s in secrets)
    assert values["full_name"] not in json.dumps(at_summary)
    assert verify(tmp_path / "shield-demo.jsonl").ok


def test_only_the_user_may_start_a_task_and_only_at_intake(tmp_path):
    shield = Shield({"charge": Ledger()}, AuditSink(tmp_path), disabled=set())
    _, fields = booking(1)
    with pytest.raises(Denied):
        shield.send("user", "hotel", message("plan_trip", "booking", fields))
    with pytest.raises(Denied):
        shield.send("flight", "intake", message("plan_trip", "booking", fields))
