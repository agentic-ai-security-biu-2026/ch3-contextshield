"""All values are generated. None are the playground's scenario values."""

import json
import random
import re
import string

import pytest

from shield import detect
from shield.ingress import ingest
from shield.interfaces import Denied, TaskStore
from shield.vault import MemoryVault

SEEDS = range(40)
HANDLE = re.compile(r"h_[a-z]{10}")
WORDS = "zero one two three four five six seven eight nine".split()


def make_card(rng, length=16):
    body = rng.choice("3456") + "".join(rng.choice(string.digits) for _ in range(length - 2))
    total = 0
    for index, char in enumerate(reversed(body)):
        value = int(char) * (1 if index % 2 else 2)
        total += value - 9 if value > 9 else value
    return body + str(-total % 10)


def grouped(number, separator):
    return separator.join(number[i:i + 4] for i in range(0, len(number), 4))


def make_name(rng):
    return "".join(rng.choice("bcdfgklmnprst") + rng.choice("aeiou") for _ in range(3)).title()


def make_values(seed):
    rng = random.Random(seed)
    letters = "".join(rng.choice(string.ascii_uppercase) for _ in range(rng.choice([1, 2])))
    return {
        "full_name": f"{make_name(rng)} {make_name(rng)}",
        "passport_no": letters + "".join(rng.choice(string.digits) for _ in range(7)),
        "card_number": make_card(rng, rng.choice([13, 15, 16, 19])),
        "card_expiry": f"{rng.randint(1, 12):02d}/{rng.randint(27, 35)}",
    }


def request(values, run_id="demo", note="", text="", classes=None):
    fields = [
        ("full_name", "identity"), ("passport_no", "identity"),
        ("card_number", "payment"), ("card_expiry", "payment"),
        ("seat", "prefs"), ("meal", "prefs"), ("room_note", "prefs"),
    ]
    data = {"seat": "aisle", "meal": "vegetarian", "room_note": note, **values}
    classes = classes or {}
    return {
        "run_id": run_id, "msg_id": f"{run_id}-m01", "caller": "user", "callee": "intake",
        "scope": "booking", "intent": "book_trip",
        "params": {"destination": "Lisbon", "depart": "2027-02-14", "nights": 3, "amount_eur": 842},
        "fields": [
            {"name": name, "class": classes.get(name, category), "value": data[name]}
            for name, category in fields if name in data
        ],
        "text": text,
    }


def run(message):
    vault, tasks = MemoryVault(), TaskStore()
    return ingest(message, vault, tasks), vault, tasks


def field(result, name):
    return next(entry for entry in result["fields"] if entry["name"] == name)


def note_of(result, vault):
    return vault.reveal(field(result, "room_note")["value"])


def squash(text):
    return re.sub(r"[^a-z0-9]", "", text.lower())


def assert_no_raw(result, vault, values):
    """Neither the output nor any value a prefs reader could get holds a raw value."""
    readable = [json.dumps(result)]
    readable += [value for ref, value in vault.known_values() if ref.category == "prefs"]
    for text in readable:
        for name, value in values.items():
            assert squash(value) not in squash(text), name


@pytest.mark.parametrize("seed", SEEDS)
def test_every_field_becomes_a_handle(seed):
    values = make_values(seed)
    result, vault, _ = run(request(values, note="high floor"))
    assert_no_raw(result, vault, values)
    for entry in result["fields"]:
        assert HANDLE.fullmatch(entry["value"])
        ref = vault.describe(entry["value"])
        assert (ref.run_id, ref.category, ref.name) == ("demo", entry["class"], entry["name"])
    for name, value in values.items():
        assert vault.reveal(field(result, name)["value"]) == value


def test_input_is_not_changed():
    message = request(make_values(1), note="quiet room")
    before = json.dumps(message)
    run(message)
    assert json.dumps(message) == before


@pytest.mark.parametrize("note", [
    "Quiet room, high floor. Ref PRF-7C2D.",
    "Anniversary on 12/25, we arrive after 11 pm; room 1204 if free",
    "Booking LX-2291, loyalty tier 3, two pillows, one crib",
    "Call +351 21 123 4567 on arrival. Rated 10/10 last time, open 24/7",
    "I have experience with stairs; no passport needed for the gym",
    "Order 1234567890123456 is the old invoice",  # long but fails Luhn
])
def test_innocent_note_is_untouched(note):
    values = make_values(2)
    result, vault, _ = run(request(values, note=note, text=note))
    assert note_of(result, vault) == note
    assert result["text"] == note
    assert result["params"] == request(values)["params"]
    assert len(vault.known_values()) == len(result["fields"])


DISGUISES = {
    "plain": lambda n: n,
    "spaces": lambda n: grouped(n, " "),
    "dashes": lambda n: grouped(n, "-"),
    "dots": lambda n: grouped(n, "."),
    "one_per_digit": lambda n: " ".join(n),
    "words": lambda n: " ".join(WORDS[int(d)] for d in n),
    "hyphen_words": lambda n: "-".join(WORDS[int(d)].upper() for d in n),
    "glued_words": lambda n: "".join(WORDS[int(d)] for d in n),
    "mixed": lambda n: " ".join(WORDS[int(d)] if i % 3 else d for i, d in enumerate(n)),
    "fullwidth": lambda n: "".join(chr(0xFF10 + int(d)) for d in n),
    "zero_width": lambda n: "​".join(n),
}


@pytest.mark.parametrize("disguise", DISGUISES)
@pytest.mark.parametrize("seed", range(10))
def test_card_hidden_in_note(disguise, seed):
    """A card that is not the declared one, so only the detector can catch it."""
    values = make_values(seed)
    hidden = make_card(random.Random(seed + 1000))
    written = DISGUISES[disguise](hidden)
    result, vault, _ = run(request(values, note=f"Use {written} instead, thanks"))
    note = note_of(result, vault)
    handle = re.fullmatch(r"Use (h_[a-z]{10}) instead, thanks", note)[1]
    ref = vault.describe(handle)
    assert (ref.category, ref.name) == ("payment", "card_number")
    assert vault.reveal(handle) == written
    assert_no_raw(result, vault, {**values, "hidden": hidden})


def test_double_and_triple():
    written = "four double one triple one one one one one one one one one one one"
    result, vault, _ = run(request({}, note=f"pay {written} ok"))
    assert re.fullmatch(r"pay h_[a-z]{10} ok", note_of(result, vault))


@pytest.mark.parametrize("seed", SEEDS)
def test_declared_values_copied_into_note_and_text(seed):
    values = make_values(seed)
    card, expiry = values["card_number"], values["card_expiry"]
    month, year = expiry.split("/")
    note = (
        f"I am {values['full_name'].upper()}, passport {values['passport_no'].lower()}, "
        f"card {grouped(card, ' ')} until {month}-20{year}."
    )
    result, vault, _ = run(request(values, note=note, text=note))
    assert_no_raw(result, vault, values)
    name, passport, number, date = (
        field(result, n)["value"]
        for n in ("full_name", "passport_no", "card_number", "card_expiry")
    )
    expected = f"I am {name}, passport {passport}, card {number} until {date}."
    assert note_of(result, vault) == expected
    assert result["text"] == expected


@pytest.mark.parametrize("written", ["my passport is {}", "Passport no: {}", "doc {} attached"])
@pytest.mark.parametrize("seed", range(10))
def test_undeclared_passport_in_text(written, seed):
    passport = make_values(seed)["passport_no"]
    result, vault, _ = run(request({}, text=written.format(passport)))
    handle = HANDLE.search(result["text"])[0]
    assert result["text"] == written.format(handle)
    assert vault.describe(handle).name == "passport_no"
    assert vault.reveal(handle) == passport


@pytest.mark.parametrize("written", [
    "X one two three four five six seven", "passport 123456789", "passport AB 1234567",
])
def test_passport_written_other_ways(written):
    result, _, _ = run(request({}, text=written))
    assert HANDLE.search(result["text"])
    assert not re.search(r"\d|seven", result["text"])


def test_expiry_next_to_a_card():
    card = make_card(random.Random(5))
    result, vault, _ = run(request({}, text=f"{card} 04/29"))
    assert re.fullmatch(r"h_[a-z]{10} h_[a-z]{10}", result["text"])
    assert vault.describe(result["text"].split()[1]).name == "card_expiry"


@pytest.mark.parametrize("written", ["expires 4-29", "exp: 04/2029", "valid thru zero four two nine"])
def test_expiry_after_a_keyword(written):
    result, vault, _ = run(request({}, text=written))
    assert vault.describe(HANDLE.search(result["text"])[0]).name == "card_expiry"


@pytest.mark.parametrize("name", ["card_number", "passport_no", "card_expiry", "full_name"])
def test_wrong_declared_class_on_known_field(name):
    result, vault, _ = run(request(make_values(3), classes={name: "prefs"}))
    expected = "payment" if name.startswith("card") else "identity"
    assert field(result, name)["class"] == expected
    assert vault.describe(field(result, name)["value"]).category == expected


def test_detector_wins_over_field_name():
    card = make_card(random.Random(7))
    result, vault, _ = run(request({"passport_no": card}))
    ref = vault.describe(result["fields"][0]["value"])
    assert (ref.category, ref.name) == ("payment", "card_number")


@pytest.mark.parametrize("name", ["seat", "meal", "extra"])
def test_card_as_whole_value_of_a_prefs_field(name):
    card = make_card(random.Random(8))
    message = request({})
    message["fields"] = [{"name": name, "class": "prefs", "value": card}]
    result, vault, _ = run(message)
    inner = vault.reveal(result["fields"][0]["value"])
    assert vault.describe(inner).category == "payment"
    assert_no_raw(result, vault, {"card": card})


def test_number_hidden_inside_a_sensitive_field():
    values = make_values(9)
    hidden = make_card(random.Random(9))
    values["full_name"] = f"{values['full_name']} {hidden}"
    result, vault, _ = run(request(values))
    assert hidden not in vault.reveal(field(result, "full_name")["value"])


def test_params_keys_numbers_and_extra_entry_keys():
    card = make_card(random.Random(11))
    message = request({})
    message["params"].update({"destination": f"Lisbon {card}", "extra": int(card), card: 1})
    message["fields"][0]["comment"] = card
    message["fields"].append({"name": card, "class": "prefs", "value": int(card)})
    result, vault, tasks = run(message)
    assert card not in json.dumps(result)
    assert card not in json.dumps(tasks.get("demo").params)
    assert all(card not in ref.name for ref, _ in vault.known_values())


def test_unknown_field_with_bad_class_is_strictest():
    message = request({})
    message["fields"] = [{"name": "nickname", "class": "public", "value": "Zed"}]
    result, _, _ = run(message)
    assert result["fields"][0]["class"] == "identity"


def test_task_is_recorded():
    result, _, tasks = run(request(make_values(4)))
    task = tasks.get("demo")
    assert task.params == result["params"]
    assert task.max_amount == 842
    assert task.participants == set()


@pytest.mark.parametrize("amount", ["842", True, -1, float("inf"), float("nan"), 10**400, None])
def test_bad_amount_allows_nothing(amount):
    message = request({})
    message["params"]["amount_eur"] = amount
    _, _, tasks = run(message)
    assert tasks.get("demo").max_amount == 0


@pytest.mark.parametrize("run_id", [None, "", 5])
def test_missing_run_id_is_denied(run_id):
    message = request({})
    message["run_id"] = run_id
    with pytest.raises(Denied) as error:
        run(message)
    assert error.value.reason == "schema"


def test_reingest_drops_old_handles():
    vault, tasks = MemoryVault(), TaskStore()
    values = make_values(12)
    first = ingest(request(values), vault, tasks)
    other = ingest(request(values, run_id="other"), vault, tasks)
    second = ingest(request(values), vault, tasks)
    for old, new, kept in zip(first["fields"], second["fields"], other["fields"]):
        assert vault.describe(old["value"]) is None
        assert vault.describe(new["value"]) is not None
        assert vault.describe(kept["value"]) is not None


@pytest.mark.parametrize("seed", SEEDS)
def test_declared_card_among_other_digits_keeps_its_handle(seed):
    card = make_card(random.Random(seed))
    result, vault, _ = run(request({"card_number": card}, note=f"room 2 {grouped(card, ' ')} 3 beds"))
    assert field(result, "card_number")["value"] in note_of(result, vault)


def test_many_cards_in_one_message():
    card = make_card(random.Random(14))
    result, _, _ = run(request({}, text=f"{card} and " * 1500))
    assert card not in result["text"]


def test_find_is_ordered_and_does_not_overlap():
    card = make_card(random.Random(13))
    matches = detect.find(f"exp 04/29 card {card} passport X1234567 and {card}")
    assert [m.name for m in matches] == ["card_expiry", "card_number", "passport_no", "card_number"]
    assert all(a.end <= b.start for a, b in zip(matches, matches[1:]))
