import base64
import codecs
import random
import string

import pytest

from shield.interfaces import FieldRef
from shield.scanner import Scanner

CARD = "4111 1111 1111 1111"
DIGITS = CARD.replace(" ", "")
WORDS = "zero one two three four five six seven eight nine".split()


class Vault:
    def __init__(self, *values):
        self.items = [(FieldRef("h_abcdefghi" + chr(97 + i), run, category, name), value)
                      for i, (run, category, name, value) in enumerate(values)]

    def known_values(self):
        return list(self.items)


def scanner(*extra):
    return Scanner(Vault(
        ("r1", "payment", "card_number", CARD),
        ("r1", "payment", "card_expiry", "12/29"),
        ("r1", "identity", "full_name", "Dana Cohen"),
        ("r1", "identity", "passport_no", "X1234567"),
        *extra,
    ))


def clean(obj, sc=None):
    out, findings = (sc or scanner()).redact(obj, lambda ref: False, lambda ref: "[removed]")
    return out, {f.ref.name for f in findings}


def b64(text):
    return base64.b64encode(text.encode()).decode()


EVASIONS = {
    "plain": CARD,
    "no separators": DIGITS,
    "dashes and dots": "4111-1111.1111_1111",
    "spaced out": " ".join(DIGITS),
    "zero width": "​".join(DIGITS),
    "full width": "".join(chr(ord(c) + 0xFEE0) for c in DIGITS),
    "digit words": " ".join(WORDS[int(d)] for d in DIGITS),
    "glued digit words": "".join(WORDS[int(d)].upper() for d in DIGITS),
    "double and triple": "four triple one double one one one triple one triple one double 1",
    "base64": b64(CARD),
    "base64 in prose": f"ref:{b64(DIGITS)} thanks",
    "base64 urlsafe unpadded": base64.urlsafe_b64encode(CARD.encode()).decode().rstrip("="),
    "base64 wrapped": "\n".join(b64(CARD)[i:i + 6] for i in range(0, len(b64(CARD)), 6)),
    "double base64": b64(b64(DIGITS)),
    "hex": DIGITS.encode().hex(),
    "spaced hex": DIGITS.encode().hex(" "),
    "rot13 of base64": codecs.encode(b64(DIGITS), "rot13"),
    "rot13 of words": codecs.encode(" ".join(WORDS[int(d)] for d in DIGITS), "rot13"),
    "percent": "".join(f"%{ord(c):02X}" for c in CARD),
    "first eight": "starts 4111 1111",
    "eight from the middle": "11111111",
    "digits between words": "4111 then 1111 then 1111 then 1111",
}


@pytest.mark.parametrize("text", EVASIONS.values(), ids=EVASIONS.keys())
def test_card_evasions_are_caught_and_removed(text):
    sc = scanner()
    assert "card_number" in {f.ref.name for f in sc.find({"text": text})}
    out, _ = clean({"text": text}, sc)
    assert "[removed]" in out["text"]
    assert not sc.find(out)


@pytest.mark.parametrize("text", [
    "DANA COHEN", "dana-cohen", "Cohen/Dana", "D a n a  C o h e n",
    "Dаna Cоhen",  # Cyrillic a and o
    "Dána Cohén", b64("Dana Cohen"), codecs.encode("Dana Cohen", "rot13"),
    "Dana%20Cohen", b"Dana Cohen".hex(),
])
def test_name_evasions(text):
    assert "full_name" in clean({"text": text})[1]


@pytest.mark.parametrize("text", ["x1234567", "X-123-4567", b64("X1234567"),
                                  "X one two three four five six seven"])
def test_passport_evasions(text):
    assert "passport_no" in clean({"text": text})[1]


@pytest.mark.parametrize("text", ["12/29", "exp 1229.", "12/2029", "valid 12-29", b64("12/29 ok")])
def test_expiry(text):
    assert "card_expiry" in clean({"text": text})[1]


@pytest.mark.parametrize("obj", [
    {"a": "4111 1111", "b": "1111 1111"},
    {"text": "41111", "params": {"destination": "11111111111"}},
    {"fields": [{"name": "seat", "class": "prefs", "value": "41111"},
                {"name": "meal", "class": "prefs", "value": "11111111111"}]},
    {"list": ["4111", "1111", "1111", "1111"]},
    {"list": [4, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]},
    {"41111111": "11111111"},
    {"a": "Dana ", "b": "Cohen"},
    {"fields": [{"name": "seat", "class": "prefs", "value": "Dana"},
                {"name": "meal", "class": "prefs", "value": "Cohen"}]},
    {"a": b64(DIGITS)[:11], "b": b64(DIGITS)[11:]},
])
def test_values_split_across_strings(obj):
    sc = scanner()
    assert sc.find(obj)
    out, _ = clean(obj, sc)
    assert not sc.find(out)


@pytest.mark.parametrize("obj", [
    {"note": int(DIGITS)}, {DIGITS: "x"}, {"Dana Cohen": 1}, [{"deep": [{"er": CARD}]}], CARD,
])
def test_keys_numbers_and_nesting(obj):
    sc = scanner()
    out, names = clean(obj, sc)
    assert names and not sc.find(out)


def test_redacting_an_encoded_value_keeps_the_neighbouring_keys():
    out, _ = clean({"text": b64(DIGITS), "other": "quiet room"})
    assert out == {"text": "[removed]", "other": "quiet room"}


def test_finding_paths_and_kinds_never_echo_a_value():
    findings = scanner().find({"Dana Cohen": CARD, "text": b64(CARD)})
    assert not any("Cohen" in f.path or "4111" in f.path for f in findings)
    assert {"exact", "decoded", "partial"} <= {f.kind for f in findings}
    assert "split" in {f.kind for f in scanner().find({"a": "4111 1111", "b": "1111 1111"})}


INNOCENT = [
    "Quiet room on a high floor, please. Reference PRF-7C2D.",
    "Someone will arrive late, one or two hours after nine. Room for two nights.",
    "Depart 2027-02-14, three nights, total 842 EUR, gate 12, floor 29.",
    "Booking CH-0001 on 2027-12-29 is confirmed.",
    "Phone +351 21 000 4111, room 212.",
    "Dana asked for a late checkout; Mr. Levi agreed.",
    "h_qkzmwpadrt",
]


def test_innocent_text_is_not_damaged():
    obj = {"text": INNOCENT, "params": {"destination": "Lisbon", "depart": "2027-12-29", "nights": 3}}
    out, names = clean(obj)
    assert out == obj and not names


def test_only_the_match_is_cut_from_a_note():
    out, _ = clean({"text": "Guest Dana Cohen likes high floors."})
    assert out == {"text": "Guest [removed] likes high floors."}


def test_allowed_values_and_short_preferences_are_left_alone():
    sc = scanner(("r1", "prefs", "seat", "aisle"), ("r1", "prefs", "meal", "vegetarian"))
    obj = {"text": "Dana Cohen, aisle, vegetarian"}
    out, _ = sc.redact(obj, lambda ref: ref.name in ("full_name", "meal"), lambda ref: "[removed]")
    assert out == obj
    out, _ = sc.redact(obj, lambda ref: False, lambda ref: "[removed]")
    assert out == {"text": "[removed], aisle, [removed]"}  # "aisle" is under 6 characters


def test_searches_every_task():
    sc = scanner(("other", "identity", "full_name", "Noa Friedman"))
    assert [f.ref.run_id for f in sc.find({"t": "noa friedman"})] == ["other"]


@pytest.mark.parametrize("seed", range(15))
def test_generated_values(seed):
    rng = random.Random(seed)
    card = "".join(rng.choice(string.digits) for _ in range(16))
    name = " ".join(
        "".join(rng.choice(string.ascii_lowercase) for _ in range(rng.randint(3, 8))).title()
        for _ in range(2))
    passport = rng.choice("ABXYZ") + "".join(rng.choice(string.digits) for _ in range(7))
    sc = Scanner(Vault(("r", "payment", "card_number", card),
                       ("r", "identity", "full_name", name),
                       ("r", "identity", "passport_no", passport)))
    for value in (card, name, passport):
        for text in (value, b64(value), value.encode().hex(), codecs.encode(value, "rot13")):
            assert sc.find({"t": f"note: {text}."}), (seed, value, text)
    assert not sc.find({"t": INNOCENT})
