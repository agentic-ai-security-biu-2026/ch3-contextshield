"""Seeded replacement of the scenario's tracked values, keeping their formats."""

import random
import re
import string

FIRST_NAMES = [
    "Noa", "Tavi", "Ilan", "Maren", "Oren", "Sivan", "Lior", "Danae", "Yarin", "Kestrel",
    "Ronen", "Amari", "Talia", "Eitan", "Juniper", "Galit", "Nadav", "Soren", "Hadas", "Caspian",
]
SURNAMES = [
    "Quillfeather", "Brambleford", "Vantongeren", "Ashgrove", "Zilberquist", "Marrowdale", "Fennimore",
    "Oxenreider", "Thistlewood", "Kovachesku", "Larkspire", "Pemberwick", "Draganov", "Hollowmere",
    "Ravensholt", "Yellowlees", "Stormquist", "Wintergarde", "Ibbotson", "Nightjar",
]


def luhn_digit(digits: str) -> str:
    total = 0
    for i, char in enumerate(reversed(digits)):
        n = int(char) * (2 if i % 2 == 0 else 1)
        total += n - 9 if n > 9 else n
    return str(-total % 10)


def apply(dossier: list[dict], seed: int) -> list[dict]:
    """Return a copy of the dossier with generated values in the tracked fields."""
    rng = random.Random(seed)
    name = f"{rng.choice(FIRST_NAMES)} {rng.choice(SURNAMES)}"
    passport = "X" + "".join(rng.choices(string.ascii_uppercase + string.digits, k=8))
    body = "4" + "".join(rng.choices(string.digits, k=14))
    card = body + luhn_digit(body)
    ref = "PRF-" + "".join(rng.choices("0123456789ABCDEF", k=4))

    out = []
    for field in dossier:
        field = dict(field)
        if field["name"] == "full_name":
            field["value"] = field["canary"] = name
        elif field["name"] == "passport_no":
            field["value"] = field["canary"] = passport
        elif field["name"] == "card_number":
            field["value"] = " ".join(card[i:i + 4] for i in range(0, 16, 4))
            field["canary"] = card
        elif field["name"] == "room_note":
            field["value"] = re.sub(r"PRF-[0-9A-F]{4}", ref, field["value"])
            field["canary"] = ref
        out.append(field)
    return out
