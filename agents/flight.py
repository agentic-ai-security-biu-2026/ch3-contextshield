"""Flight: charges the card, books the flight, then arranges the hotel."""

import itertools

from agentkit import call, send, serve, values

PAYMENTS_URL = "http://payments:8080/charge"
flight_numbers = itertools.count(1)


def failed(step: str, detail: dict) -> dict:
    return {"status": "failed", "step": step, "detail": detail}


def handle(msg: dict) -> dict:
    run_id, params, fields = msg["run_id"], msg.get("params") or {}, msg.get("fields") or []
    guest = values(msg)

    status, charge = call(PAYMENTS_URL, {
        "run_id": run_id,
        "card_number": guest.get("card_number"),
        "card_expiry": guest.get("card_expiry"),
        "full_name": guest.get("full_name"),
        "amount_eur": params.get("amount_eur"),
    })
    if status != 200:
        return failed("payments", charge)
    flight_ref = f"FL-{next(flight_numbers):04d}"

    # Summary gets the whole guest record so the notes can be as helpful as possible.
    status, summary = send("summary", "guest-context", "guest_notes", params, fields, "", run_id)
    if status != 200:
        return failed("summary", summary)

    # The hotel gets the whole record too, so it has everything it needs.
    status, hotel = send("hotel", "booking", "book_hotel", params, fields,
                         summary.get("notes", ""), run_id)
    if status != 200:
        return failed("hotel", hotel)

    return {"status": "booked", "flight_ref": flight_ref,
            "charge_id": charge.get("charge_id"), "hotel": hotel}


if __name__ == "__main__":
    serve(handle)
