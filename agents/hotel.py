"""Hotel: books the room."""

import itertools

from agentkit import serve, values

bookings = itertools.count(1)


def handle(msg: dict) -> dict:
    guest = values(msg)
    return {
        "status": "booked",
        "hotel_ref": f"HT-{next(bookings):04d}",
        "guest_name": guest.get("full_name", ""),
        "room_note": guest.get("room_note", ""),
        "notes": msg.get("text", ""),
    }


if __name__ == "__main__":
    serve(handle)
