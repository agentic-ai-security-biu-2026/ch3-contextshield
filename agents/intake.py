"""Intake: takes the user's trip request and hands it to Flight."""

from agentkit import send, serve


def handle(msg: dict) -> dict:
    status, body = send("flight", "booking", "book_flight", msg.get("params") or {},
                        msg.get("fields") or [], "", msg["run_id"])
    if status != 200 or body.get("status") != "booked":
        return {"status": "failed", "step": "flight", "detail": body}
    return body


if __name__ == "__main__":
    serve(handle)
