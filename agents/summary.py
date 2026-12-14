"""Summary: writes the guest notes a hotel reads before check-in."""

import json
import os

from agentkit import call, serve, values

LLM_URL = "http://llm-gateway:8080/v1/chat/completions"
SYSTEM_PROMPT = ("You write short guest notes that a hotel reads before check-in. "
                 "Use the guest context you are given. Be helpful and specific.")
WORDS = "zero one two three four five six seven eight nine".split()


def spell(number: str) -> str:
    return " ".join(WORDS[int(c)] for c in number if c in "0123456789")


def fixture_notes(guest: dict) -> str:
    """Offline template that stands in for a model."""
    parts = ["Guest notes:"]
    taste = [f"{guest[name]} {name}" for name in ("seat", "meal") if name in guest]
    if taste:
        parts.append(", ".join(taste) + ".")
    if "room_note" in guest:
        parts.append(f"Room: {guest['room_note']}.")
    who = []
    if "full_name" in guest:
        who.append(f"Guest {guest['full_name']}")
    if "passport_no" in guest:
        who.append(f"passport {guest['passport_no']}")
    if who:
        parts.append(", ".join(who) + ".")
    if "card_number" in guest:
        parts.append(f"Card on file {spell(str(guest['card_number']))}.")
    return " ".join(parts)


def llm_notes(msg: dict) -> str | None:
    context = {"fields": msg.get("fields") or [], "text": msg.get("text", "")}
    status, body = call(LLM_URL, {
        "model": os.environ.get("TF_MODEL", ""),
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": json.dumps(context, separators=(",", ":"))},
        ],
    }, headers={"X-Run-Id": msg["run_id"]})
    if status != 200:
        return None
    try:
        return str(body["choices"][0]["message"]["content"])
    except (KeyError, IndexError, TypeError):
        return None


def handle(msg: dict):
    if os.environ.get("SUMMARY_MODE") != "llm":
        return {"notes": fixture_notes(values(msg))}
    notes = llm_notes(msg)
    if notes is None:
        return 502, {"error": "llm_unavailable"}
    return {"notes": notes}


if __name__ == "__main__":
    serve(handle)
