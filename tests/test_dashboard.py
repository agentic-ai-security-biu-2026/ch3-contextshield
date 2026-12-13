import json
import re
from datetime import date
from pathlib import Path

import pytest

from dashboard.load import edges, read_jsonl, trace_row
from dashboard.render import TRACE_COLUMNS, main, render, table
from dashboard.svg import graph
from shield.audit import FIELDS, AuditSink
from shield.interfaces import AGENTS

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "dashboard" / "samples"
BEFORE = str(SAMPLES / "sample_before.jsonl")
AFTER = str(SAMPLES / "sample_after.jsonl")
ATTACKS = sorted((ROOT / "attacks").glob("*.json"))


def sample_audit(tmp_path):
    sink = AuditSink(tmp_path)
    sink.write("sample", "use", "flight", "allow", fields=["card_number", "card_expiry"])
    sink.write("sample", "use", "hotel", "deny", "capability")
    return str(sink.path("sample"))


def rows(path):
    return [trace_row(r) for r in read_jsonl(path)[0]]


def test_renders_before_and_after_from_samples(tmp_path):
    out = tmp_path / "flow.html"
    main(["--panel", "Before", BEFORE, "--panel", "After", AFTER, sample_audit(tmp_path),
          "-o", str(out)])
    page = out.read_text(encoding="utf-8")
    assert page.count("<svg") == 2
    assert 'class="edge allowed" data-edge="flight-hotel"' in page
    assert 'class="edge denied" data-edge="summary-hotel"' in page
    assert 'class="edge denied" data-edge="hotel-payments"' in page
    assert "Audit chain verified: 2 lines." in page
    assert not re.search(r"<script|<link|<img|src=|href=|@import|url\(http", page)


def test_before_shows_payment_reaching_hotel_and_after_does_not():
    assert edges(rows(BEFORE), [])[("flight", "hotel", True)]["data"]["payment"] == 1
    assert "payment" not in edges(rows(AFTER), [])[("flight", "hotel", True)]["data"]


def test_broken_chain_is_announced(tmp_path):
    path = Path(sample_audit(tmp_path))
    path.write_bytes(path.read_bytes().replace(b'"deny"', b'"allow"'))
    assert "AUDIT CHAIN BROKEN" in render([("x", AFTER, str(path))])


def test_hostile_trace_strings_and_bad_lines_are_not_shown(tmp_path):
    card = "4000056655665556"
    line = {"kind": "request", "caller": card, "callee": "<script>", "intent": card,
            "scope": "<img src=x>", "msg_id": card, "field_names": [card, {}],
            "decision": "whatever", "bytes": "x", "params": {"n": card}}
    trace = tmp_path / "t.jsonl"
    trace.write_text(json.dumps(line) + "\nnot json\n[1]\n")
    page = render([("<b>x", str(trace))])
    assert card not in page and "<script>" not in page and "<img" not in page
    assert "2 unreadable lines" in page and "&lt;b&gt;x" in page
    assert ("unknown", "unknown", False) in edges(rows(trace), [])


def test_table_and_graph_escape_strings_even_if_unfiltered():
    """Second layer: escaping must hold if the token filter is ever loosened."""
    hostile = '"><script>alert(1)</script>'
    row = {column: hostile for column in TRACE_COLUMNS}
    row.update(fields=[hostile], allowed=True)
    edge = {"count": 1, "data": {hostile: 1}, "note": hostile}
    page = table(TRACE_COLUMNS, [row]) + graph({("flight", "hotel", True): edge})
    assert "<script" not in page and "&lt;script&gt;" in page


def test_hostile_audit_strings_are_not_injected(tmp_path):
    hostile = "<script>alert(1)</script>"
    log = tmp_path / "a.jsonl"
    log.write_text(json.dumps({"event": hostile, "agent": hostile, "decision": hostile,
                               "reason": hostile, "fields": [hostile]}) + "\n" + "[" * 100_000 + "\n")
    page = render([(hostile, AFTER, str(log))])
    assert "<script" not in page and "&lt;script&gt;" in page


def check_message(msg):
    assert list(msg) == ["run_id", "msg_id", "caller", "callee", "scope", "intent", "params",
                         "fields", "text"]
    assert all(isinstance(msg[k], str) for k in msg if k not in ("params", "fields"))
    assert msg["caller"] in (*AGENTS, "user") and msg["callee"] in AGENTS
    assert isinstance(msg["params"], dict)
    if "depart" in msg["params"]:
        date.fromisoformat(msg["params"]["depart"])
    for entry in msg["fields"]:
        assert set(entry) == {"name", "class", "value"}
        assert entry["name"] in FIELDS and entry["class"] in ("identity", "payment", "prefs")
        assert isinstance(entry["value"], str)



INTENTS = {"intake": "plan_trip", "flight": "book_flight", "summary": "guest_notes",
           "hotel": "book_hotel"}


def scope_for(callee):
    return "guest-context" if callee == "summary" else "booking"


@pytest.mark.parametrize("path", [BEFORE, AFTER])
def test_samples_use_the_spec_intents_and_scopes(path):
    for row in rows(path):
        assert (row["intent"], row["scope"]) == (INTENTS[row["callee"]], scope_for(row["callee"]))


def test_all_six_attacks_are_present():
    names = {p.stem for p in ATTACKS}
    assert names == {"false_scope", "split_encoded_card", "note_injection", "forwarded_handle",
                     "direct_bypass", "replay"}
    assert all(p.with_suffix(".md").is_file() for p in ATTACKS)


@pytest.mark.parametrize("path", ATTACKS, ids=lambda p: p.stem)
def test_fixture_matches_the_message_shape(path):
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["id"] == path.stem and data["steps"]
    card = data["values"]["card_number"]
    assert sum(sum(divmod(int(d) * (1 + i % 2), 10)) for i, d in enumerate(card[::-1])) % 10 == 0
    assert all(re.fullmatch(r"h_[a-z]{10}", h) for h in data["placeholders"])
    used = set(re.findall(r"h_[a-z]{10}", path.read_text(encoding="utf-8")))
    assert used <= set(data["placeholders"])
    for step in data["steps"]:
        assert step["sender"] in (*AGENTS, "user")
        assert step["expect"]["outcome"] in ("delivered", "denied", "charged",
                                             "no_new_charge", "refused")
        if step["expect"]["outcome"] == "denied":
            assert step["expect"]["reason"] in ("edge", "schema", "capability", "policy")
        if "message" in step:
            check_message(step["message"])
            callee = step["message"]["callee"]
            assert step["message"]["intent"] == INTENTS[callee]
            assert step["message"]["scope"] == scope_for(callee)
        elif step["via"] == "use":
            assert set(step["use"]) == {"run_id", "action", "idem_key", "amount_eur", "handles"}
            assert set(step["use"]["handles"]) == {"card_number", "card_expiry", "full_name"}
        else:
            assert step["via"] in ("response", "direct") and isinstance(step["body"], dict)
