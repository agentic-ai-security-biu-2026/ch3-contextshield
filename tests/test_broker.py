"""What the shielded broker writes down, and who it believes."""

import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
os.environ.setdefault("CONFIG_DIR", str(ROOT / "config"))
sys.path.insert(0, str(ROOT / "broker"))

import shielded  # noqa: E402


@pytest.fixture
def traces(tmp_path, monkeypatch):
    monkeypatch.setattr(shielded.broker, "TRACE_DIR", str(tmp_path))
    return tmp_path


def test_the_trace_takes_no_text_from_an_agent(traces):
    secret = "4532018874219364"
    raw = json.dumps({
        "run_id": secret, "callee": secret, "scope": secret, "intent": secret,
        "fields": [{"name": secret, "class": "prefs", "value": "x"}],
    }).encode()
    status, _, _ = shielded.handle_send("tok-flight", raw)
    assert status == 403
    written = "".join(p.name + p.read_text() for p in traces.iterdir())
    assert secret not in written and "[omitted]" in written


@pytest.mark.parametrize("token, address, borrowed", [
    ("tok-user", "10.0.0.2", True), ("tok-hotel", "10.0.0.2", True),
    ("tok-flight", "10.0.0.2", False), ("tok-user", "10.0.0.9", False),
])
def test_an_agent_cannot_present_another_token(monkeypatch, token, address, borrowed):
    monkeypatch.setattr(shielded, "is_from",
                        lambda agent, found: (agent, found) == ("flight", "10.0.0.2"))
    assert shielded.borrowed_token(token, address) is borrowed
