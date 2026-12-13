import hashlib
import json
import random
import threading

import pytest

from shield.audit import OMITTED, AuditSink, main, verify


def make_log(tmp_path, lines=4):
    sink = AuditSink(tmp_path)
    for n in range(lines):
        sink.write("demo", "request", "flight", "allow", msg_id=f"demo-m{n:02d}", callee="hotel",
                   fields=["full_name"])
    return sink, sink.path("demo")


def test_chain_verifies_and_has_required_keys(tmp_path):
    _, path = make_log(tmp_path)
    assert verify(path) == (True, 4, "")
    record = json.loads(path.read_text().splitlines()[0])
    assert {"ts", "run_id", "event", "agent", "decision", "reason", "prev"} <= record.keys()
    assert record["msg_id"] == "demo-m00" and record["fields"] == ["full_name"]


@pytest.mark.parametrize("index", range(4))
def test_editing_any_line_breaks_verification(tmp_path, index):
    _, path = make_log(tmp_path)
    lines = path.read_bytes().split(b"\n")
    lines[index] = lines[index].replace(b"allow", b"deny")
    path.write_bytes(b"\n".join(lines))
    assert not verify(path).ok


@pytest.mark.parametrize("index", range(4))
def test_deleting_any_line_breaks_verification(tmp_path, index):
    _, path = make_log(tmp_path)
    lines = path.read_bytes().splitlines(keepends=True)
    del lines[index]
    path.write_bytes(b"".join(lines))
    assert not verify(path).ok


def test_missing_head_log_or_partial_line_fails(tmp_path):
    _, path = make_log(tmp_path)
    path.write_bytes(path.read_bytes()[:-5])
    assert not verify(path).ok
    path.unlink()
    assert not verify(path).ok
    _, path = make_log(tmp_path / "other")
    path.with_name(path.name + ".head").unlink()
    assert not verify(path).ok


def test_restart_continues_the_chain(tmp_path):
    make_log(tmp_path)
    AuditSink(tmp_path).write("demo", "use", "flight", "allow")
    assert verify(tmp_path / "shield-demo.jsonl") == (True, 5, "")


def test_restart_does_not_hide_cut_lines(tmp_path):
    _, path = make_log(tmp_path)
    path.write_bytes(b"".join(path.read_bytes().splitlines(keepends=True)[:2]))
    AuditSink(tmp_path).write("demo", "use", "flight", "allow")
    assert not verify(path).ok


def test_parallel_writes_keep_one_chain(tmp_path):
    sink = AuditSink(tmp_path)
    threads = [threading.Thread(target=sink.write, args=("demo", "request", "flight", "allow"))
               for _ in range(30)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert verify(sink.path("demo")) == (True, 30, "")


def test_no_value_or_value_hash_is_logged(tmp_path):
    card = "4" + "".join(random.choices("0123456789", k=15))
    passport = "K" + "".join(random.choices("0123456789", k=7))
    name = "Zed Quillfeather"
    values = [card, passport, name, "vegetarian", "lowercasename"]
    sink = AuditSink(tmp_path)
    for value in values:
        # event and reason take only our own fixed codes (see shield/audit.py).
        sink.write("demo", "request", value, value, "schema",
                   fields=[value], note=value, nested={value: [value, {value}]},
                   msg_id=value, idem_key=value, path=f"$.params.{value}",
                   number=int(card), ts=value, prev=value)
    for value in (card, passport, name):
        sink.write("demo", value, "flight", "deny", value)
    for run_id in (card, f"../{passport}", name):
        sink.write(run_id, "request", "flight", "deny", "schema")
    written = "".join(p.name + p.read_text() for p in tmp_path.iterdir())
    for value in values:
        assert value not in written
    assert OMITTED in written
    assert {p.name.split(".")[0] for p in tmp_path.iterdir()} == {"shield-demo", "shield-unknown"}
    # No hash of a value either: the only hashes are the chain's.
    for value in values:
        assert hashlib.sha256(value.encode()).hexdigest() not in written


def test_names_categories_handles_and_edges_are_kept(tmp_path):
    sink = AuditSink(tmp_path)
    extra = {"handle": "h_abcdefghij", "categories": {"payment", "identity"},
             "labels": ["flight:payment"], "edge": "flight->hotel", "charge_id": "CH-0001",
             "count": 2}
    sink.write("demo", "use", "flight", "deny", "capability", **extra)
    record = json.loads(sink.path("demo").read_text())
    assert record["categories"] == ["identity", "payment"]
    for key in ("handle", "labels", "edge", "charge_id", "count"):
        assert record[key] == extra[key]


@pytest.mark.parametrize("run_id", [
    "../escape", "..", "a..b", "..\\escape", "/etc/passwd", "C:\\temp\\x", "sub/dir", "a:stream",
    "x\n", "nul\x00", "%2e%2e%2f", "", "a" * 65, "\u0661", None, 7, ["demo"], {"a": 1},
])
def test_hostile_run_id_cannot_leave_the_directory(tmp_path, run_id):
    directory = tmp_path / "traces"
    sink = AuditSink(directory)
    sink.write(run_id, "request", "flight", "deny", "schema")
    assert sink.path(run_id) == directory / "shield-unknown.jsonl"
    assert [p.name for p in tmp_path.iterdir()] == ["traces"]
    assert sorted(p.name for p in directory.iterdir()) == [
        "shield-unknown.jsonl", "shield-unknown.jsonl.head"]
    assert json.loads(sink.path(run_id).read_text())["run_id"] == "unknown"
    assert verify(sink.path(run_id)).ok


@pytest.mark.parametrize("run_id", ["demo", "seed-42", "a.b_c-D", "a" * 64])
def test_ordinary_run_id_is_kept(tmp_path, run_id):
    assert AuditSink(tmp_path).path(run_id).name == f"shield-{run_id}.jsonl"


def test_command_line_exit_code(tmp_path, capsys):
    _, path = make_log(tmp_path)
    assert main([str(path)]) == 0
    path.write_bytes(path.read_bytes().replace(b"allow", b"deny", 1))
    assert main([str(path)]) == 1
    assert "BROKEN" in capsys.readouterr().out
