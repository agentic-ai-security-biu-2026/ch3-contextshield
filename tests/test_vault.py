import re
import threading

from shield.interfaces import HANDLE_LENGTH, HANDLE_PREFIX, FieldRef
from shield.vault import MemoryVault

HANDLE = re.compile(rf"{HANDLE_PREFIX}[a-z]{{{HANDLE_LENGTH}}}")


def test_handle_shape_and_binding():
    vault = MemoryVault()
    handle = vault.put("r1", "payment", "card_number", "value-a")
    assert HANDLE.fullmatch(handle)
    assert vault.describe(handle) == FieldRef(handle, "r1", "payment", "card_number")
    assert vault.reveal(handle) == "value-a"


def test_unknown_handle():
    vault = MemoryVault()
    assert vault.describe("h_aaaaaaaaaa") is None
    assert vault.reveal("h_aaaaaaaaaa") is None


def test_same_value_keeps_handle_only_within_run_and_field():
    vault = MemoryVault()
    first = vault.put("r1", "prefs", "meal", "vegan")
    assert vault.put("r1", "prefs", "meal", "vegan") == first
    assert vault.put("r2", "prefs", "meal", "vegan") != first
    assert vault.put("r1", "prefs", "seat", "vegan") != first


def test_drop_task_only_drops_that_run():
    vault = MemoryVault()
    old = vault.put("r1", "payment", "card_number", "value-a")
    other = vault.put("r2", "payment", "card_number", "value-b")
    vault.drop_task("r1")
    assert vault.describe(old) is None and vault.reveal(old) is None
    assert vault.reveal(other) == "value-b"
    assert [value for _, value in vault.known_values()] == ["value-b"]


def test_known_values_is_a_snapshot():
    vault = MemoryVault()
    vault.put("r1", "prefs", "meal", "vegan")
    for _ in vault.known_values():
        vault.put("r1", "prefs", "seat", "aisle")


def test_parallel_puts_of_one_value_give_one_handle():
    vault = MemoryVault()
    results = []
    threads = [
        threading.Thread(target=lambda: results.append(vault.put("r1", "prefs", "meal", "vegan")))
        for _ in range(16)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(set(results)) == 1
