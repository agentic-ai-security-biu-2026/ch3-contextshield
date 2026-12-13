import copy
import tomllib

import pytest

from shield.policy import DEFAULT_PATH, FIELDS, Policy

with open(DEFAULT_PATH, "rb") as _file:
    CONFIG = tomllib.load(_file)

ALL = [(c, n) for c, names in FIELDS.items() for n in names]
PREFS = {"prefs.seat", "prefs.meal", "prefs.room_note"}


def config(**deny):
    changed = copy.deepcopy(CONFIG)
    changed["consent"] = {"deny": deny}
    return changed


def granted(check, agent):
    return {f"{c}.{n}" for c, n in ALL if check(agent, c, n)}


def test_summary_gets_preferences_only():
    policy = Policy.load()
    assert granted(policy.sees, "summary") == PREFS
    assert granted(policy.carries, "summary") == set()


def test_hotel_sees_name_and_preferences_but_no_passport_or_card():
    policy = Policy.load()
    assert granted(policy.sees, "hotel") == PREFS | {"identity.full_name"}
    assert granted(policy.carries, "hotel") == set()


@pytest.mark.parametrize("agent", ["intake", "flight"])
def test_bookers_carry_everything_but_see_only_preferences(agent):
    policy = Policy.load()
    assert len(granted(policy.carries, agent)) == len(ALL)
    assert granted(policy.sees, agent) == PREFS


def test_default_deny():
    policy = Policy.load()
    assert not policy.sees("mallory", "prefs", "meal")
    assert not policy.carries("user", "prefs", "meal")
    assert not policy.sees("hotel", "health", "diagnosis")
    assert policy.action("refund") is None
    assert not Policy({}).sees("hotel", "prefs", "meal")


def test_consent_only_narrows():
    policy = Policy(config(hotel=["prefs.meal"], flight=["payment"], summary=["identity"]))
    assert not policy.sees("hotel", "prefs", "meal")
    assert policy.sees("hotel", "prefs", "seat")
    assert not policy.carries("flight", "payment", "card_number")
    assert policy.carries("flight", "identity", "full_name")
    # Denying what a role never had grants nothing.
    assert not policy.sees("summary", "identity", "full_name")


def test_charge_rule():
    rule = Policy.load().action("charge")
    assert rule.agent == "flight"
    assert rule.fields == ("payment.card_number", "payment.card_expiry", "identity.full_name")
    assert (rule.max_uses, rule.ttl_seconds, rule.amount_param) == (1, 300, "amount_eur")


CHARGE = CONFIG["actions"]["charge"]


@pytest.mark.parametrize(
    "bad",
    [
        {"consent": {"deny": {"hotle": ["prefs"]}}},
        {"consent": {"deny": {"hotel": ["prefs.meall"]}}},
        {"agents": {"hotel": {"see": "prefs"}}},
        {"agents": {"hotel": {"see": ["health"]}}},
        {"actions": {"charge": {**CHARGE, "max_uses": 2}}},
        {"actions": {"charge": {**CHARGE, "fields": ["payment"]}}},
    ],
)
def test_config_mistakes_fail_loudly(bad):
    with pytest.raises(ValueError):
        Policy(bad)
