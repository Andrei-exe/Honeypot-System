"""services/copilot.py: every intent answers with the documented shape, on full, empty and null data."""

import pytest

import fake_data
from services.copilot import answer_query
from services.engine_client import EngineError

QUERIES = [
    "", "   ", "help", "?", "ajutor", "summary", "rezumat", "status", "top attackers", "cine ataca",
    "honeytokens", "hostapd", "mirai", "botnet", "miner", "xmrig", "credentials", "parole", "T1110",
    "t1059.004", "T9999", "45.142.120.11", "block 103.77.1.9", "ban 999.1.1.1", "random words",
    "<script>alert(1)</script>", "x" * 300, "\u0219\u021b\U0001F4A3",
]


def check_shape(res):
    assert set(res) == {"reply", "facts", "code", "actions"}
    assert isinstance(res["reply"], str) and res["reply"]
    assert isinstance(res["facts"], list) and isinstance(res["actions"], list)
    for f in res["facts"]:
        assert set(f) == {"label", "value"} and isinstance(f["value"], str)
    for a in res["actions"]:
        assert {"label", "type", "value"} <= set(a)
        assert a["type"] in {"inspect_ip", "dsl", "view", "copy"}
    assert res["code"] is None or isinstance(res["code"], str)


@pytest.mark.parametrize("query", QUERIES)
def test_normal_data(fake_engine, query):
    check_shape(answer_query(query))


@pytest.mark.parametrize("routes", [fake_data.empty_routes, fake_data.null_routes], ids=["empty", "nulls"])
@pytest.mark.parametrize("query", QUERIES)
def test_empty_and_null_data(fake_engine, routes, query):
    fake_engine.routes = routes()
    check_shape(answer_query(query))


def test_ip_query_with_block_intent(fake_engine):
    res = answer_query("please block 45.142.120.11 now")
    assert res["reply"].startswith("Profile for 45.142.120.11: risk score 90, 3 alert(s) across 1 session(s) on SSH.")
    assert "iptables -I INPUT -s 45.142.120.11 -j DROP" in res["code"]
    assert {"label": "ALERTS / SESS", "value": "3 / 1"} in res["facts"]
    assert any(a["type"] == "copy" for a in res["actions"])
    assert fake_engine.calls[-1] == "/api/attackers/45.142.120.11"


def test_ip_unknown_to_engine(fake_engine):
    fake_engine.routes["/api/attackers/"] = (404, {"error": "nu stim nimic"})
    res = answer_query("block 1.2.3.4")
    assert "No telemetry profile" in res["reply"] and res["code"]


def test_invalid_ip_is_not_used():
    res = answer_query("what about 999.999.1.1 and T1110")
    assert res["reply"].startswith("T1110")


def test_top_attackers_empty(fake_engine):
    fake_engine.routes = fake_data.empty_routes()
    assert "No attacking IPs" in answer_query("top attackers")["reply"]


def test_honeytokens_counted(fake_engine):
    res = answer_query("honeytoken")
    assert res["facts"][0] == {"label": "HONEYTOKEN HITS", "value": "1"}


def test_engine_down_raises_engine_error(fake_engine):
    fake_engine.set_all(ConnectionRefusedError("refused"))
    with pytest.raises(EngineError):
        answer_query("summary")
    check_shape(answer_query("help"))       # offline answers still work
    check_shape(answer_query("T1110"))


@pytest.mark.parametrize("profile", [
    {"sessions": [1, 2], "alerts": [1], "score": 5},          # list-shaped (older) profile
    {"sessions": True, "total_alerts": None, "threat_score": "x", "commands": None, "login_attempts": 10 ** 12},
    {},
])
def test_ip_query_odd_profiles(fake_engine, profile):
    fake_engine.routes["/api/attackers/"] = profile
    check_shape(answer_query("1.2.3.4"))
