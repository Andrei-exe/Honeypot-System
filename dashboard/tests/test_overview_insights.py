"""Overview aggregates (services/overview_insights.py) and their place in /api/v1/overview."""

import math

import pytest

import fake_data
from conftest import assert_no_leak, assert_security_headers
from services.normalizer import normalize_alert
from services.overview_insights import NICE_STEPS, build_insights, latest_replay_session, parse_ts

NOW = parse_ts("2026-12-21T12:00:00Z")
INSIGHT_KEYS = {"now", "first_ts", "last_ts", "hero", "protocols", "volume", "bars_fine", "hours", "sankey", "malware",
                "tarpit", "latest_replay"}


def _iso(ts):
    from datetime import datetime, timezone
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _alerts(stamps, proto="SSH", sev="LOW", **extra):
    out = []
    for i, ts in enumerate(stamps):
        a = {"alert_id": f"{len(out)}-{ts}", "timestamp": _iso(ts), "protocol": proto, "severity": sev,
             "source_ip": f"10.0.0.{i % 200}", "session_id": f"s{i}", "event_type": "login_attempt",
             "alert_reason": "x", "recommendation": "", "score": 1}
        a.update(extra)
        out.append(normalize_alert(a, i))
    return out


def overview(client):
    resp = client.get("/api/v1/overview")
    assert_security_headers(resp)
    assert_no_leak(resp)
    assert resp.status_code == 200
    return resp.get_json()


# --- through the API ----------------------------------------------------------------------------------

def test_overview_has_insights(client, fake_engine):
    ins = overview(client)["insights"]
    assert set(ins) == INSIGHT_KEYS
    assert ins["hero"]["count"] == 7
    assert [p["key"] for p in ins["protocols"]] == ["SSH", "TELNET", "HTTP", "FTP"]
    assert ins["volume"]["auto"]["count"] == 7 and sum(ins["volume"]["auto"]["all"]) == 7
    assert sum(h[1] for h in ins["hours"]) <= 7


def test_overview_sankey(client, fake_engine):
    sk = overview(client)["insights"]["sankey"]
    left = [n["label"] for n in sk["left"]]
    right = [n["label"] for n in sk["right"]]
    assert {"SSH", "Telnet", "HTTP", "Tarpit"} <= set(left)
    assert right == [s for s in ("Probe", "Login", "Recon", "Download", "Persist") if s in right]
    assert "Persist" in right  # s-b reached "persistenta"
    assert sum(f["value"] for f in sk["flows"]) == sk["total"] == 4  # one per session, HTTP session counted once
    for f in sk["flows"]:
        assert 0 <= f["from"] < len(left) and 0 <= f["to"] < len(right)


def test_overview_malware_tarpit_replay(client, fake_engine):
    ins = overview(client)["insights"]
    items = ins["malware"]["items"]
    assert items and items[0]["name"] == "mirai.arm7"
    assert items[0]["sha256"] == fake_data.SHA  # lower-cased, validated
    assert items[0]["count"] == 1  # session download + alert download = the same file once
    assert ins["tarpit"]["sessions"] == 1 and ins["tarpit"]["ports"] == [2323]
    replay = ins["latest_replay"]
    assert replay and replay["session_id"] in ("s-a", "s-b") and replay["commands"]
    assert all(a["session_id"] == replay["session_id"] for a in replay["related_alerts"])


@pytest.mark.parametrize("routes", [fake_data.empty_routes, fake_data.null_routes, fake_data.null_field_routes],
                         ids=["empty", "null-containers", "null-fields"])
def test_overview_insights_empty(client, fake_engine, routes):
    fake_engine.routes = routes()
    ins = overview(client)["insights"]
    assert ins is not None and set(ins) == INSIGHT_KEYS
    if routes is not fake_data.null_field_routes:
        assert ins["hero"]["count"] == 0 and ins["hero"]["prev"] is None
        assert ins["volume"]["24h"]["all"] == [] and ins["hours"] == []
        assert ins["sankey"]["flows"] == [] and ins["malware"]["items"] == []
        assert ins["latest_replay"] is None


def test_overview_insights_hostile_sha_and_names(client, fake_engine):
    bad = fake_data.alerts()
    bad[4]["payload_details"]["sha256"] = "javascript:alert(1)" + "0" * 45
    bad[4]["payload_details"]["file_name"] = "<img src=x onerror=alert(1)>"
    fake_engine.routes["/api/alerts"] = {"total": len(bad), "alerts": bad}
    ins = overview(client)["insights"]
    assert all(it["sha256"] == "" for it in ins["malware"]["items"])


# --- unit: bucketing --------------------------------------------------------------------------------

def test_burst_gets_small_buckets_and_no_flat_tail():
    t0 = NOW - 3 * 3600
    ins = build_insights(_alerts([t0 + i * 0.5 for i in range(120)]), [], now=NOW)  # one minute of traffic
    vol = ins["volume"]["24h"]
    assert vol["step"] in NICE_STEPS and vol["step"] <= 5
    assert vol["all"][0] == 0  # rises from the baseline
    assert vol["all"][-1] == 0 and vol["all"][-2] > 0  # falls back once, then stops: no 3 h flat tail
    assert sum(vol["all"]) == vol["count"] == 120
    assert len(vol["all"]) <= 40


def test_spread_data_gets_hour_buckets():
    stamps = [NOW - h * 3600 - 60 for h in range(23, -1, -1)]
    ins = build_insights(_alerts(stamps), [], now=NOW)
    assert ins["volume"]["24h"]["step"] == 3600
    assert ins["volume"]["24h"]["count"] == 24
    assert ins["hero"]["kind"] == "24h" and ins["hero"]["count"] == 24


def test_ranges_clip_to_their_window():
    old = [NOW - 20 * 86400 + i for i in range(5)]
    new = [NOW - 3600 + i for i in range(3)]
    ins = build_insights(_alerts(old + new), [], now=NOW)
    assert ins["volume"]["24h"]["count"] == 3
    assert ins["volume"]["7d"]["count"] == 3
    assert ins["volume"]["30d"]["count"] == 8
    assert ins["volume"]["auto"]["count"] == 8
    assert ins["volume"]["30d"]["step"] >= 43200  # 20 days in at most ~40 points


def test_hero_falls_back_to_all_time_when_last_day_is_quiet():
    ins = build_insights(_alerts([NOW - 3 * 86400, NOW - 3 * 86400 + 5]), [], now=NOW)
    assert ins["hero"]["kind"] == "all" and ins["hero"]["count"] == 2 and ins["hero"]["prev"] is None


def test_delta_only_with_a_full_previous_period():
    cur = [NOW - 3600 - i for i in range(10)]
    prev = [NOW - 86400 - 3600 - i for i in range(5)]
    # honeypot only started during the previous day: no delta
    ins = build_insights(_alerts(cur + prev), [], now=NOW)
    assert ins["hero"]["prev"] is None and all(p["prev"] is None for p in ins["protocols"])
    # it was already running two days ago: delta vs the previous 24 h
    ins = build_insights(_alerts(cur + prev + [NOW - 2.5 * 86400]), [], now=NOW)
    assert ins["hero"]["prev"]["count"] == 5
    assert next(p for p in ins["protocols"] if p["key"] == "SSH")["prev"] == 5


def test_hours_and_severity_counts():
    a = _alerts([NOW - 7200 + 10, NOW - 7200 + 20], sev="CRITICAL") + _alerts([NOW - 7200 + 30], sev="HIGH")
    ins = build_insights(a, [], now=NOW)
    assert ins["hours"] == [[math.floor((NOW - 7200 + 10) / 3600) * 3600, 3, 3, 2]]
    assert ins["hero"]["critical"] == 2 and ins["hero"]["high"] == 1


def test_sparks_share_one_axis():
    a = _alerts([NOW - 600 + i for i in range(10)]) + _alerts([NOW - 300], proto="TELNET")
    ins = build_insights(a, [], now=NOW)
    sparks = {p["key"]: p["spark"] for p in ins["protocols"]}
    assert len({len(v) for v in sparks.values()}) == 1
    assert sum(sparks["SSH"]) == 10 and sum(sparks["TELNET"]) == 1 and sum(sparks["FTP"]) == 0


def test_garbage_is_ignored():
    junk = [None, 5, "x", {"timestamp": "not a date"}, {"timestamp": 12345}, {"timestamp": "9999-99-99"}]
    sessions = [None, 1, {"commands": "ls", "stages": 5, "downloads": 7, "protocol": 3, "duration_seconds": "x"},
                {"protocol": "TCP_RAW", "duration_seconds": float("nan"), "target_port": 99999}]
    ins = build_insights(junk, sessions, now=NOW)
    assert ins["hero"]["count"] == 0 and ins["volume"]["auto"]["all"] == []
    # same rule as the Sessions page: anything not SSH/Telnet/FTP/HTTP is a tarpit (raw) session
    assert ins["tarpit"] == {"sessions": 2, "ips": 0, "held_seconds": 0.0, "ports": []}
    assert latest_replay_session([s for s in sessions if isinstance(s, dict)]) is None


def test_engine_clock_ahead_counts_as_now():
    ins = build_insights(_alerts([NOW + 3600]), [], now=NOW)
    assert ins["hero"]["kind"] == "24h" and ins["hero"]["count"] == 1
