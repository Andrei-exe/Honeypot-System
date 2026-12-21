"""End to end: the REAL threat-engine (receiver.py as a subprocess, temp database) + the dashboard API.

One private engine per test session on 127.0.0.1:$BTEST_ENGINE_PORT (default 8100), fed with the
deterministic scenario from engine_scenario.py plus seeded traffic from threat-engine/generator.py.
Skipped (not failed) when the engine cannot start: port busy, missing threat-engine or its deps.
"""

import csv
import importlib.util
import io
import json
import os
import random
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

import pytest

import engine_scenario as sc
from conftest import ENGINE_DIR, assert_english, assert_no_leak, assert_security_headers
from services.engine_client import engine_client

PORT = int(os.environ.get("BTEST_ENGINE_PORT", "8100"))
TOKEN = "btest-token"
GENERATOR_SEED = 20261221
GENERATOR_ATTACKS = 40


def _port_busy(port):
    with socket.socket() as s:
        s.settimeout(0.3)
        return s.connect_ex(("127.0.0.1", port)) == 0


def _http(method, url, body=None, token=None, timeout=5):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json"})
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode()
    try:
        return json.loads(raw)
    except ValueError:
        return raw


def _generator_batches():
    """Seeded attacks built by the engine's own generator.py (ids/clock are random/now: only counts are fixed)."""
    spec = importlib.util.spec_from_file_location("_te_generator", os.path.join(ENGINE_DIR, "generator.py"))
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    state = random.getstate()
    random.seed(GENERATOR_SEED)
    try:
        gen.BOTNET_IPS[:] = [gen.random_public_ip() for _ in range(8)]
        return [gen.pick_scenario()() for _ in range(GENERATOR_ATTACKS)]
    finally:
        random.setstate(state)


class LiveEngine:
    url = f"http://127.0.0.1:{PORT}"

    def __init__(self):
        self.sent = []            # every valid event that was accepted
        self.alerts_generated = 0
        self.dup_result = None

    def get(self, path):
        return _http("GET", self.url + path)


@pytest.fixture(scope="session")
def live_engine():
    receiver = os.path.join(ENGINE_DIR, "receiver.py")
    if not os.path.exists(receiver):
        pytest.skip("threat-engine/receiver.py not found")
    for mod in ("flask", "waitress"):
        if importlib.util.find_spec(mod) is None:
            pytest.skip(f"threat-engine dependency missing: {mod}")
    if _port_busy(PORT):
        pytest.skip(f"port {PORT} is busy (set BTEST_ENGINE_PORT to use another one)")

    tmp = tempfile.mkdtemp(prefix="btest-engine-")
    os.makedirs(os.path.join(tmp, "lists"))
    env = dict(os.environ)
    env.update({
        "PORT": str(PORT), "AGENT_TOKEN": TOKEN, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUNBUFFERED": "1",
        "DB_FILE": os.path.join(tmp, "honeypot.db"), "EVENTS_FILE": os.path.join(tmp, "events.jsonl"),
        "REJECTED_FILE": os.path.join(tmp, "rejected.jsonl"), "SESSIONS_FILE": os.path.join(tmp, "sessions.json"),
        "LISTS_DIR": os.path.join(tmp, "lists"), "GEOIP_DB": os.path.join(tmp, "none.mmdb"),
        "ASN_DB": os.path.join(tmp, "none-asn.mmdb"), "JOURNEY_WEIGHTS": os.path.join(tmp, "none.json"),
    })
    log_path = os.path.join(tmp, "engine.log")
    log = open(log_path, "w")
    proc = subprocess.Popen([sys.executable, "-u", receiver], cwd=ENGINE_DIR, env=env, stdout=log,
                            stderr=subprocess.STDOUT, start_new_session=True)

    def stop():
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=5)
        log.close()
        shutil.rmtree(tmp, ignore_errors=True)

    try:
        engine = LiveEngine()
        deadline = time.monotonic() + 20
        while True:
            if proc.poll() is not None:
                with open(log_path) as fh:
                    tail = fh.read()[-800:]
                pytest.skip(f"threat-engine exited with code {proc.returncode}: {tail}")
            try:
                if engine.get("/").get("status") == "ok":
                    break
            except (OSError, ValueError, AttributeError):
                pass
            if time.monotonic() > deadline:
                pytest.skip("threat-engine did not answer on / within 20 s")
            time.sleep(0.1)

        # 1. the deterministic scenario, in one batch
        events = sc.build_events()
        res = _http("POST", engine.url + "/api/events", events, TOKEN)
        assert res["accepted"] == len(events) and res["rejected"] == 0, res
        engine.sent += events
        engine.alerts_generated += res["alerts_generated"]
        # 2. invalid events + one duplicate: counted by the engine, never stored
        engine.dup_result = _http("POST", engine.url + "/api/events", sc.invalid_events() + [events[0]], TOKEN)
        # 3. seeded generator traffic, one batch per attack (like the real generator)
        for batch in _generator_batches():
            res = _http("POST", engine.url + "/api/events", batch, TOKEN)
            assert res["accepted"] == len(batch), res
            engine.sent += batch
            engine.alerts_generated += res["alerts_generated"]
        yield engine
    finally:
        stop()


@pytest.fixture
def live(client, live_engine):
    """Dashboard test client wired to the live engine (base_url restored by the autouse fixture)."""
    engine_client.base_url = live_engine.url
    engine_client.invalidate_cache()
    return client


def jget(client, path, status=200, raw=False):
    resp = client.get(path)
    assert_security_headers(resp)
    assert_no_leak(resp)
    assert resp.status_code == status, (path, resp.status_code, resp.get_data(as_text=True)[:300])
    return resp.get_data(as_text=True) if raw or not resp.is_json else resp.get_json()


def alerts_of(client):
    return jget(client, "/api/v1/alerts")["alerts"]


# --- engine bookkeeping ------------------------------------------------------------------------

def test_engine_counted_rejects_and_duplicates(live_engine):
    r = live_engine.dup_result
    assert r == {"received": 3, "accepted": 0, "duplicates": 1, "rejected": 2, "alerts_generated": 0}


def test_engine_requires_token(live_engine):
    with pytest.raises(urllib.error.HTTPError) as info:
        _http("POST", live_engine.url + "/api/events", [], token="wrong")
    assert info.value.code == 401


def test_mock_events_jsonl_is_not_a_json_array(live_engine):
    """shared/mock_events.jsonl is JSON Lines: POSTing the file as-is gives 400 (the API wants one JSON array)."""
    path = os.path.join(os.path.dirname(ENGINE_DIR), "shared", "mock_events.jsonl")
    if not os.path.exists(path):
        pytest.skip("shared/mock_events.jsonl not found")
    with open(path, "rb") as fh:
        raw = fh.read()
    req = urllib.request.Request(live_engine.url + "/api/events", data=raw, method="POST",
                                 headers={"Content-Type": "application/json", "Authorization": f"Bearer {TOKEN}"})
    with pytest.raises(urllib.error.HTTPError) as info:
        urllib.request.urlopen(req, timeout=5)
    assert info.value.code == 400


# --- counts end to end -------------------------------------------------------------------------

def test_health(live):
    d = jget(live, "/api/v1/health")
    assert d["status"] == "ok" and d["engine"]["status"] == "ok" and d["telemetry"]["engine_online"]


def test_overview_counts(live, live_engine):
    d = jget(live, "/api/v1/overview")
    assert d["stats"]["total_events"] == len(live_engine.sent)
    assert d["total_alerts"] == live_engine.alerts_generated == d["stats"]["total_alerts"]
    assert len(d["recent_alerts"]) == min(60, live_engine.alerts_generated)
    assert d["session_health"]["total_stored"] == len(sc.session_ids(live_engine.sent))
    assert d["counters"]["honeytokens"] == 2
    assert d["counters"]["successful_logins"] == sum(1 for a in alerts_of(live) if "AUTH_OK" in a["tags"])
    assert sum(b["total"] for b in d["timeline"]["buckets"]) == min(500, live_engine.alerts_generated)
    assert {f["code"] for f in d["funnel"]} >= {"connect", "login_attempt", "login_success", "commands"}


def test_alerts_counts_and_severity(live, live_engine):
    d = jget(live, "/api/v1/alerts")
    assert d["total"] == d["returned"] == live_engine.alerts_generated
    counts = {}
    for a in d["alerts"]:
        counts[a["severity"]] = counts.get(a["severity"], 0) + 1
    assert counts == d["by_severity"]
    assert sum(d["by_protocol"].values()) == d["total"]
    assert len({a["id"] for a in d["alerts"]}) == d["total"]
    legacy = jget(live, "/api/alerts")
    assert legacy["total"] == d["total"]


def test_no_romanian_in_any_alert(live):
    alerts = alerts_of(live)
    assert alerts
    for a in alerts:
        assert_english(a["alert_reason"])
        assert_english(a["recommendation"])
        assert a["recommendation"], a["alert_reason"]


def test_alert_scenario_details(live):
    alerts = alerts_of(live)
    by_ip = {}
    for a in alerts:
        by_ip.setdefault(a["source_ip"], []).append(a)

    brute = [a["alert_reason"] for a in by_ip[sc.IP_BRUTE]]
    assert "brute-force attack detected (5 wrong passwords in 10 minutes)" in brute

    dl = [a for a in by_ip[sc.IP_SSH_OK] if a["event_type"] == "file_download"][0]
    assert dl["payload_details"]["sha256"] == sc.SHA_LOWER and dl["payload_details"]["file_name"] == "x86"
    assert {"MALWARE_HASH", "PAYLOAD_URL"} <= set(dl["tags"]) and dl["tactic"] == "Command & Control"
    assert dl["alert_reason"] == "suspicious file download: http://198.51.100.7/bins/x86"

    mirai_dl = [a for a in by_ip[sc.IP_MIRAI] if a["event_type"] == "file_download"][0]
    assert mirai_dl["payload_details"]["sha256"] == sc.SHA_UPPER.lower()
    assert mirai_dl["payload_details"]["file_name"] == sc.HOSTILE_FILE_NAME   # raw: the UI escapes it
    assert mirai_dl["alert_reason"] == "suspicious file download: unknown"
    assert any("MIRAI" in a["tags"] for a in by_ip[sc.IP_MIRAI])

    ok = [a for a in by_ip[sc.IP_SSH_OK] if a["event_type"] == "login_attempt"][0]
    assert ok["credentials"] == {"username": "root", "password": "123456", "success": True}
    assert "AUTH_OK" in ok["tags"] and ok["severity"] == "CRITICAL" and ok["technique"] == "T1078"

    ht_read = [a for a in by_ip[sc.IP_HT_READ] if a["honeytoken_hit"]]
    assert ht_read and ht_read[0]["alert_reason"].startswith("reads decoy file (Wi-Fi password from hostapd.conf)")
    ht_login = [a for a in by_ip[sc.IP_HT_LOGIN] if a["honeytoken_hit"]][0]
    assert ht_login["severity"] == "CRITICAL" and ht_login["alert_reason"].endswith(" - someone read the file first")

    web = by_ip[sc.IP_HTTP]
    assert all("WEB" in a["tags"] and a["protocol"] == "HTTP" for a in web)
    assert any(a["alert_reason"].startswith("Shellshock (() { in User-Agent) on path: /") for a in web)
    assert any(a["recommendation"].startswith("Update bash") for a in web)

    tarpit = {a["target_port"]: a for a in by_ip[sc.IP_TARPIT]}
    assert tarpit[2323]["alert_reason"] == "probe on port 2323" and tarpit[2323]["protocol"] == "TCP_RAW"
    assert tarpit[7547]["alert_reason"] == "download attempt: http://198.51.100.5/tr"

    assert [a["protocol"] for a in by_ip[sc.IP_FTP]] == ["FTP", "FTP"]


# --- sessions -------------------------------------------------------------------------------------

def test_sessions(live, live_engine):
    d = jget(live, "/api/v1/sessions")
    sids = sc.session_ids(live_engine.sent)
    assert d["total"] == len(sids) and d["returned"] == min(500, len(sids))
    s = {x["session_id"]: x for x in d["sessions"]}
    assert set(sc.session_ids(sc.build_events())) <= set(s)

    t1, t2 = s["s-tarpit-2323"], s["s-tarpit-7547"]
    assert t1["protocol"] == "TCP_RAW" and t1["kind"] == "raw" and t1["target_port"] == 2323
    assert t1["raw_samples"] == ["\\x16\\x03\\x01\\x00\\xa5"]
    assert t2["target_port"] == 7547 and "MALWARE_FETCH" in t2["tags"] and "wget" in t2["raw_samples"][0]

    ok = s["s-sshok"]
    assert ok["kind"] == "interactive" and ok["successful_login"] == "root:123456"
    assert {"COMPROMISED_AUTH", "MALWARE_FETCH", "PERSISTENCE"} <= set(ok["tags"])
    assert ok["alert_count"] >= 4 and ok["max_severity"] == "CRITICAL" and ok["duration_label"].endswith("s")

    assert s["s-htread"]["honeytoken_hit"] and s["s-htlogin"]["honeytoken_hit"]
    assert "MIRAI" in s["s-mirai"]["tags"]
    http = s["s-http"]
    assert http["kind"] == "http" and len(http["http_requests"]) == 2
    assert {r["path"] for r in http["http_requests"]} >= {"/.env"}
    assert s["s-brute"]["login_attempts"] == 6 and s["s-ftp"]["protocol"] == "FTP"


@pytest.mark.parametrize("limit,expected", [("-1", 1), ("3", 3), (str(10 ** 9), None), ("abc", None)])
def test_sessions_limit_against_engine(live, live_engine, limit, expected):
    d = jget(live, f"/api/v1/sessions?limit={limit}")
    total = len(sc.session_ids(live_engine.sent))
    assert d["returned"] == (expected if expected is not None else min(500, total))


# --- attackers ----------------------------------------------------------------------------------

def test_attackers_index(live, live_engine):
    d = jget(live, "/api/v1/attackers")
    rows = {r["ip"]: r for r in d["attackers"]}
    assert set(sc.ALL_IPS) <= set(rows)
    alert_ips = {a["source_ip"] for a in alerts_of(live)}
    assert d["total"] == len(alert_ips)
    assert rows[sc.IP_HT_LOGIN]["honeytoken_hit"] and rows[sc.IP_HT_LOGIN]["max_severity"] == "CRITICAL"
    assert rows[sc.IP_SSH_OK]["successful_logins"] == 1 and rows[sc.IP_SSH_OK]["downloads"] >= 1
    assert rows[sc.IP_TARPIT]["protocols"] == ["TCP_RAW"] and rows[sc.IP_TARPIT]["sessions"] == 2
    ranks = [r["max_severity_rank"] for r in d["attackers"]]
    assert ranks == sorted(ranks, reverse=True)


@pytest.mark.parametrize("ip", sc.ALL_IPS)
def test_attacker_detail(live, ip):
    d = jget(live, f"/api/v1/attackers/{ip}")
    assert d["profile"]["ip"] == ip
    assert d["alerts"] and {a["source_ip"] for a in d["alerts"]} == {ip}
    assert {s["source_ip"] for s in d["sessions"]} <= {ip}


def test_attacker_detail_extras(live):
    d = jget(live, f"/api/v1/attackers/{sc.IP_SSH_OK}")
    assert {"username": "root", "password": "123456", "success": True} in d["credentials_seen"]
    d = jget(live, f"/api/v1/attackers/{sc.IP_HTTP}")
    assert "Mozila/5.0" in d["user_agents"] and "<b>ua</b>" in d["user_agents"]


@pytest.mark.parametrize("ip,status", [("8.8.4.4", 404), ("../../etc/passwd", 400), ("not-an-ip", 400)])
def test_attacker_detail_unknown_or_invalid(live, ip, status):
    d = jget(live, f"/api/v1/attackers/{ip}", status=status)
    assert "error" in d


# --- campaigns / killchain / defense ---------------------------------------------------------------

def test_campaigns(live):
    d = jget(live, "/api/v1/campaigns")
    assert d["total_campaigns"] == len(d["campaigns"]) and d["total_families"] == len(d["families"])
    pair = [c for c in d["campaigns"] if {sc.IP_HT_READ, sc.IP_HT_LOGIN} <= set(c["ips"])]
    assert pair and "one IP read the decoy file, another used its secret" in pair[0]["reasons"]
    for c in d["campaigns"]:
        for r in c["reasons"]:
            assert_english(r)
    for f in d["families"]:
        assert_english(f["label"])
        assert all(not s.startswith("stage:") or s.split(":", 1)[1] in
                   {"connected", "tried to log in", "logged in", "ran commands", "downloaded files",
                    "set up persistence"} for s in f["common_behavior"])
    ids = {n["id"] for n in d["graph"]["nodes"]}
    assert all(e["source"] in ids and e["target"] in ids for e in d["graph"]["edges"])


def test_killchain(live, live_engine):
    d = jget(live, "/api/v1/killchain")
    assert d["total_sessions"] == len(sc.session_ids(live_engine.sent))
    found = {t["id"] for m in d["matrix"] for t in m["techniques"]}
    assert {"T1110", "T1078", "T1105", "T1552.001", "T1053.003", "T1046", "T1190"} <= found
    nav_total = sum(t["score"] for t in d["navigator"]["techniques"])
    assert sum(t["score"] for m in d["matrix"] for t in m["techniques"]) == nav_total
    assert len(d["honeytokens"]) == 2 and d["bot_signatures"]["mirai_count"] >= 3


def test_defense(live, live_engine):
    d = jget(live, "/api/v1/defense")
    plain = live_engine.get("/api/blocklist?fmt=plain")
    engine_ips = [line.strip() for line in plain.splitlines() if line.strip()]
    assert d["blocked_ips"] == engine_ips and d["blocked_ip_count"] == len(engine_ips)
    assert {sc.IP_BRUTE, sc.IP_SSH_OK, sc.IP_MIRAI, sc.IP_HT_LOGIN} <= set(d["blocked_ips"])
    for ip in d["blocked_ips"]:
        assert f"-s {ip} -j DROP" in d["formats"]["iptables"] and f"deny from {ip} " in d["formats"]["ufw"]
    for r in d["recommendations"]:
        assert_english(r["text"])
    assert sum(r["count"] for r in d["recommendations"]) == live_engine.alerts_generated


# --- exports ------------------------------------------------------------------------------------------

def test_exports(live, live_engine):
    csv_text = jget(live, "/api/v1/export/alerts.csv")
    rows = list(csv.DictReader(io.StringIO(csv_text)))
    assert len(rows) == live_engine.alerts_generated
    assert any(r["sha256"] == sc.SHA_LOWER and r["file_name"] == "x86" for r in rows)
    assert all(not r["command"].startswith(("=", "+", "-", "@")) for r in rows)

    data = json.loads(jget(live, "/api/v1/export/alerts.json", raw=True))
    assert data["total"] == live_engine.alerts_generated and len(data["alerts"]) == data["total"]

    sess_csv = list(csv.DictReader(io.StringIO(jget(live, "/api/v1/export/sessions.csv"))))
    sess = json.loads(jget(live, "/api/v1/export/sessions.json", raw=True))
    total = len(sc.session_ids(live_engine.sent))
    assert sess["total"] == total and len(sess["sessions"]) == len(sess_csv) == min(500, total)

    for fmt in ("plain", "nftables", "fail2ban", "iptables", "ufw"):
        text = jget(live, f"/api/v1/export/blocklist?fmt={fmt}")
        assert sc.IP_MIRAI in text, fmt

    nav = json.loads(jget(live, "/api/v1/export/navigator.json", raw=True))
    assert nav["domain"] == "enterprise-attack" and nav["techniques"]

    md = jget(live, "/api/v1/export/report.md")
    assert f"Total Alerts:** `{live_engine.alerts_generated}`" in md
    assert f"Total Events:** `{len(live_engine.sent)}`" in md
    assert "reads decoy file (Wi-Fi password from hostapd.conf)" in md


def test_copilot_live(live):
    resp = live.post("/api/v1/copilot", json={"message": f"block {sc.IP_MIRAI}"})
    assert resp.status_code == 200
    d = resp.get_json()
    assert d["reply"].startswith(f"Profile for {sc.IP_MIRAI}") and f"-s {sc.IP_MIRAI} -j DROP" in d["code"]
    profile = jget(live, f"/api/v1/attackers/{sc.IP_MIRAI}")["profile"]
    facts = {f["label"]: f["value"] for f in d["facts"]}
    assert facts["SCORE"] == str(profile["threat_score"]) and int(facts["SCORE"]) > 0
    assert facts["ALERTS / SESS"] == f"{profile['total_alerts']} / {profile['sessions']}" == "5 / 1"
    for msg in ("summary", "top attackers", "honeytokens", "credentials", "mirai", "miner", "T1110", "help"):
        r = live.post("/api/v1/copilot", json={"message": msg})
        assert r.status_code == 200 and r.get_json()["reply"]


def test_engine_stopped_mid_session_gives_clean_502(client):
    """A dashboard pointed at a dead port answers JSON 502 quickly, not a traceback."""
    engine_client.base_url = "http://127.0.0.1:9"
    t0 = time.monotonic()
    d = jget(client, "/api/v1/overview", status=502)
    assert d["error"] == "threat-engine unavailable" and time.monotonic() - t0 < 3
