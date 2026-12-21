"""Every /api/v1/* and export route against a fake threat-engine (urllib is patched, no sockets).

Covers normal, empty, null-filled and garbage engine data, the engine being down, security headers,
path-traversal style IPs and query-parameter abuse.
"""

import http.client
import json
import socket
import urllib.error

import pytest

import fake_data
from conftest import assert_no_leak, assert_security_headers

IP_A = fake_data.IP_A

JSON_ROUTES = [
    "/api/alerts",
    "/api/v1/health",
    "/api/v1/overview",
    "/api/v1/alerts",
    "/api/v1/sessions",
    "/api/v1/attackers",
    f"/api/v1/attackers/{IP_A}",
    "/api/v1/campaigns",
    "/api/v1/killchain",
    "/api/v1/defense",
    "/api/v1/journeys",
]
EXPORT_ROUTES = [
    "/api/v1/export/alerts.csv",
    "/api/v1/export/alerts.json",
    "/api/v1/export/sessions.csv",
    "/api/v1/export/sessions.json",
    "/api/v1/export/blocklist?fmt=plain",
    "/api/v1/export/blocklist?fmt=nftables",
    "/api/v1/export/blocklist?fmt=fail2ban",
    "/api/v1/export/blocklist?fmt=iptables",
    "/api/v1/export/blocklist?fmt=ufw",
    "/api/v1/export/navigator.json",
    "/api/v1/export/report.md",
]
ALL_GET = JSON_ROUTES + EXPORT_ROUTES

TOP_KEYS = {
    "/api/alerts": {"total", "alerts"},
    "/api/v1/health": {"status", "engine", "geoip", "telemetry"},
    "/api/v1/overview": {"stats", "total_alerts", "recent_alerts", "timeline", "funnel", "session_health",
                         "honeytokens", "counters", "insights", "telemetry"},
    "/api/v1/alerts": {"total", "returned", "alerts", "timeline", "by_severity", "by_protocol", "telemetry"},
    "/api/v1/sessions": {"total", "returned", "funnel", "health", "sessions", "telemetry"},
    "/api/v1/attackers": {"total", "attackers", "telemetry"},
    f"/api/v1/attackers/{IP_A}": {"profile", "families", "user_agents", "credentials_seen", "sessions", "alerts",
                                  "timeline", "telemetry"},
    "/api/v1/campaigns": {"total_campaigns", "campaigns", "total_families", "families", "graph", "telemetry"},
    "/api/v1/killchain": {"funnel", "total_sessions", "navigator", "matrix", "honeytokens", "bot_signatures",
                          "telemetry"},
    "/api/v1/defense": {"blocked_ip_count", "blocked_ips", "blocked", "by_reason", "by_severity", "formats",
                        "recommendations", "telemetry"},
    "/api/v1/journeys": {"total", "journeys", "telemetry"},
}
TELEMETRY_KEYS = {"requests_total", "cache_hits", "errors_total", "last_latency_ms", "last_ok_ts", "engine_online"}


def get(client, path):
    resp = client.get(path)
    assert_security_headers(resp)
    assert_no_leak(resp)
    return resp


def copilot(client, body, **kw):
    resp = client.post("/api/v1/copilot", data=body if isinstance(body, (str, bytes)) else json.dumps(body),
                       content_type=kw.get("content_type", "application/json"))
    assert_security_headers(resp)
    assert_no_leak(resp)
    return resp


# --- normal data -------------------------------------------------------------------------------------

@pytest.mark.parametrize("path", JSON_ROUTES)
def test_json_routes_shape(client, fake_engine, path):
    resp = get(client, path)
    assert resp.status_code == 200 and resp.is_json
    data = resp.get_json()
    assert set(data) == TOP_KEYS[path]
    if "telemetry" in data:
        assert set(data["telemetry"]) == TELEMETRY_KEYS and data["telemetry"]["engine_online"] is True
        assert "last_error" not in data["telemetry"]


def test_health(client, fake_engine):
    data = get(client, "/api/v1/health").get_json()
    assert data["status"] == "ok" and data["engine"]["service"] == "threat-engine" and data["geoip"] is False


def test_overview_values(client, fake_engine):
    d = get(client, "/api/v1/overview").get_json()
    assert d["total_alerts"] == 7 and len(d["recent_alerts"]) == 7
    assert d["recent_alerts"][0]["source_ip"] == fake_data.IP_D  # newest first
    assert d["counters"]["honeytokens"] == 1 and d["counters"]["mirai_hits"] == 2
    assert d["counters"]["successful_logins"] == 1
    assert d["session_health"]["total_stored"] == 4 and d["session_health"]["capacity"] == 2000
    assert d["timeline"]["buckets"] and sum(b["total"] for b in d["timeline"]["buckets"]) == 7
    assert d["honeytokens"][0]["payload_details"]["command"] == "cat /etc/hostapd.conf"


def test_alerts_values(client, fake_engine):
    d = get(client, "/api/v1/alerts").get_json()
    assert d["total"] == 7 and d["returned"] == 7 and d["by_severity"]["HIGH"] == 2
    by_id = {a["source_ip"] + a["event_type"]: a for a in d["alerts"]}
    dl = by_id[fake_data.IP_B + "file_download"]
    assert dl["payload_details"]["sha256"] == fake_data.SHA and dl["payload_details"]["file_name"] == "mirai.arm7"
    assert {"MALWARE_HASH", "PAYLOAD_URL", "MIRAI"} <= set(dl["tags"])
    assert dl["alert_reason"] == "suspicious file download: http://198.51.100.66/bins/mirai.arm7"
    assert all("pe ruta" not in a["alert_reason"] for a in d["alerts"])
    ids = [a["id"] for a in d["alerts"]]
    assert len(set(ids)) == len(ids)


def test_sessions_values(client, fake_engine):
    d = get(client, "/api/v1/sessions").get_json()
    assert d["total"] == 4 and d["returned"] == 4
    s = {x["session_id"]: x for x in d["sessions"]}
    assert s["s-a"]["honeytoken_hit"] and s["s-a"]["alert_count"] == 3 and s["s-a"]["max_severity"] == "CRITICAL"
    assert s["s-b"]["family_labels"] == ["IoT botnet (Mirai-like)"] and "PERSISTENCE" in s["s-b"]["tags"]
    assert s["s-c"]["kind"] == "http" and s["s-c"]["duration_label"] == "HTTP/1-REQ" and s["s-c"]["start"] == ""
    assert s["s-d"]["kind"] == "raw" and s["s-d"]["target_port"] == 2323 and s["s-d"]["raw_samples"] == ["\\x16\\x03\\x01"]


def test_attackers_index_values(client, fake_engine):
    d = get(client, "/api/v1/attackers").get_json()
    rows = {r["ip"]: r for r in d["attackers"]}
    assert set(rows) == {fake_data.IP_A, fake_data.IP_B, fake_data.IP_C, fake_data.IP_D}
    a = rows[fake_data.IP_A]
    assert a["max_severity"] == "CRITICAL" and a["score"] == 90 and a["honeytoken_hit"] and a["sessions"] == 1
    assert a["successful_logins"] == 1 and a["protocols"] == ["SSH"]
    assert rows[fake_data.IP_B]["families"] == ["IoT botnet (Mirai-like)"]
    assert d["attackers"][0]["ip"] == fake_data.IP_A  # sorted by severity, then score


def test_attacker_detail_values(client, fake_engine):
    d = get(client, f"/api/v1/attackers/{IP_A}").get_json()
    assert d["profile"]["ip"] == IP_A and len(d["alerts"]) == 3 and len(d["sessions"]) == 1
    assert {"username": "root", "password": "123456", "success": True} in d["credentials_seen"]
    assert fake_engine.calls[0] == f"/api/attackers/{IP_A}"


def test_campaigns_values(client, fake_engine):
    d = get(client, "/api/v1/campaigns").get_json()
    assert d["campaigns"][0]["reasons"] == ["same malware server"]
    assert d["families"][0]["label"] == "IoT botnet (Mirai-like)"
    assert d["families"][0]["common_behavior"] == ["proto:TELNET", "stage:logged in"]
    kinds = {n["kind"] for n in d["graph"]["nodes"]}
    assert kinds == {"campaign", "ip", "server", "family"}
    ids = {n["id"] for n in d["graph"]["nodes"]}
    assert all(e["source"] in ids and e["target"] in ids for e in d["graph"]["edges"])


def test_killchain_values(client, fake_engine):
    d = get(client, "/api/v1/killchain").get_json()
    tactics = {m["tactic"]: m["techniques"] for m in d["matrix"]}
    assert tactics["Credential Access"][0]["id"] == "T1110" and tactics["Other"][0]["id"] == "T9999"
    assert d["bot_signatures"]["mirai_count"] == 2 and len(d["honeytokens"]) == 1


def test_defense_values(client, fake_engine):
    d = get(client, "/api/v1/defense").get_json()
    assert d["blocked_ips"] == [fake_data.IP_A, fake_data.IP_B] and d["blocked_ip_count"] == 2
    assert set(d["formats"]) == {"plain", "nftables", "fail2ban", "iptables", "ufw"}
    assert f"-s {fake_data.IP_A} -j DROP" in d["formats"]["iptables"]
    texts = [r["text"] for r in d["recommendations"]]
    assert "Turn off password login on SSH (keys only) and install fail2ban." in texts
    assert sum(r["count"] for r in d["recommendations"]) == 7


def test_defense_hostile_blocklist(client, fake_engine):
    fake_engine.routes["/api/blocklist"] = "1.2.3.4\n$(reboot)\n`id`\n5.6.7.8; rm -rf /\n2001:db8::1\n"
    d = get(client, "/api/v1/defense").get_json()
    assert d["blocked_ips"] == ["1.2.3.4", "2001:db8::1"]
    for name in ("iptables", "ufw"):
        assert "$(" not in d["formats"][name] and "`" not in d["formats"][name]


# --- exports -----------------------------------------------------------------------------------------

@pytest.mark.parametrize("path,mime,ext", [
    ("/api/v1/export/alerts.csv", "text/csv", ".csv"),
    ("/api/v1/export/alerts.json", "application/json", ".json"),
    ("/api/v1/export/sessions.csv", "text/csv", ".csv"),
    ("/api/v1/export/sessions.json", "application/json", ".json"),
    ("/api/v1/export/blocklist?fmt=plain", "text/plain", ".txt"),
    ("/api/v1/export/blocklist?fmt=nftables", "text/plain", ".nft"),
    ("/api/v1/export/blocklist?fmt=FAIL2BAN", "text/plain", ".conf"),
    ("/api/v1/export/blocklist?fmt=iptables", "text/x-shellscript", ".sh"),
    ("/api/v1/export/blocklist?fmt=ufw", "text/x-shellscript", ".sh"),
    ("/api/v1/export/blocklist", "text/plain", ".txt"),
    ("/api/v1/export/navigator.json", "application/json", ".json"),
    ("/api/v1/export/report.md", "text/markdown", ".md"),
])
def test_exports(client, fake_engine, path, mime, ext):
    resp = get(client, path)
    assert resp.status_code == 200 and resp.mimetype == mime
    cd = resp.headers["Content-Disposition"]
    assert cd.startswith('attachment; filename="honeypot-') and cd.endswith(ext + '"')
    assert resp.get_data()


def test_export_contents(client, fake_engine):
    alerts = json.loads(get(client, "/api/v1/export/alerts.json").get_data())
    assert alerts["total"] == 7 and len(alerts["alerts"]) == 7
    csv_text = get(client, "/api/v1/export/alerts.csv").get_data(as_text=True)
    assert fake_data.SHA in csv_text and "mirai.arm7" in csv_text and csv_text.count("\n") >= 8
    sessions = json.loads(get(client, "/api/v1/export/sessions.json").get_data())
    assert sessions["total"] == 4 and {s["session_id"] for s in sessions["sessions"]} == {"s-a", "s-b", "s-c", "s-d"}
    nav = json.loads(get(client, "/api/v1/export/navigator.json").get_data())
    assert nav["techniques"][0]["techniqueID"] == "T1110"
    md = get(client, "/api/v1/export/report.md").get_data(as_text=True)
    assert "Unique Attacker IPs:** `4`" in md and "same malware server" not in md  # report uses engine texts


@pytest.mark.parametrize("path", [
    "/api/v1/export/alerts.xml", "/api/v1/export/sessions.exe", "/api/v1/export/blocklist?fmt=evil",
    "/api/v1/export/blocklist?fmt=$(id)",
])
def test_export_unsupported_format(client, fake_engine, path):
    resp = get(client, path)
    assert resp.status_code == 400 and "unsupported" in resp.get_json()["error"]


# --- empty / null data ----------------------------------------------------------------------------

@pytest.mark.parametrize("routes", [fake_data.empty_routes, fake_data.null_routes, fake_data.null_field_routes],
                         ids=["empty", "null-containers", "null-fields"])
@pytest.mark.parametrize("path", ALL_GET)
def test_empty_and_null_data(client, fake_engine, routes, path):
    fake_engine.routes = routes()
    resp = get(client, path)
    if path.startswith("/api/v1/attackers/") and routes is fake_data.empty_routes:
        assert resp.status_code == 404 and resp.get_json()["error"] == "resource not found"
        return
    assert resp.status_code == 200, resp.get_data(as_text=True)[:300]
    if path in TOP_KEYS:
        assert set(resp.get_json()) == TOP_KEYS[path]


@pytest.mark.parametrize("routes", [fake_data.empty_routes, fake_data.null_routes], ids=["empty", "nulls"])
def test_empty_values(client, fake_engine, routes):
    fake_engine.routes = routes()
    assert get(client, "/api/v1/alerts").get_json()["alerts"] == []
    assert get(client, "/api/v1/sessions").get_json()["sessions"] == []
    assert get(client, "/api/v1/attackers").get_json()["attackers"] == []
    assert get(client, "/api/v1/defense").get_json()["blocked_ips"] == []
    assert get(client, "/api/v1/campaigns").get_json()["graph"] == {"nodes": [], "edges": []}


# --- engine down / failing ------------------------------------------------------------------------

DOWN = {
    "refused": urllib.error.URLError(ConnectionRefusedError(111, "Connection refused")),
    "timeout": socket.timeout("timed out"),
    "reset": ConnectionResetError(104, "reset"),
    "disconnected": http.client.RemoteDisconnected("closed"),
    "bad-status-line": http.client.BadStatusLine("garbage"),
    "incomplete-read": http.client.IncompleteRead(b"{\"to"),
}


@pytest.mark.parametrize("failure", list(DOWN), ids=list(DOWN))
@pytest.mark.parametrize("path", ALL_GET)
def test_engine_down(client, fake_engine, failure, path):
    fake_engine.set_all(DOWN[failure])
    resp = get(client, path)
    assert resp.status_code == 502 and resp.is_json
    assert resp.get_json()["error"] == "threat-engine unavailable"


@pytest.mark.parametrize("failure", list(DOWN), ids=list(DOWN))
def test_engine_down_copilot(client, fake_engine, failure):
    fake_engine.set_all(DOWN[failure])
    resp = copilot(client, {"message": "summary"})
    assert resp.status_code == 502 and resp.get_json()["error"] == "threat-engine unavailable"
    assert copilot(client, {"message": "help"}).status_code == 200   # needs no engine


def test_engine_down_telemetry(client, fake_engine):
    fake_engine.set_all(DOWN["refused"])
    data = get(client, "/api/v1/alerts").get_json()
    assert data["telemetry"]["engine_online"] is False and data["telemetry"]["errors_total"] >= 1
    assert "last_error" not in data["telemetry"]


@pytest.mark.parametrize("status", [500, 503, 401, 429])
@pytest.mark.parametrize("path", JSON_ROUTES)
def test_engine_http_error_status_passthrough(client, fake_engine, status, path):
    fake_engine.set_all((status, "<html>Traceback (most recent call last): secret</html>"))
    resp = get(client, path)
    assert resp.status_code == status and resp.is_json


def test_engine_404_on_attacker(client, fake_engine):
    fake_engine.routes["/api/attackers/"] = (404, {"error": "nu stim nimic despre 9.9.9.9"})
    resp = get(client, "/api/v1/attackers/9.9.9.9")
    assert resp.status_code == 404 and resp.get_json()["error"] == "resource not found"


def test_families_optional_for_sessions_and_attackers(client, fake_engine):
    fake_engine.routes["/api/families"] = (500, "boom")
    for path in ("/api/v1/sessions", "/api/v1/attackers", f"/api/v1/attackers/{IP_A}"):
        assert get(client, path).status_code == 200


# --- garbage from the engine ------------------------------------------------------------------------

GARBAGE = {
    "html": "<html><body>502 Bad Gateway</body></html>",
    "truncated-json": '{"alerts": [',
    "json-list": [],
    "json-string": "\"hello\"",
    "json-null": "null",
    "json-number": "42",
    "binary": b"\xff\xfe\x00\x01",
    "empty-body": "",
}


@pytest.mark.parametrize("kind", list(GARBAGE), ids=list(GARBAGE))
@pytest.mark.parametrize("path", JSON_ROUTES + [p for p in EXPORT_ROUTES if "blocklist" not in p])
def test_engine_garbage(client, fake_engine, kind, path):
    fake_engine.set_all(GARBAGE[kind])
    resp = get(client, path)
    assert resp.status_code == 502 and resp.is_json
    assert resp.get_json()["error"] == "threat-engine unavailable"


@pytest.mark.parametrize("bad", [
    {"total": "seven", "alerts": [None, 5, "x", [], {"source_ip": 5, "timestamp": 12345, "score": "abc",
                                                      "severity": 3, "protocol": 7, "alert_reason": 9,
                                                      "payload_details": "str", "credentials": "str",
                                                      "geo": "str", "tags": 5}]},
])
@pytest.mark.parametrize("path", ALL_GET)
def test_engine_wrong_item_types(client, fake_engine, bad, path):
    """Broken items inside a well-formed response: never a traceback, never an HTML error page."""
    fake_engine.routes["/api/alerts"] = bad
    fake_engine.routes["/api/sessions"] = {"total": "x", "funnel": "x", "sessions": [None, 1, {"commands": "ls",
                                                                                              "stages": 5}]}
    fake_engine.routes["/api/stats"] = {"top_ips": [None, {"count": 1}, {"ip": None}], "alerts_by_severity": []}
    fake_engine.routes["/api/campaigns"] = {"campaigns": [None, "x", {"ips": "1.2.3.4", "size": "big"}]}
    fake_engine.routes["/api/families"] = {"families": [None, {"ips": 5, "label": 3}]}
    fake_engine.routes["/api/navigator"] = {"techniques": [None, {"techniqueID": 5, "score": "x"}]}
    resp = get(client, path)
    assert resp.status_code in (200, 502), resp.get_data(as_text=True)[:200]
    if resp.status_code == 502:
        assert resp.is_json
        assert resp.get_json()["error"] in ("threat-engine unavailable", "unexpected data from threat-engine")


# --- caching -----------------------------------------------------------------------------------------

def test_cache_and_refresh(client, fake_engine):
    get(client, "/api/v1/alerts")
    n = fake_engine.calls.count("/api/alerts")
    get(client, "/api/v1/alerts")
    assert fake_engine.calls.count("/api/alerts") == n          # served from the cache
    get(client, "/api/v1/alerts?refresh=1")
    assert fake_engine.calls.count("/api/alerts") == n + 1      # bypassed


def test_errors_are_not_cached(client, fake_engine):
    fake_engine.set_all(DOWN["refused"])
    assert get(client, "/api/v1/alerts").status_code == 502
    fake_engine.routes = fake_data.normal_routes()
    assert get(client, "/api/v1/alerts").status_code == 200


# --- path traversal / hostile IPs ---------------------------------------------------------------------

@pytest.mark.parametrize("ip", [
    "../../etc/passwd", "..%2F..%2Fetc%2Fpasswd", "1.2.3.4/../../api/stats", "%2e%2e/%2e%2e/", "..",
    "<script>alert(1)</script>", "1.2.3.4%00", "1.2.3.4?x=1", "1.2.3.4#frag", "a" * 3000, "%E2%80%AE", " 1.2.3.4 ",
])
def test_attacker_path_traversal(client, fake_engine, ip):
    resp = get(client, f"/api/v1/attackers/{ip}")
    assert resp.status_code in (200, 400, 404)
    assert resp.is_json or resp.status_code == 404
    for call in fake_engine.calls:
        if call.startswith("/api/attackers/"):
            segment = call[len("/api/attackers/"):]
            assert "/" not in segment and "?" not in segment and "#" not in segment, call
            assert segment not in ("..", ".")
    # whatever was asked, the engine never saw a request outside the documented endpoints
    allowed = ("/api/attackers/", "/api/alerts", "/api/sessions", "/api/families")
    assert all(c.startswith(allowed) for c in fake_engine.calls), fake_engine.calls


def test_attacker_detail_only_lists_that_ip(client, fake_engine):
    d = get(client, f"/api/v1/attackers/{fake_data.IP_B}").get_json()
    assert {a["source_ip"] for a in d["alerts"]} == {fake_data.IP_B}
    assert {s["source_ip"] for s in d["sessions"]} == {fake_data.IP_B}


# --- query parameter abuse ----------------------------------------------------------------------------

@pytest.mark.parametrize("limit,expected", [
    ("-1", 1), ("0", 1), ("1", 1), ("499", 499), ("500", 500), (str(10 ** 9), 500), (str(10 ** 40), 500),
    ("abc", 500), ("1e3", 500), ("", 500), ("%00", 500), ("1;DROP", 500), ("12.5", 500),
])
def test_sessions_limit_abuse(client, fake_engine, limit, expected):
    resp = get(client, f"/api/v1/sessions?limit={limit}")
    assert resp.status_code == 200
    assert f"/api/sessions?limit={expected}" in fake_engine.calls


@pytest.mark.parametrize("qs", ["refresh=1", "refresh=yes", "refresh=" + "1" * 5000, "limit=5&limit=6",
                                "x=<script>", "refresh[]=1"])
@pytest.mark.parametrize("path", ["/api/v1/alerts", "/api/v1/overview", "/api/v1/defense"])
def test_odd_query_strings(client, fake_engine, qs, path):
    assert get(client, f"{path}?{qs}").status_code == 200


# --- copilot ------------------------------------------------------------------------------------------

@pytest.mark.parametrize("body,ctype", [
    ({"message": "summary"}, "application/json"),
    ({"message": "block 45.142.120.11"}, "application/json"),
    ({"message": 12345}, "application/json"),
    ({"message": None}, "application/json"),
    ({"message": ["a", "b"]}, "application/json"),
    ({"message": "x" * 100_000}, "application/json"),
    ({}, "application/json"),
    ([], "application/json"),
    ("not json at all", "application/json"),
    ("message=summary", "application/x-www-form-urlencoded"),
    ("", "text/plain"),
])
def test_copilot_inputs(client, fake_engine, body, ctype):
    resp = copilot(client, body, content_type=ctype)
    assert resp.status_code == 200
    data = resp.get_json()
    assert {"reply", "facts", "code", "actions", "telemetry"} <= set(data)


def test_copilot_rejects_get(client, fake_engine):
    resp = get(client, "/api/v1/copilot")
    assert resp.status_code == 405


# --- security headers on everything -----------------------------------------------------------------

@pytest.mark.parametrize("path", ["/", "/static/js/main.js", "/does-not-exist", "/api/v1/nope", "/static/../app.py",
                                  "/api/v1/export/alerts.csv", "/api/v1/defense"])
def test_security_headers_everywhere(client, fake_engine, path):
    resp = get(client, path)
    assert resp.status_code in (200, 404)


def test_security_headers_on_engine_errors(client, fake_engine):
    fake_engine.set_all(DOWN["refused"])
    for path in ALL_GET:
        get(client, path)


# --- journeys (what each IP was after) and the richer blocklist ---------------------------------------

def test_journeys_values(client, fake_engine):
    d = get(client, "/api/v1/journeys").get_json()
    rows = {j["ip"]: j for j in d["journeys"]}
    assert d["total"] == 2 and set(rows) == {fake_data.IP_A, fake_data.IP_B}
    b = rows[fake_data.IP_B]
    assert b["type_label"] == "Botnet recruiter (fetch and run)" and b["move_labels"] == ["fetched a tool", "ran it"]
    a = rows[fake_data.IP_A]   # unknown codes fall back to the code, never to the Romanian text
    assert a["type_label"] == "brand new type" and a["move_labels"] == ["looked around", "teleport"]
    assert a["also_labels"] == ["Left a back door (persistence)"]
    text = json.dumps(d)
    for romanian in ("recruteaza", "aduce o unealta", "se uita", "persistenta", "ceva nou"):
        assert romanian not in text


def test_journeys_missing_upstream(client, fake_engine):
    fake_engine.routes.pop("/api/journeys")   # older engine: 404
    assert get(client, "/api/v1/journeys").get_json()["journeys"] == []
    d = get(client, "/api/v1/attackers").get_json()
    assert d["attackers"] and all(r["journey"] is None for r in d["attackers"])


@pytest.mark.parametrize("body", [
    {"journeys": None}, {"journeys": "x"}, {"journeys": [None, 5, "x", {"ip": None}, {"ip": 7},
                                                         {"ip": "1.2.3.4", "moves": "get", "type": 9,
                                                          "also": [None, {}], "sessions": "many"}]},
])
def test_journeys_hostile(client, fake_engine, body):
    fake_engine.routes["/api/journeys"] = body
    d = get(client, "/api/v1/journeys").get_json()
    assert all(isinstance(j["moves"], list) and isinstance(j["type_label"], str) for j in d["journeys"])
    assert [j["ip"] for j in d["journeys"]] in ([], ["1.2.3.4"])
    assert get(client, "/api/v1/attackers").status_code == 200


def test_journeys_engine_down(client, fake_engine):
    fake_engine.set_all(DOWN["refused"])
    resp = get(client, "/api/v1/journeys")
    assert resp.status_code == 502 and resp.get_json()["error"] == "threat-engine unavailable"


def test_attackers_have_journey_and_country(client, fake_engine):
    rows = {r["ip"]: r for r in get(client, "/api/v1/attackers").get_json()["attackers"]}
    assert rows[fake_data.IP_B]["journey"]["type"] == "botnet_loader"
    assert rows[fake_data.IP_C]["journey"] is None
    assert all(isinstance(r["country"], str) for r in rows.values())


def test_defense_blocked_rows(client, fake_engine):
    d = get(client, "/api/v1/defense").get_json()
    rows = {r["ip"]: r for r in d["blocked"]}
    assert set(rows) == {fake_data.IP_A, fake_data.IP_B}
    assert rows[fake_data.IP_A]["reason_code"] == "decoy" and rows[fake_data.IP_A]["reason"] == "Used a decoy secret"
    assert rows[fake_data.IP_B]["reason_code"] == "mirai"
    assert rows[fake_data.IP_A]["severity"] == "CRITICAL" and rows[fake_data.IP_A]["score"] == 90
    assert sum(r["count"] for r in d["by_reason"]) == 2
    assert sum(d["by_severity"].values()) == 2 and set(d["by_severity"]) == {"CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"}
    assert d["blocked"][0]["severity_rank"] >= d["blocked"][-1]["severity_rank"]


def test_defense_blocked_ip_without_alerts(client, fake_engine):
    fake_engine.routes["/api/blocklist"] = "9.9.9.9\n"
    d = get(client, "/api/v1/defense").get_json()
    assert d["blocked"] == [{"ip": "9.9.9.9", "severity": "NONE", "severity_rank": 0, "score": 0, "alerts": 0,
                             "reason_code": "other", "reason": "Other suspicious activity", "detail": "",
                             "protocols": [], "last_seen": "", "country": ""}]
    assert d["by_reason"] == [{"code": "other", "label": "Other suspicious activity", "count": 1}]


def test_attacker_profile_is_translated_to_english(monkeypatch):
    """The engine writes recommendations, classification and journey labels in Romanian."""
    import importlib
    from app import create_app
    api = importlib.import_module("routes.api")
    profile = {
        "ip": "1.2.3.4",
        "classification": "malicious",
        "classification_label": "malitios",
        "recommendations": ["Interzice login-ul direct ca root (PermitRootLogin no) si foloseste chei SSH.", None],
        "journey": {"type": "recon", "type_label": "curios / recunoastere", "moves": ["look"], "move_labels": ["se uita"], "also": []},
    }
    monkeypatch.setattr(api.engine_client, "get_attacker", lambda ip, bypass_cache=False: profile)
    monkeypatch.setattr(api.engine_client, "get_alerts", lambda *a, **k: {"alerts": [], "total": 0})
    monkeypatch.setattr(api.engine_client, "get_sessions", lambda *a, **k: {"sessions": [], "total": 0})
    monkeypatch.setattr(api, "_safe_get_families", lambda bypass=False: {"families": []})
    r = create_app().test_client().get("/api/v1/attackers/1.2.3.4")
    assert r.status_code == 200
    p = r.get_json()["profile"]
    assert p["recommendations"] == ["Forbid direct root login (PermitRootLogin no) and use SSH keys."]
    assert p["classification_label"] == "malicious"
    assert "se uita" not in p["journey"]["move_labels"]
    assert "recunoastere" not in p["journey"]["type_label"]
