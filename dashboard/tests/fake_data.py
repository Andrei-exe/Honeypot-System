"""Hand-made threat-engine responses, shaped like the real receiver.py output (Romanian texts included)."""

import copy

SHA = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"

IP_A = "45.142.120.11"   # brute force + login + commands
IP_B = "103.77.1.9"      # Mirai on Telnet + file download
IP_C = "156.96.1.2"      # web scanner
IP_D = "61.177.172.1"    # tarpit


def _alert(n, ip, proto, event_type, reason, rec, severity, score, sid=None, **extra):
    a = {
        "alert_id": f"a{n:031d}",
        "event_id": f"e{n:04d}",
        "timestamp": f"2026-12-20T10:{n:02d}:00.000Z",
        "processed_at": f"2026-12-20T10:{n:02d}:01+00:00",
        "node_id": f"{proto.lower()}-01",
        "source_ip": ip,
        "source_port": 40000 + n,
        "target_port": {"SSH": 22, "TELNET": 23, "HTTP": 80, "FTP": 21}.get(proto, 2323),
        "protocol": proto,
        "event_type": event_type,
        "session_id": sid,
        "rule": "x",
        "details": {},
        "score": score,
        "severity": severity,
        "geo": None,
        "alert_reason": reason,
        "recommendation": rec,
        "technique": "T1110",
        "technique_name": "Brute Force",
        "tags": [],
        "decoded_command": None,
    }
    a.update(extra)
    return a


def alerts():
    return [
        _alert(1, IP_A, "SSH", "login_attempt",
               "atac brute-force detectat (5 parole gresite in 10 minute)",
               "Dezactiveaza login-ul cu parola pe SSH (doar chei) si pune fail2ban.", "HIGH", 25, "s-a",
               credentials={"username": "root", "password": "toor", "success": False}),
        _alert(2, IP_A, "SSH", "login_attempt", "login REUSIT cu root:123456",
               "Schimba parolele implicite; nu lasa conturi root sau admin cu parole simple.", "CRITICAL", 45, "s-a",
               credentials={"username": "root", "password": "123456", "success": True}, technique="T1078"),
        _alert(3, IP_A, "SSH", "command_exec", "citeste fisier-momeala (parola Wi-Fi din hostapd.conf): cat /etc/hostapd.conf",
               "Tine parolele (Wi-Fi, PPPoE) in fisiere citibile doar de root si schimba-le daca cineva a avut shell.",
               "MEDIUM", 20, "s-a", payload_details={"command": "cat /etc/hostapd.conf"}, technique="T1552.001"),
        _alert(4, IP_B, "TELNET", "command_exec", "testeaza busybox (tipic Mirai) (busybox): /bin/busybox ecchi",
               "Schimba parolele din fabrica ale routerelor si camerelor; dezactiveaza Telnet.", "LOW", 5, "s-b",
               payload_details={"command": "/bin/busybox ECCHI"}, technique="T1082"),
        _alert(5, IP_B, "TELNET", "file_download", "descarcare fisier suspect: http://198.51.100.66/bins/mirai.arm7",
               "Blocheaza traficul de iesire neasteptat si monteaza /tmp cu noexec.", "HIGH", 40, "s-b",
               payload_details={"extracted_url": "http://198.51.100.66/bins/mirai.arm7", "sha256": SHA.upper(),
                                "file_name": "mirai.arm7"}, technique="T1105"),
        _alert(6, IP_C, "HTTP", "http_request", "cauta parolele aplicatiei (.env) pe ruta: /.env",
               "Nu publica fisiere de configurare (.env, .git) sau panouri de administrare pe internet.", "MEDIUM", 12,
               None, payload_details={"http_method": "GET", "http_path": "/.env", "http_user_agent": "zgrab/0.x"},
               technique=None, technique_name=None),
        _alert(7, IP_D, "TCP_RAW", "port_scan", "probe pe portul 2323",
               "Inchide in firewall porturile pe care nu le folosesti.", "LOW", 2, "s-d",
               payload_details={"raw_data": "\\x16\\x03\\x01"}, technique="T1046"),
    ]


def stats():
    return {
        "total_events": 30, "total_alerts": 7, "unique_attacker_ips": 4,
        "first_seen": "2026-12-20T10:00:00.000Z", "last_seen": "2026-12-20T10:07:00.000Z",
        "events_by_type": {"login_attempt": 10},
        "alerts_by_severity": {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 2, "LOW": 2},
        "alerts_by_protocol": {"SSH": 3, "TELNET": 2, "HTTP": 1, "TCP_RAW": 1},
        "top_ips": [{"ip": IP_A, "count": 3}, {"ip": IP_B, "count": 2}, {"ip": IP_C, "count": 1}, {"ip": IP_D, "count": 1}],
        "top_countries": [], "top_credentials": [{"credentials": "root:toor", "count": 5}],
        "geoip": False, "asn": False, "reputation": {"entries": 0, "lists": 0, "scanners": 0},
    }


def _session(sid, ip, proto, stages, **extra):
    s = {
        "session_id": sid, "source_ip": ip, "protocol": proto, "node_id": f"{proto.lower()}-01",
        "start": "2026-12-20T10:00:00.000Z", "end": "2026-12-20T10:02:00.000Z", "duration_seconds": 120.0,
        "login_attempts": 0, "successful_login": None, "passwords": [], "usernames": [], "commands": [],
        "downloads": [], "stages": stages, "stage_codes": [], "tags": [], "tag_labels": [],
    }
    s.update(extra)
    return s


def sessions():
    rows = [
        _session("s-a", IP_A, "SSH", ["conectare", "incercare login", "login reusit", "comenzi"],
                 login_attempts=6, successful_login="root:123456", passwords=["toor", "123456"],
                 commands=["cat /etc/hostapd.conf"]),
        _session("s-b", IP_B, "TELNET", ["conectare", "incercare login", "login reusit", "comenzi", "descarcare",
                                         "persistenta"],
                 login_attempts=1, successful_login="root:xc3511", commands=["/bin/busybox ECCHI"],
                 downloads=["http://198.51.100.66/bins/mirai.arm7"]),
        _session("s-c", IP_C, "HTTP", ["conectare"], start=None, end=None, duration_seconds=None),
        _session("s-d", IP_D, "TCP_RAW", ["conectare"], duration_seconds=0.0),
    ]
    funnel = [{"stage": "conectare", "code": "connect", "sessions": 4},
              {"stage": "login reusit", "code": "login_success", "sessions": 2}]
    return {"total": len(rows), "funnel": funnel, "sessions": rows}


def campaigns():
    return {"total": 1, "campaigns": [{
        "ips": [IP_A, IP_B], "malware": ["mirai.arm7"], "servers": ["198.51.100.66"], "size": 2,
        "reason_codes": ["same_server"], "reasons": ["acelasi server de malware"]}]}


def families():
    return {"total": 1, "families": [{
        "code": "iot_botnet", "label": "botnet IoT (tip Mirai)", "ips": [IP_B], "size": 1,
        "common_behavior": ["proto:TELNET", "stage:login reusit"], "behavior_codes": []}]}


def attacker(ip):
    # same keys as threat-engine/profiles.py attacker_profile()
    return {"ip": ip, "geo": None, "first_seen": "2026-12-20T10:00:00.000Z", "last_seen": "2026-12-20T10:03:00.000Z",
            "sessions": 1, "protocols": ["SSH"], "login_attempts": 6, "successful_logins": 1,
            "commands": ["cat /etc/hostapd.conf"], "downloads": [], "stages": ["conectare"], "stage_codes": ["connect"],
            "total_alerts": 3, "worst_severity": "CRITICAL", "threat_score": 90, "overall_severity": "CRITICAL",
            "recommendations": [], "tags": [], "tag_labels": [], "classification": "malicious"}


def blocklist(fmt):
    ips = [IP_A, IP_B]
    if fmt == "nftables":
        return "table inet honeypot {\n  elements = { " + ", ".join(ips) + " }\n}\n"
    if fmt == "fail2ban":
        return "\n".join(f"fail2ban-client set sshd banip {ip}" for ip in ips) + "\n"
    return "\n".join(ips) + "\n"


def navigator():
    return {"name": "Honeypot", "domain": "enterprise-attack", "techniques": [
        {"techniqueID": "T1110", "score": 3, "comment": "Brute Force"},
        {"techniqueID": "T1105", "score": 1, "comment": "Ingress Tool Transfer"},
        {"techniqueID": "T9999", "score": 1, "comment": "Not mapped"},
    ]}


def journeys():
    """Engine /api/journeys: Romanian labels next to the codes the dashboard really uses."""
    return {"total": 2, "journeys": [
        {"ip": IP_B, "type": "botnet_loader", "type_label": "recruteaza masina in botnet (aduce si ruleaza)",
         "moves": ["get", "run"], "move_labels": ["aduce o unealta", "o ruleaza"], "also": [], "also_labels": [],
         "severity": "CRITICAL", "sessions": 1, "last_seen": "2026-05-01T10:05:00Z"},
        {"ip": IP_A, "type": "brand_new_type", "type_label": "ceva nou", "moves": ["look", "teleport"],
         "move_labels": ["se uita", "teleporteaza"], "also": ["persistence"], "also_labels": ["persistenta"],
         "severity": "HIGH", "sessions": 1, "last_seen": "2026-05-01T10:00:00Z"},
    ]}


def normal_routes():
    """path (without query) -> body or callable(query_dict) -> body."""
    return {
        "/": {"service": "threat-engine", "status": "ok"},
        "/api/alerts": {"total": 7, "alerts": alerts()},
        "/api/stats": stats(),
        "/api/sessions": sessions(),
        "/api/campaigns": campaigns(),
        "/api/families": families(),
        "/api/navigator": navigator(),
        "/api/blocklist": lambda q: blocklist(q.get("fmt", "plain")),
        "/api/attackers/": lambda q, ip=None: attacker(ip),
        "/api/journeys": journeys(),
    }


def empty_routes():
    return {
        "/": {"service": "threat-engine", "status": "ok"},
        "/api/alerts": {"total": 0, "alerts": []},
        "/api/stats": {"total_events": 0, "total_alerts": 0, "unique_attacker_ips": 0, "first_seen": None,
                       "last_seen": None, "alerts_by_severity": {}, "alerts_by_protocol": {}, "top_ips": [],
                       "top_credentials": [], "geoip": False},
        "/api/sessions": {"total": 0, "funnel": [], "sessions": []},
        "/api/campaigns": {"total": 0, "campaigns": []},
        "/api/families": {"total": 0, "families": []},
        "/api/navigator": {"techniques": []},
        "/api/blocklist": "\n",
        "/api/attackers/": (404, {"error": "nu stim nimic"}),
    }


def null_routes():
    """Every container field is null: the dashboard must still answer 200."""
    return {
        "/": {"service": None, "status": None},
        "/api/alerts": {"total": None, "alerts": None},
        "/api/stats": {"total_events": None, "alerts_by_severity": None, "alerts_by_protocol": None,
                       "top_ips": None, "top_credentials": None, "geoip": None},
        "/api/sessions": {"total": None, "funnel": None, "sessions": None},
        "/api/campaigns": {"total": None, "campaigns": None},
        "/api/families": {"total": None, "families": None},
        "/api/navigator": {"techniques": None},
        "/api/blocklist": "",
        "/api/attackers/": {"ip": None},
    }


def null_field_routes():
    """Items present, but most of their fields are null."""
    routes = normal_routes()
    alerts_ = [{k: None for k in a} for a in alerts()]
    sessions_ = [{k: None for k in s} for s in sessions()["sessions"]]
    routes["/api/alerts"] = {"total": len(alerts_), "alerts": alerts_}
    routes["/api/sessions"] = {"total": len(sessions_), "funnel": [], "sessions": sessions_}
    camps = copy.deepcopy(campaigns())
    camps["campaigns"][0].update({"ips": None, "servers": None, "reasons": None, "size": None})
    routes["/api/campaigns"] = camps
    fams = copy.deepcopy(families())
    fams["families"][0].update({"ips": None, "label": None, "common_behavior": None, "size": None})
    routes["/api/families"] = fams
    return routes
