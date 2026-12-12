# journey.py - parcursul atacatorului: ce incearca sa obtina (miscari), ce fel de atacator e (tipologie)
# si un nivel hibrid intre regulile vechi si tipologie, cu un tabel invatat din sesiuni etichetate.
# Ruleaza in umbra: fisa atacatorului, /api/journeys si tune_thresholds.py il arata langa scorul vechi,
# dar alertele si blocklist-ul raman pe scorul vechi.

import json
import os
import re
from functools import lru_cache

from filters import check_command, unobfuscate
from scoring import score_to_severity, session_score
from sessions import COUNT_TEXT

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WEIGHTS_FILE = os.environ.get("JOURNEY_WEIGHTS", os.path.join(BASE_DIR, "journey_weights.json"))
LEVELS = ["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
MIN_SAMPLES = 5
CACHED_TEXT = 2000

MOVES = ["look", "trap", "get", "run", "stay", "hide", "compete", "cpu", "take", "spread", "control", "destroy"]

RULE_MOVES = {
    "system_discovery": "look", "user_discovery": "look", "hardware_discovery": "look", "busybox_probe": "look",
    "shell_probe": "look", "read_passwd": "look", "persistence_check": "look",
    "honeypot_check": "trap",
    "download_attempt": "get", "download_command": "get",
    "make_executable": "run", "python_exec": "run", "perl_exec": "run", "background_process": "run",
    "cron_persistence": "stay", "ssh_key_persistence": "stay", "boot_persistence": "stay",
    "service_persistence": "stay", "account_create": "stay", "password_change": "stay",
    "clear_logs": "hide", "clear_history": "hide", "decode_payload": "hide", "attribute_change": "hide",
    "firewall_tamper": "hide",
    "competitor_check": "compete",
    "cryptominer": "cpu",
    "read_shadow": "take", "credential_harvest": "take", "sms_harvest": "take", "honeytoken_read": "take",
    "network_scan": "spread", "lateral_movement": "spread",
    "reverse_shell": "control", "netcat": "control",
}

IP = r"\d{1,3}(?:\.\d{1,3}){3}"
LOG_DAEMONS = r"(?:syslogd|klogd|rsyslogd|auditd)"
# semne care nu depind de numele programului: wget ascuns cu tr, minerul redenumit, reverse shell prin telnet.
# command_counts din fise are comenzile cu litere mici (filters.same_spacing): HISTSIZE vine si ca histsize.
GENERIC_MOVES = [
    ("get", re.compile(rf"(?i:https?|ftp|tftp)://|(?<!/)\b{IP}(?::\d+)?/\S+")),
    # loader-ul Mirai scrie binarul cu echo: incepe cu antetul ELF
    ("get", re.compile(r"\\x7f\\x45\\x4c\\x46|\x7fELF", re.IGNORECASE)),
    ("run", re.compile(r"(?:^|[;&|(]\s*|nohup\s+)(?:\./|/tmp/|/var/tmp/|/dev/shm/)\S+|"
                       r"(?:^|[;&|]\s*)(?:busybox\s+)?(?:sh|bash|ash)\s+(?!-c\b)[\w./-]+|\|\s*(?:sh|bash|ash)\b")),
    ("stay", re.compile(r"(?:>>?|\btee\b(?:\s+-a)?|\bsed\s+-i\S*\s+'[^']*'|\bcp\s+\S+)\s*"
                        r"(?:/etc/(?:inittab|profile|rc|init\.d|cron|systemd|ld\.so\.preload|shadow|passwd|sudoers)"
                        r"|~?/?(?:root/)?\.(?:ssh|profile|bashrc))")),
    # $(...) sau `...` in locul numelui programului ascunde ce ruleaza; "for p in `cat ...`" nu
    ("hide", re.compile(rf"(?:^|[;&|]\s*)(?:\$\(|`)|\b(?:killall|pkill|kill)\b[^;|&]*\b{LOG_DAEMONS}\b"
                        r"|/dev/null\s+\S*history|history\S*\s+/dev/null|(?i:\bHIST(?:SIZE|FILESIZE)=0|\bunset\s+HISTFILE)"
                        r"|\b(?:kworker|kswapd\d*|ksoftirqd|kthreadd)\b")),
    ("cpu", re.compile(r"\s-o\s+\S+:\d{2,5}\b.*\s-u\s|--cpu|stratum")),
    ("control", re.compile(rf"\b{IP}\s+\d{{2,5}}\s*\|\s*/?(?:bin/)?(?:sh|bash)|/inet/tcp/")),
    ("compete", re.compile(rf"\b(?:killall|pkill)\s+(?:-\S+\s+)*(?!{LOG_DAEMONS})[^\s-]\S*\s+[^\s-]\S*\s+[^\s-]\S*")),
    ("destroy", re.compile(r"\brm\s+-rf\s+/(?:\s|$|\*)|\bdd\s+if=/dev/(?:zero|urandom)\s+of=/dev/|\bmkfs")),
]
SHADOW_WRITE = re.compile(r"\bsed\s+-i[^;|&]*/etc/shadow|>\s*/etc/shadow")


def judge(command):
    """(alerta veche sau None, miscarile comenzii). Comenzile scurte (aproape toate) se tin minte."""
    if len(command) <= CACHED_TEXT:
        return _judge(command)
    return _judge.__wrapped__(command)


@lru_cache(maxsize=4096)
def _judge(command):
    verdict = check_command({"payload_details": {"command": command}})
    alert = None
    moves = []
    if verdict.is_threat:
        alert = {"rule": verdict.rule, "score": verdict.score, "details": {"also": verdict.details.get("also", [])}}
        for rule in [verdict.rule] + alert["details"]["also"]:
            if rule in RULE_MOVES and RULE_MOVES[rule] not in moves:
                moves.append(RULE_MOVES[rule])
    text = unobfuscate(command)
    for move, pattern in GENERIC_MOVES:
        if move not in moves and (pattern.search(command) or pattern.search(text)):
            moves.append(move)
    if SHADOW_WRITE.search(command):   # scrie in shadow = isi pune parola, nu o fura
        moves = [move for move in moves if move != "take"] + (["stay"] if "stay" not in moves else [])
    return alert, tuple(moves)


def journey(commands, downloads=()):
    """Miscarile, in ordinea in care apar prima data."""
    moves = ["get"] if downloads else []
    for command in commands:
        for move in judge(command)[1]:
            if move not in moves:
                moves.append(move)
    return moves


def typology(moves):
    """{'type': cod, 'level': 1-4, 'also': [alte coduri]}. Textele sunt in texts.py (JOURNEY_TYPE_LABELS)."""
    m = set(moves)
    found = []
    if "control" in m:
        found.append(["remote_control", 4])
    miner = "cpu" in m or ("compete" in m and "run" in m)
    if miner:
        found.append(["cryptominer", 4 if m & {"run", "stay"} else 3])
    if "get" in m and "run" in m:
        found.append(["botnet_loader", 4])
    elif "get" in m:
        found.append(["tool_fetch", 3])
    elif "run" in m:
        found.append(["runs_code", 3])
    if "stay" in m:
        found.append(["persistence", 4])
    if "destroy" in m:
        found.append(["destroyer", 4])
    if "take" in m:
        found.append(["data_thief", 3])
    if "spread" in m:
        found.append(["pivot", 3])
    if "compete" in m and not miner:
        found.append(["competitor_killer", 3])
    if "hide" in m:
        # cine isi ascunde urmele dupa ce a facut ceva grav e mai periculos decat fara
        for item in found:
            item[1] = 4 if item[1] == 3 else item[1]
        found.append(["covers_tracks", max([level for _, level in found], default=3)])
    if not found and "trap" in m:
        found.append(["honeypot_tester", 2])
    if not found and "look" in m:
        found.append(["recon", 1])
    if not found:
        found.append(["no_goal", 1])
    level = max(level for _, level in found)
    main = next(code for code, lvl in found if lvl == level)
    return {"type": main, "level": level, "also": [code for code, _ in found if code != main]}


def rules_level(commands):
    """Nivelul dat de regulile vechi comenzilor (scoring.session_score), fara login: capcana accepta
    parolele din fabrica, deci login-ul nu spune nimic despre ce vrea atacatorul."""
    alerts = [alert for alert in (judge(command)[0] for command in commands) if alert is not None]
    return LEVELS.index(score_to_severity(session_score(alerts)))


def hybrid_level(rules, typology_level, weights=None):
    """Nivelul din tabelul invatat (vechi, tipologie) -> nivel; celula fara destule exemple = cel mai mare
    dintre cele doua."""
    level = ((weights or {}).get("table") or {}).get(f"{rules},{typology_level}")
    return max(rules, typology_level) if level is None else level


def assess(commands, downloads=(), weights=None):
    moves = journey(commands, downloads)
    kind = typology(moves)
    rules = rules_level(commands)
    return {
        "moves": moves,
        "type": kind["type"],
        "also": kind["also"],
        "rules_severity": LEVELS[rules],
        "typology_severity": LEVELS[kind["level"]],
        "severity": LEVELS[hybrid_level(rules, kind["level"], weights)],
        "weights": (weights or {}).get("trained"),
    }


def from_summaries(summaries):
    """(comenzi, descarcari) din fisele sesiunilor. Fisa tine primele 50 de comenzi, dar numara pana la
    100 diferite: luam si numaratoarea, ca 'ruleaza' de dupa 50 de linii echo sa nu scape."""
    commands, downloads = [], []
    for summary in summaries:
        counted = [c for c in summary.get("command_counts") or {} if len(c) < COUNT_TEXT]
        for command in list(summary.get("commands") or []) + counted:
            if command not in commands:
                commands.append(command)
        downloads += summary.get("downloads") or []
    return commands, downloads


def collect(found, event):
    """Adauga evenimentul la {ip: (comenzi diferite, descarcari)}."""
    payload = event.get("payload_details") or {}
    kind = event.get("event_type")
    if kind not in ("command_exec", "file_download"):
        return
    commands, downloads = found.setdefault(event["source_ip"], ([], set()))
    command = payload.get("command") or ""
    if kind == "command_exec" and command and command not in commands:
        commands.append(command)
    if kind == "file_download" or payload.get("extracted_url"):
        downloads.add(payload.get("extracted_url") or "download")


def journeys_by_ip(events):
    found = {}
    for event in events:
        collect(found, event)
    return found


def summarize(rows):
    """Cate parcursuri la fiecare nivel, dupa regulile vechi, tipologie si hibrid, plus tipologiile."""
    result = {}
    for name, key in (("rules", "rules_severity"), ("typology", "typology_severity"), ("hybrid", "severity")):
        result[name] = {level: sum(1 for row in rows if row[key] == level) for level in LEVELS}
    types = {}
    for row in rows:
        types[row["type"]] = types.get(row["type"], 0) + 1
    result["types"] = dict(sorted(types.items(), key=lambda item: -item[1]))
    return result


# --- tabelul hibrid ----------------------------------------------------------

def level_of(label):
    """'HIGH' / 'high' / 3 / '3' -> 3; altceva -> None."""
    text = str(label).strip().upper()
    if text in LEVELS:
        return LEVELS.index(text)
    if text.isdigit() and int(text) < len(LEVELS):
        return int(text)
    return None


def labeled_levels(rows):
    """[(nivel vechi, nivel tipologie, eticheta)] din randurile {'commands': [...], 'label': 'HIGH'}
    care au eticheta si comenzi."""
    samples = []
    for row in rows:
        label = level_of(row.get("label", ""))
        commands = [c for c in row.get("commands") or [] if isinstance(c, str)]
        if label is None or not commands:
            continue
        downloads = row.get("downloads") or ()
        samples.append((rules_level(commands), typology(journey(commands, downloads))["level"], label))
    return samples


def fit_table(samples, min_samples=MIN_SAMPLES):
    """(tabel, numaratori): fiecare celula (vechi, tipologie) cu cel putin min_samples exemple primeste
    nivelul pus cel mai des de oameni (la egalitate, cel mai mic)."""
    counts = {}
    for rules, typology_level, label in samples:
        counts.setdefault(f"{rules},{typology_level}", [0] * len(LEVELS))[label] += 1
    table = {key: labels.index(max(labels)) for key, labels in counts.items() if sum(labels) >= min_samples}
    return dict(sorted(table.items())), dict(sorted(counts.items()))


def make_weights(samples, min_samples=MIN_SAMPLES, source="", trained=None):
    """Tabelul hibrid din [(vechi, tipologie, eticheta)], gata de scris in journey_weights.json."""
    table, counts = fit_table(samples, min_samples)
    return {"version": 1, "trained": trained, "source": source, "samples": len(samples),
            "min_samples": min_samples, "table": table, "counts": counts}


def valid_table(table):
    if not isinstance(table, dict):
        return False
    for key, value in table.items():
        parts = key.split(",") if isinstance(key, str) else []
        if (len(parts) != 2 or not all(p.isdigit() and int(p) < len(LEVELS) for p in parts)
                or not isinstance(value, int) or isinstance(value, bool) or not 0 <= value < len(LEVELS)):
            return False
    return True


def load_weights(path=WEIGHTS_FILE):
    """Tabelul hibrid din fisier, sau None (lipseste / stricat: hibridul = cel mai mare dintre cele doua)."""
    try:
        with open(path, encoding="utf-8") as f:
            weights = json.load(f)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as error:
        print(f"[!] {path} nu se poate citi ({error}): hibridul merge fara tabel")
        return None
    if not isinstance(weights, dict) or not valid_table(weights.get("table")):
        print(f"[!] {path} nu are un tabel valid: hibridul merge fara tabel")
        return None
    return weights
