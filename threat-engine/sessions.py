# sessions.py - fisa unei sesiuni: cine, cand, cat a durat, ce a incercat si ce a facut.
#
# Fisa se construieste PE BUCATI (add_events): baza de date o tine in tabelul sessions si o
# actualizeaza la fiecare lot de la agent, fara sa recitesca evenimentele vechi ale sesiunii.
# Aceeasi fisa iese si daca primeste toate evenimentele deodata (session_summary).

from filters import (command_words, parse_time, same_spacing, revealed_commands, hidden_urls,
                     is_persistence, tool_used)
from fingerprint import script_hash
from tags import event_tags

# etapele kill chain, in ordine. Coduri fixe: textul afisat e in texts.py (STAGE_LABELS).
STAGES = ["connect", "login_attempt", "login_success", "commands", "download", "persistence"]

# Comportament (etichete puse de fisa, la final; textul e in texts.py, TAG_LABELS):
# persistenta la cateva secunde dupa login = vierme automat (un lant intreg poate dura sub 4 secunde);
FAST_PERSISTENCE_SECONDS = 5
# o sesiune de bot are ~20 de comenzi in ~20 de secunde; un om tasteaza: cateva secunde intre comenzi.
HUMAN_PACE_SECONDS = 3
HUMAN_MIN_COMMANDS = 3
BEHAVIOR_TAGS = {"fast_persistence", "human_like"}

DOWNLOAD_COMMANDS = ["wget", "curl", "tftp", "ftpget"]

# Persistenta: aceeasi verificare ca la reguli (filters.is_persistence). "crontab -l" doar citeste.

# Cate comenzi / parole / useri / descarcari pastreaza fisa unei sesiuni (agentul permite pana la
# 1000 de comenzi). Etapele si numarul de login-uri se calculeaza pe TOATE evenimentele.
LIST_LIMIT = 50
# De cate ori a rulat fiecare comanda (si cd, ls), pentru TOATE comenzile: {comanda: de cate ori}.
# Cel mult COUNT_LIMIT comenzi diferite, fiecare taiata la COUNT_TEXT caractere.
COUNT_LIMIT = 100
COUNT_TEXT = 200


def get_timestamp(event):
    return event.get("timestamp", "")


def group_sessions(events):
    """Pune evenimentele in 'sertare' dupa session_id: {session_id: [evenimente]}."""
    sessions = {}
    for event in events:
        session_id = event.get("session_id")
        if not session_id:
            continue
        if session_id not in sessions:
            sessions[session_id] = []
        sessions[session_id].append(event)

    for session_id in sessions:
        sessions[session_id].sort(key=get_timestamp)
    return sessions


def is_download(command, payload):
    if payload.get("extracted_url"):
        return True
    words = command_words(command)
    return any(word in DOWNLOAD_COMMANDS and tool_used(command, word) for word in set(words))


def seconds_between(start, end):
    """Secundele de la start la end (texte ISO), sau None daca lipseste una."""
    first, last = parse_time(start), parse_time(end)
    if first is None or last is None:
        return None
    return round((last - first).total_seconds(), 1)


def behavior_tags(summary):
    """Etichetele de comportament, din campurile fisei (aceleasi oricum ar veni loturile)."""
    tags = []
    to_persistence = summary["seconds_to_persistence"]
    if to_persistence is not None and to_persistence <= FAST_PERSISTENCE_SECONDS:
        tags.append("fast_persistence")
    pace = summary["pace_seconds"]
    if summary["command_count"] >= HUMAN_MIN_COMMANDS and pace is not None and pace >= HUMAN_PACE_SECONDS:
        tags.append("human_like")
    return tags


def new_summary(session_id):
    return {
        "session_id": session_id,
        "source_ip": None,
        "protocol": None,
        "node_id": None,
        "start": None,
        "end": None,
        "duration_seconds": None,
        "login_attempts": 0,
        "successful_login": None,
        "passwords": [],
        "usernames": [],
        "commands": [],
        "downloads": [],
        "stages": ["connect"],
        "command_count": 0,              # TOATE comenzile (lista de mai sus tine doar primele 50)
        "command_counts": {},            # {comanda: de cate ori a rulat}, vezi COUNT_LIMIT
        "first_command_at": None,
        "last_command_at": None,
        "pace_seconds": None,            # secunde intre doua comenzi, in medie
        "login_success_at": None,
        "persistence_at": None,
        "seconds_to_persistence": None,  # de la login reusit la prima persistenta
        "script_hash": None,             # amprenta scriptului (fingerprint.py)
        "tags": [],                      # unelte, boti cunoscuti, comportament (tags.py, behavior_tags)
    }


def add_to_list(items, value, unique=False):
    """Adauga in lista fisei, pana la LIST_LIMIT elemente."""
    if len(items) < LIST_LIMIT and not (unique and value in items):
        items.append(value)


def count_command(counts, command):
    """counts[comanda] += 1; o comanda noua intra doar daca mai e loc (COUNT_LIMIT)."""
    key = same_spacing(command)[:COUNT_TEXT]
    if key in counts or len(counts) < COUNT_LIMIT:
        counts[key] = counts.get(key, 0) + 1


def add_stage(summary, stage):
    """Etapele raman mereu in ordinea din STAGES."""
    if stage not in summary["stages"]:
        summary["stages"].append(stage)
        summary["stages"].sort(key=STAGES.index)


def add_events(summary, events):
    """Adauga evenimentele unei sesiuni (in ordinea in care au avut loc) la fisa ei.
    Comenzile conteaza ca etapa doar dupa un login reusit."""
    # o fisa salvata de o versiune mai veche n-are campurile noi: le primeste goale
    for key, value in new_summary(summary["session_id"]).items():
        summary.setdefault(key, value)

    for event in events:
        event_type = event.get("event_type")
        payload = event.get("payload_details") or {}
        creds = event.get("credentials") or {}
        when = event.get("timestamp")

        if summary["start"] is None:
            summary["source_ip"] = event.get("source_ip")
            summary["protocol"] = event.get("protocol")
            summary["node_id"] = event.get("node_id")
            summary["start"] = when
        summary["end"] = when

        for tag in event_tags(event):
            add_to_list(summary["tags"], tag, unique=True)

        if event_type == "login_attempt":
            summary["login_attempts"] += 1
            add_stage(summary, "login_attempt")
            if creds.get("password", ""):
                add_to_list(summary["passwords"], creds["password"], unique=True)
            if creds.get("username", ""):
                add_to_list(summary["usernames"], creds["username"], unique=True)
            if creds.get("success"):
                add_stage(summary, "login_success")
                if summary["successful_login"] is None:
                    summary["successful_login"] = f"{creds.get('username', '')}:{creds.get('password', '')}"
                    summary["login_success_at"] = when

        elif event_type == "command_exec" and "login_success" in summary["stages"]:
            add_stage(summary, "commands")
            raw = payload.get("command") or ""
            # ca la reguli (filters.py): si textul ascuns (w"g"et, base64)
            texts = [same_spacing(raw)] + revealed_commands(raw)
            if any(is_download(text, payload) for text in texts):
                add_stage(summary, "download")
            if any(is_persistence(text) for text in texts):
                add_stage(summary, "persistence")
                if summary["persistence_at"] is None:
                    summary["persistence_at"] = when

        elif event_type == "file_download":
            add_stage(summary, "download")

        if event_type == "command_exec":
            raw = payload.get("command") or ""
            add_to_list(summary["commands"], raw)
            summary["command_count"] += 1
            count_command(summary["command_counts"], raw)
            if summary["first_command_at"] is None:
                summary["first_command_at"] = when
            summary["last_command_at"] = when
            for url in hidden_urls(raw):   # serverul de malware ascuns in base64: tot la corelare
                add_to_list(summary["downloads"], url)
        if payload.get("extracted_url"):
            add_to_list(summary["downloads"], payload["extracted_url"])

    summary["duration_seconds"] = seconds_between(summary["start"], summary["end"])
    summary["seconds_to_persistence"] = seconds_between(summary["login_success_at"], summary["persistence_at"])
    if summary["command_count"] >= 2:
        span = seconds_between(summary["first_command_at"], summary["last_command_at"])
        if span is not None:
            summary["pace_seconds"] = round(span / (summary["command_count"] - 1), 1)
    summary["script_hash"] = script_hash(summary["commands"])
    summary["tags"] = [tag for tag in summary["tags"] if tag not in BEHAVIOR_TAGS] + behavior_tags(summary)
    return summary


def session_summary(session_id, session_events):
    """Fisa unei sesiuni din toate evenimentele ei deodata."""
    return add_events(new_summary(session_id), sorted(session_events, key=get_timestamp))


def kill_chain_funnel(summaries):
    """Cate sesiuni au ajuns la fiecare etapa: [('connect', 18), ...]."""
    funnel = []
    for stage in STAGES:
        count = 0
        for summary in summaries:
            if stage in summary["stages"]:
                count += 1
        funnel.append((stage, count))
    return funnel
