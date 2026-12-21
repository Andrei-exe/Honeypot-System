"""English view of the engine's attacker journeys (/api/journeys): what each IP was after.

The engine sends Romanian labels next to stable codes ("type": "cryptominer", "moves": ["get", "run"]).
The dashboard only trusts the codes and maps them to short English text here. Unknown codes are shown
as the code itself (never the Romanian label), so a new engine typology still reads sensibly.
Everything is null-safe: a missing or broken journeys reply simply means "no journey data".
"""

JOURNEY_TYPES = {
    "remote_control": "Remote control (reverse shell)",
    "cryptominer": "Crypto-miner",
    "botnet_loader": "Botnet recruiter (fetch and run)",
    "tool_fetch": "Fetched tools, did not run them yet",
    "runs_code": "Ran code on the box",
    "persistence": "Left a back door (persistence)",
    "destroyer": "Tried to destroy the system",
    "data_thief": "Data thief",
    "pivot": "Used the box as a stepping stone",
    "competitor_killer": "Took over the box (killed rivals)",
    "covers_tracks": "Covered its tracks",
    "honeypot_tester": "Checked for a honeypot",
    "recon": "Looked around (recon)",
    "no_goal": "No clear goal",
}

MOVES = {
    "look": "looked around",
    "trap": "checked for a trap",
    "get": "fetched a tool",
    "run": "ran it",
    "stay": "made sure to come back",
    "hide": "hid its tracks",
    "compete": "kicked out rivals",
    "cpu": "used the CPU",
    "take": "stole data",
    "spread": "attacked further",
    "control": "took remote control",
    "destroy": "destroyed things",
}

SEVERITIES = {"NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"}


def _codes(value):
    if not isinstance(value, list):
        return []
    return [str(v) for v in value if isinstance(v, (str, int)) and str(v)]


def _label(code, table):
    return table.get(code) or code.replace("_", " ")


def translate_journey(row):
    """One engine journey -> {ip, type, type_label, moves, move_labels, also, also_labels, severity, sessions,
    last_seen}. Returns None when the row has no usable IP."""
    if not isinstance(row, dict):
        return None
    ip = row.get("ip")
    if not isinstance(ip, str) or not ip:
        return None
    jtype = row.get("type") if isinstance(row.get("type"), str) else ""
    moves = _codes(row.get("moves"))
    also = [c for c in _codes(row.get("also")) if c != jtype]
    severity = row.get("severity") if row.get("severity") in SEVERITIES else "NONE"
    sessions = row.get("sessions")
    return {
        "ip": ip,
        "type": jtype,
        "type_label": _label(jtype, JOURNEY_TYPES) if jtype else "",
        "moves": moves,
        "move_labels": [_label(m, MOVES) for m in moves],
        "also": also,
        "also_labels": [_label(c, JOURNEY_TYPES) for c in also],
        "severity": severity,
        "sessions": sessions if isinstance(sessions, int) and sessions >= 0 else 0,
        "last_seen": row.get("last_seen") if isinstance(row.get("last_seen"), str) else "",
    }


def translate_journeys(payload):
    """Engine /api/journeys reply (or anything else) -> list of English journeys, engine order kept."""
    rows = payload.get("journeys") if isinstance(payload, dict) else None
    if not isinstance(rows, list):
        return []
    out = []
    for row in rows:
        item = translate_journey(row)
        if item:
            out.append(item)
    return out
