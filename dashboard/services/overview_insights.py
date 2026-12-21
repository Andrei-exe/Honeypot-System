"""Aggregates for the Overview page (hero numbers, protocol cards, charts, sankey, malware, tarpit).

Everything here works on already-normalized alerts (services.normalizer.normalize_alert) and on the
raw session summaries from the engine. Every input is treated as untrusted: wrong types, nulls and
garbage items are skipped, never raised on. All timestamps are unix seconds (UTC); the browser turns
them into local time.
"""

import math
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from urllib.parse import urlsplit

from config import INTERACTIVE_PROTOCOLS

PROTO_KEYS = ("SSH", "TELNET", "HTTP", "FTP")
HI_SEV = {"HIGH", "CRITICAL"}
DAY = 86400.0
HOUR = 3600.0
SKEW = 300.0  # alerts a few minutes "in the future" (clock skew) still count as now

# Bucket sizes a person can read at a glance (seconds)
NICE_STEPS = (1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400,
              172800, 604800)

RANGES = {"24h": DAY, "7d": 7 * DAY, "30d": 30 * DAY}

STAGES = ("Probe", "Login", "Recon", "Download", "Persist")
# engine stage codes and the Romanian stage names (older engines only send those)
_STAGE_ALIASES = {
    "connect": "connect", "conectare": "connect",
    "login_attempt": "login_attempt", "incercare login": "login_attempt",
    "login_success": "login_success", "login reusit": "login_success",
    "commands": "commands", "comenzi": "commands",
    "download": "download", "descarcare": "download",
    "persistence": "persistence", "persistenta": "persistence",
}
_PERSIST_TECHNIQUES = ("T1053", "T1098", "T1543", "T1037", "T1547", "T1136")
_SHA_CHARS = set("0123456789abcdef")


def parse_ts(value):
    """ISO-8601 string -> unix seconds (float), or None."""
    if not isinstance(value, str) or not value:
        return None
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    try:
        ts = dt.timestamp()
    except (OverflowError, OSError, ValueError):
        return None
    return ts if math.isfinite(ts) else None


def _num(value):
    try:
        n = float(value)
    except (TypeError, ValueError):
        return 0.0
    return n if math.isfinite(n) and n > 0 else 0.0


def _str(value, limit=200):
    return value[:limit] if isinstance(value, str) else ""


def _list(value):
    return [x for x in value if x is not None] if isinstance(value, list) else []


def _proto_of(value):
    return value.upper() if isinstance(value, str) and value else "OTHER"


def _rows(alerts):
    rows = []
    for al in alerts or []:
        if not isinstance(al, dict):
            continue
        ts = parse_ts(al.get("timestamp"))
        if ts is None:
            continue
        sev = al.get("severity") if isinstance(al.get("severity"), str) else "NONE"
        tags = al.get("tags") if isinstance(al.get("tags"), list) else []
        creds = al.get("credentials") if isinstance(al.get("credentials"), dict) else {}
        rows.append({
            "ts": ts,
            "proto": _proto_of(al.get("protocol")),
            "sev": sev.upper(),
            "ip": al.get("source_ip") if isinstance(al.get("source_ip"), str) else "",
            "auth_ok": "AUTH_OK" in tags or bool(creds.get("success")),
            "creds": bool(creds),
            "mirai": "MIRAI" in tags,
        })
    return rows


def _pick_step(span, max_buckets):
    for s in NICE_STEPS:
        if span / s <= max_buckets:
            return s
    return float(math.ceil(span / max_buckets / DAY) * DAY)


def _series(rows, start, end, now, max_buckets=40, pad=True):
    """Counts per bucket for the rows in [start, end], clipped to the span that has data.

    The bucket size comes from the real data span, so a burst of one minute is drawn in seconds and a
    week of traffic in hours. With pad=True a zero bucket is added before the first and (if that time has
    passed) after the last bucket, so a lone burst rises from and falls back to the baseline.
    """
    sel = [r for r in rows if start <= r["ts"] <= end]
    if not sel:
        return {"start": None, "step": 0, "all": [], "hi": [], "crit": [], "count": 0}
    first = min(r["ts"] for r in sel)
    last = max(r["ts"] for r in sel)
    step = _pick_step(max(1.0, last - first), max_buckets - (2 if pad else 0))
    b0 = math.floor(first / step) * step
    n = int((last - b0) // step) + 1
    if pad:
        b0 -= step
        n += 1
        if b0 + (n + 1) * step <= now:
            n += 1
    out_all, out_hi, out_crit = [0] * n, [0] * n, [0] * n
    hi_edge = b0 + n * step
    # count from every row (not just the selection), so a padding bucket shows what really happened then
    for r in rows:
        if r["ts"] < b0 or r["ts"] >= hi_edge:
            continue
        i = min(n - 1, max(0, int((r["ts"] - b0) // step)))
        out_all[i] += 1
        if r["sev"] in HI_SEV:
            out_hi[i] += 1
        if r["sev"] == "CRITICAL":
            out_crit[i] += 1
    return {"start": b0, "step": step, "all": out_all, "hi": out_hi, "crit": out_crit, "count": len(sel)}


def _summary(rows):
    by_proto = Counter(r["proto"] for r in rows)
    return {
        "count": len(rows),
        "critical": sum(1 for r in rows if r["sev"] == "CRITICAL"),
        "high": sum(1 for r in rows if r["sev"] == "HIGH"),
        "ips": len({r["ip"] for r in rows if r["ip"]}),
        "logins": sum(1 for r in rows if r["auth_ok"]),
        "by_proto": dict(by_proto),
    }


def _sparks(sel, rows, now, n=16):
    """Per-protocol counts on one shared time axis (same bucketing as the main chart, at most n points),
    with a bucket on each side so a single burst draws as a peak, not as a cliff."""
    if not sel:
        return {k: [0] * n for k in PROTO_KEYS}
    first = min(r["ts"] for r in sel)
    last = max(r["ts"] for r in sel)
    step = _pick_step(max(1.0, last - first), n - 2)
    b0 = math.floor(first / step) * step - step
    size = int((last - b0) // step) + 1
    if b0 + (size + 1) * step <= now:
        size += 1
    out = {k: [0] * size for k in PROTO_KEYS}
    for r in rows:
        i = int((r["ts"] - b0) // step)
        if r["proto"] in out and 0 <= i < size:
            out[r["proto"]][i] += 1
    return out


def _hero_and_protocols(rows, now):
    first_ts = min((r["ts"] for r in rows), default=None)
    cur = [r for r in rows if now - DAY < r["ts"] <= now + SKEW]
    prev = [r for r in rows if now - 2 * DAY < r["ts"] <= now - DAY]
    if cur:
        kind, sel = "24h", cur
        # a delta only makes sense when the honeypot was already watching for (almost) all of the previous day
        prev_ok = bool(prev) and first_ts is not None and first_ts <= now - 2 * DAY + DAY * 0.25
    else:
        kind, sel, prev_ok = "all", rows, False
    hero = _summary(sel)
    hero["kind"] = kind
    hero["start"] = min((r["ts"] for r in sel), default=None)
    hero["end"] = max((r["ts"] for r in sel), default=None)
    hero["prev"] = _summary(prev) if prev_ok else None

    sparks = _sparks(sel, rows, now)
    protocols = []
    for key in PROTO_KEYS:
        mine = [r for r in sel if r["proto"] == key]
        p_prev = hero["prev"]["by_proto"].get(key, 0) if hero["prev"] else None
        protocols.append({
            "key": key,
            "count": len(mine),
            "prev": p_prev,
            "ips": len({r["ip"] for r in mine if r["ip"]}),
            "logins_tried": sum(1 for r in mine if r["creds"]),
            "logins_ok": sum(1 for r in mine if r["auth_ok"]),
            "mirai": sum(1 for r in mine if r["mirai"]),
            "high": sum(1 for r in mine if r["sev"] in HI_SEV),
            "spark": sparks[key],
        })
    return hero, protocols


def _hours(rows, now, days=31):
    """Sparse hourly counts for the last `days` days: [[hour_start, all, high+crit, critical], ...]."""
    acc = defaultdict(lambda: [0, 0, 0])
    lo = now - days * DAY
    for r in rows:
        if r["ts"] < lo:
            continue
        h = math.floor(r["ts"] / HOUR) * HOUR
        b = acc[h]
        b[0] += 1
        if r["sev"] in HI_SEV:
            b[1] += 1
        if r["sev"] == "CRITICAL":
            b[2] += 1
    return [[h, *acc[h]] for h in sorted(acc)]


def _stage_codes(sess):
    codes = set()
    for key in ("stage_codes", "stages"):
        for s in _list(sess.get(key)):
            if isinstance(s, str):
                code = _STAGE_ALIASES.get(s.strip().lower())
                if code:
                    codes.add(code)
    if _list(sess.get("downloads")):
        codes.add("download")
    if _list(sess.get("commands")):
        codes.add("commands")
    if sess.get("successful_login"):
        codes.add("login_success")
    if _num(sess.get("login_attempts")):
        codes.add("login_attempt")
    return codes


def _deepest_stage(codes):
    if "persistence" in codes:
        return "Persist"
    if "download" in codes:
        return "Download"
    if "commands" in codes:
        return "Recon"
    if "login_attempt" in codes or "login_success" in codes:
        return "Login"
    return "Probe"


def _alert_stage(al):
    tech = al.get("technique") if isinstance(al.get("technique"), str) else ""
    tags = al.get("tags") if isinstance(al.get("tags"), list) else []
    ev = al.get("event_type") if isinstance(al.get("event_type"), str) else ""
    if tech.startswith(_PERSIST_TECHNIQUES):
        return "Persist"
    if ev == "file_download" or "MALWARE_HASH" in tags or "PAYLOAD_URL" in tags or tech.startswith("T1105"):
        return "Download"
    if ev == "command_exec":
        return "Recon"
    if al.get("credentials") or ev == "login_attempt":
        return "Login"
    return "Probe"


def _side_label(proto):
    if proto in ("SSH", "FTP", "HTTP"):
        return proto
    if proto == "TELNET":
        return "Telnet"
    return "Tarpit"


def _sankey(alerts, sessions):
    """Protocol -> deepest stage reached, one count per session (alerts without a known session too)."""
    pairs = Counter()
    known = set()
    known_ip_proto = set()  # alerts without a session id still belong to a session of that IP + protocol
    for s in sessions:
        sid = s.get("session_id")
        if isinstance(sid, str) and sid:
            known.add(sid)
        known_ip_proto.add((s.get("source_ip"), _proto_of(s.get("protocol"))))
        pairs[(_side_label(_proto_of(s.get("protocol"))), _deepest_stage(_stage_codes(s)))] += 1

    rank = {name: i for i, name in enumerate(STAGES)}
    orphans = {}
    for al in alerts or []:
        if not isinstance(al, dict):
            continue
        sid = al.get("session_id") if isinstance(al.get("session_id"), str) else ""
        if sid and sid in known:
            continue
        proto = _proto_of(al.get("protocol"))
        if not sid and (al.get("source_ip"), proto) in known_ip_proto:
            continue
        key = sid or f"{al.get('source_ip')}|{proto}"
        stage = _alert_stage(al)
        cur = orphans.get(key)
        if cur is None or rank[stage] > rank[cur[1]]:
            orphans[key] = (proto, stage)
    for proto, stage in orphans.values():
        pairs[(_side_label(proto), stage)] += 1

    left_tot = Counter()
    right_tot = Counter()
    for (a, b), v in pairs.items():
        left_tot[a] += v
        right_tot[b] += v
    left = [lbl for lbl, _ in sorted(left_tot.items(), key=lambda kv: (-kv[1], kv[0]))]
    right = [s for s in STAGES if right_tot.get(s)]
    flows = [{"from": left.index(a), "to": right.index(b), "value": v} for (a, b), v in sorted(pairs.items())]
    return {
        "left": [{"label": lbl, "value": left_tot[lbl]} for lbl in left],
        "right": [{"label": lbl, "value": right_tot[lbl]} for lbl in right],
        "flows": flows,
        "total": sum(pairs.values()),
    }


def _file_name(url):
    try:
        parts = urlsplit(url)
        name = (parts.path or "").rstrip("/").rsplit("/", 1)[-1]
        return name or parts.netloc or url
    except ValueError:
        return url


def _valid_sha(value):
    s = value.strip().lower() if isinstance(value, str) else ""
    return s if len(s) == 64 and set(s) <= _SHA_CHARS else ""


def _malware(alerts, sessions, limit=6):
    """Files attackers tried to download: name, how often, from how many IPs, sha256 when the engine has one."""
    items = {}

    def touch(key, name, url, ts, ip, proto):
        it = items.get(key)
        if it is None:
            it = items[key] = {"name": _str(name, 160) or "unknown file", "url": _str(url, 300), "sha256": "",
                               "count": 0, "ips": set(), "last": None, "protocol": proto}
        it["count"] += 1
        if ip:
            it["ips"].add(ip)
        if ts is not None and (it["last"] is None or ts > it["last"]):
            it["last"] = ts
        return it

    for s in sessions:
        ts = parse_ts(s.get("end")) or parse_ts(s.get("start"))
        ip = s.get("source_ip") if isinstance(s.get("source_ip"), str) else ""
        for url in {u for u in _list(s.get("downloads")) if isinstance(u, str) and u}:
            touch(url[:300], _file_name(url), url, ts, ip, _proto_of(s.get("protocol")))

    for al in alerts or []:
        if not isinstance(al, dict):
            continue
        pd = al.get("payload_details") if isinstance(al.get("payload_details"), dict) else {}
        sha = _valid_sha(pd.get("sha256"))
        url = pd.get("extracted_url") if isinstance(pd.get("extracted_url"), str) else ""
        if not sha and al.get("event_type") != "file_download":
            continue
        name = pd.get("file_name") if isinstance(pd.get("file_name"), str) and pd.get("file_name") else _file_name(url)
        key = url[:300] or sha or name
        if not key:
            continue
        if key in items:
            it = items[key]
        else:
            ip = al.get("source_ip") if isinstance(al.get("source_ip"), str) else ""
            it = touch(key, name, url, parse_ts(al.get("timestamp")), ip, _proto_of(al.get("protocol")))
        if sha and not it["sha256"]:
            it["sha256"] = sha

    ranked = sorted(items.values(), key=lambda it: (-it["count"], -(it["last"] or 0), it["name"]))
    return {
        "total": sum(it["count"] for it in items.values()),
        "items": [{**it, "ips": len(it["ips"])} for it in ranked[:limit]],
    }


def _tarpit(sessions, alerts):
    raw = [s for s in sessions if _proto_of(s.get("protocol")) not in INTERACTIVE_PROTOCOLS
           and _proto_of(s.get("protocol")) != "HTTP"]
    sids = {s.get("session_id") for s in raw if isinstance(s.get("session_id"), str)}
    ports = Counter()
    for s in raw:
        p = s.get("target_port")
        if isinstance(p, int) and 0 < p < 65536:
            ports[p] += 1
    for al in alerts or []:
        if not isinstance(al, dict):
            continue
        if al.get("session_id") in sids or _proto_of(al.get("protocol")) == "TCP_RAW":
            p = al.get("target_port")
            if isinstance(p, int) and 0 < p < 65536:
                ports[p] += 1
    return {
        "sessions": len(raw),
        "ips": len({s.get("source_ip") for s in raw if isinstance(s.get("source_ip"), str)}),
        "held_seconds": round(sum(_num(s.get("duration_seconds")) for s in raw), 1),
        "ports": [p for p, _ in ports.most_common(3)],
    }


def latest_replay_session(sessions):
    """Newest interactive session that ran commands (what "Replay latest" opens), or None."""
    best, best_ts = None, None
    for s in sessions:
        proto = _proto_of(s.get("protocol"))
        if proto not in INTERACTIVE_PROTOCOLS or not _list(s.get("commands")):
            continue
        ts = parse_ts(s.get("last_command_at")) or parse_ts(s.get("end")) or parse_ts(s.get("start")) or 0.0
        if best is None or ts > best_ts:
            best, best_ts = s, ts
    return best


def build_insights(alerts, sessions, now=None):
    """Everything the Overview page draws, from normalized alerts + raw engine sessions."""
    sessions = [s for s in (sessions or []) if isinstance(s, dict)]
    rows = _rows(alerts)
    now = float(now if now is not None else time.time())
    last_ts = max((r["ts"] for r in rows), default=None)
    first_ts = min((r["ts"] for r in rows), default=None)
    if last_ts is not None and last_ts > now:
        now = last_ts  # engine clock ahead of ours: treat its newest alert as "now"

    hero, protocols = _hero_and_protocols(rows, now)
    volume = {"auto": _series(rows, -math.inf, math.inf, now)}
    for key, span in RANGES.items():
        volume[key] = _series(rows, now - span, now + SKEW, now)

    return {
        "now": now,
        "first_ts": first_ts,
        "last_ts": last_ts,
        "hero": hero,
        "protocols": protocols,
        "volume": volume,
        "bars_fine": _series(rows, -math.inf, math.inf, now, max_buckets=10, pad=False),
        "hours": _hours(rows, now),
        "sankey": _sankey(alerts, sessions),
        "malware": _malware(alerts, sessions),
        "tarpit": _tarpit(sessions, alerts),
    }
