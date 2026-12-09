from datetime import datetime, timedelta, timezone

from classification import classify
from events import parse_time
from sessions import STAGES
from scoring import score_to_severity, worst_session, SESSION_DAYS
from recommendations import recommend
from tags import password_tags
from intel import intel_summary
from journey import assess, from_summaries

# Un scaner oportunist trece la urmatorul IP; un IP care dispare luni intregi si apoi revine
# (SANS ISC) merita urmarit: atacatorul a tinut minte tinta.
LONG_PAUSE = timedelta(days=30)


def add_unique(items, value):
    if value and value not in items:
        items.append(value)


def longest_pause(timestamps):
    """Cea mai lunga pauza intre doua aparitii (timedelta), sau None daca e o singura aparitie."""
    times = sorted(when for when in (parse_time(t) for t in timestamps) if when is not None)
    if len(times) < 2:
        return None
    return max(after - before for before, after in zip(times, times[1:]))


def attacker_profile(ip, summaries, alerts, totals, now=None, intel=None, weights=None):
    """Fisa unui atacator. None daca nu stim nimic despre IP.

    summaries = sesiunile lui; alerts = ultimele lui alerte (ore, protocoale, tara);
    totals = din TOATE alertele lui (storage.ip_totals): cate sunt, scorul adunat, scorul cel mai
    mare si regulile. Asa scorul si cea mai grava severitate nu se pierd cand IP-ul are peste 500
    de alerte (un login reusit, CRITICAL, urmat de 500 de porturi scanate nu mai arata LOW).
    Scorul pe sesiune (scoring.py) se face din alerts, adica doar din ultimele lui alerte.
    intel = ce stiu sursele externe despre IP (IntelStore.get), daca ruleaza containerul intel/.
    weights = tabelul hibrid (journey.load_weights) pentru parcurs."""
    if not summaries and not alerts:
        return None

    first_seen = None
    last_seen = None
    protocols = []
    login_attempts = 0
    successful_logins = []
    commands = []
    downloads = []
    reached = set()
    tags = []
    passwords = []
    seen_at = []   # cand a aparut: inceputul fiecarei sesiuni si ora fiecarei alerte

    for summary in summaries:
        seen_at.append(summary["start"])
        for tag in summary.get("tags", []):
            add_unique(tags, tag)
        passwords += summary.get("passwords", [])
        if first_seen is None or (summary["start"] and summary["start"] < first_seen):
            first_seen = summary["start"]
        if last_seen is None or (summary["end"] and summary["end"] > last_seen):
            last_seen = summary["end"]
        add_unique(protocols, summary["protocol"])
        login_attempts += summary["login_attempts"]
        add_unique(successful_logins, summary["successful_login"])
        for command in summary["commands"]:
            add_unique(commands, command)
        for url in summary["downloads"]:
            add_unique(downloads, url)
        for stage in summary["stages"]:
            reached.add(stage)

    geo = None
    for alert in alerts:
        add_unique(protocols, alert.get("protocol"))
        for tag in alert.get("tags") or []:
            add_unique(tags, tag)
        timestamp = alert.get("timestamp")
        seen_at.append(timestamp)
        if timestamp and (first_seen is None or timestamp < first_seen):
            first_seen = timestamp
        if timestamp and (last_seen is None or timestamp > last_seen):
            last_seen = timestamp
        if geo is None:
            geo = alert.get("geo")

    recommendations = []
    for rule in totals["rules"]:
        add_unique(recommendations, recommend(rule))

    stages = []
    for stage in STAGES:
        if stage in reached:
            stages.append(stage)

    for tag in password_tags(passwords):
        add_unique(tags, tag)
    pause = longest_pause(seen_at)
    if pause is not None and pause >= LONG_PAUSE:
        add_unique(tags, "returned_after_pause")
    found = intel_summary(intel)
    classification, actor = classify(ip, totals["max_score"], tags, found["benign_actor"] if found else None)
    since = (now or datetime.now(timezone.utc)) - timedelta(days=SESSION_DAYS)
    session_points, session_id = worst_session(alerts, since)
    journey_commands, journey_downloads = from_summaries(summaries)

    return {
        "ip": ip,
        "geo": geo,
        "first_seen": first_seen,
        "last_seen": last_seen,
        "sessions": len(summaries),
        "protocols": protocols,
        "login_attempts": login_attempts,
        "successful_logins": successful_logins,
        "commands": commands[:50],
        "downloads": downloads,
        "stages": stages,
        "total_alerts": totals["count"],
        "worst_severity": score_to_severity(totals["max_score"]),
        "threat_score": totals["score"],
        "overall_severity": score_to_severity(totals["score"]),
        "recommendations": recommendations,
        "tags": tags,
        "classification": classification,   # benign / malicious / unknown (classification.py)
        "actor": actor,                     # cine e, daca e benign ("censys")
        "longest_pause_days": round(pause.total_seconds() / 86400, 1) if pause is not None else None,
        # cea mai grava sesiune din ultimele SESSION_DAYS zile (scoring.session_score), doar afisat
        "session_score": session_points,
        "session_severity": score_to_severity(session_points),
        "worst_session_id": session_id,
        "intel": found,   # liste de reputatie, AbuseIPDB, GreyNoise... (intel.py); None fara intel/
        # ce a vrut sa obtina (journey.py), in umbra: None daca n-a dat nicio comanda
        "journey": assess(journey_commands, journey_downloads, weights) if journey_commands else None,
    }
