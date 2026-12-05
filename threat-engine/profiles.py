from sessions import STAGES
from scoring import score_to_severity
from recommendations import recommend


def add_unique(items, value):
    if value and value not in items:
        items.append(value)


def attacker_profile(ip, summaries, alerts, totals):
    """Fisa unui atacator. None daca nu stim nimic despre IP.

    summaries = sesiunile lui; alerts = ultimele lui alerte (ore, protocoale, tara);
    totals = din TOATE alertele lui (storage.ip_totals): cate sunt, scorul adunat, scorul cel mai
    mare si regulile. Asa scorul si cea mai grava severitate nu se pierd cand IP-ul are peste 500
    de alerte (un login reusit, CRITICAL, urmat de 500 de porturi scanate nu mai arata LOW)."""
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

    for summary in summaries:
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
        timestamp = alert.get("timestamp")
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
    }
