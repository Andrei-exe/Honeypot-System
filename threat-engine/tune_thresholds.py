# tune_thresholds.py - alegem pragurile de severitate pe date REALE, nu din burta.
#
# Trece jurnalul (received_events.jsonl) prin regulile de acum, in RAM: NU scrie si NU citeste
# baza de date. Arata, pentru IP-uri si sesiuni, cate ar ajunge la fiecare severitate:
#   - cu SUMA alertelor (cum merge acum blocklist-ul: storage.ip_scores, prag blocklist.MIN_SCORE);
#   - cu SCORUL PE SESIUNE (scoring.session_score; scorul IP-ului = cea mai grava sesiune);
#   - cu PARCURSUL (journey.py): regulile vechi fara login, tipologia si hibridul, pe IP-urile cu comenzi.
# Tinta (13-idei-pentru-viitor.md): CRITICAL sa fie un procent mic din sesiuni.
#
# Pe VPS (doar citeste jurnalul, engine-ul poate ramane pornit):
#   docker compose run --rm threat-engine python tune_thresholds.py
#   docker compose run --rm threat-engine python tune_thresholds.py --days 30 --json
# Local: EVENTS_FILE=cale/received_events.jsonl python tune_thresholds.py

import argparse
import json
import os
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone

from blocklist import MIN_SCORE
from events import validate_event, parse_time
from filters import check_event, BruteForceTracker
from journey import LEVELS as JOURNEY_LEVELS, assess, collect, load_weights, summarize
from scoring import SEVERITY_BANDS, score_to_severity, session_score

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
EVENTS_FILE = os.environ.get("EVENTS_FILE", os.path.join(BASE_DIR, "received_events.jsonl"))
LEVELS = [label for _, label in SEVERITY_BANDS]
TOP_RULES = 10


def read_journal(path, since=None):
    """Evenimentele valide din jurnal, o data fiecare (dupa event_id), in ordinea primirii."""
    seen = set()
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            try:
                event, problem = validate_event(json.loads(line))
            except json.JSONDecodeError:
                continue
            if problem or event["event_id"] in seen:
                continue
            seen.add(event["event_id"])
            if since is not None and parse_time(event["timestamp"]) < since:
                continue
            yield event


def spread(scores):
    """{severitate: cate} pentru o lista de scoruri (fara cele cu 0 puncte)."""
    counts = Counter(score_to_severity(score) for score in scores if score > 0)
    return {level: counts.get(level, 0) for level in LEVELS}


def percentile(sorted_values, fraction):
    if not sorted_values:
        return 0
    return sorted_values[min(len(sorted_values) - 1, int(fraction * len(sorted_values)))]


def analyze(events, weights=None):
    """Numerele pentru alegerea pragurilor (dict, se poate scrie ca JSON). weights = tabelul hibrid."""
    tracker = BruteForceTracker()
    ip_sum = Counter()
    sessions = {}      # id sesiune -> (ip, {regula: cel mai mare scor})
    rules = Counter()
    total_events = 0
    paths = {}
    for event in events:
        total_events += 1
        collect(paths, event)
        verdict = check_event(event, tracker)
        if not verdict.is_threat:
            continue
        ip = event["source_ip"]
        ip_sum[ip] += verdict.score
        rules[verdict.rule] += 1
        key = event.get("session_id") or "event:" + event["event_id"]
        best = sessions.setdefault(key, (ip, {}))[1]
        best[verdict.rule] = max(best.get(verdict.rule, 0), verdict.score)
        for other in verdict.details.get("also", []):   # gasite in aceeasi comanda: doar la combinatii
            best.setdefault(other, 0)

    session_scores = {}
    ip_worst = Counter()
    critical_rules = Counter()
    for key, (ip, best) in sessions.items():
        points = session_score([{"rule": rule, "score": score} for rule, score in best.items()])
        session_scores[key] = points
        ip_worst[ip] = max(ip_worst[ip], points)
        if score_to_severity(points) == "CRITICAL":
            critical_rules.update(best.keys())   # cate sesiuni CRITICAL au regula (nu punctele)

    ordered = sorted(session_scores.values())
    high = SEVERITY_BANDS[1][0]
    return {
        "events": total_events,
        "alerts": sum(rules.values()),
        "ips": len(ip_sum),
        "sessions": len(session_scores),
        "ips_by_sum": spread(ip_sum.values()),
        "ips_by_worst_session": spread(ip_worst.values()),
        "sessions_by_score": spread(session_scores.values()),
        "critical_sessions_percent": round(100 * sum(1 for p in ordered if p >= SEVERITY_BANDS[0][0])
                                           / max(len(ordered), 1), 2),
        "session_score_percentiles": {f"p{int(f * 100)}": percentile(ordered, f) for f in (0.5, 0.9, 0.99)},
        "blocklist_now": sum(1 for score in ip_sum.values() if score >= MIN_SCORE),
        "blocklist_by_session": sum(1 for score in ip_worst.values() if score >= high),
        "top_rules": rules.most_common(TOP_RULES),
        "rules_in_critical_sessions": critical_rules.most_common(TOP_RULES),
        "journeys": summarize([assess(commands, downloads, weights) for commands, downloads in paths.values()
                               if commands]),
    }


def show(result):
    print(f"{result['events']} evenimente, {result['alerts']} alerte, {result['ips']} IP-uri, "
          f"{result['sessions']} sesiuni cu alerte\n")
    print(f"{'':24}" + "".join(f"{level:>10}" for level in LEVELS))
    for name, key in (("IP-uri (suma, acum)", "ips_by_sum"), ("IP-uri (sesiunea grava)", "ips_by_worst_session"),
                      ("sesiuni", "sessions_by_score")):
        print(f"{name:24}" + "".join(f"{result[key][level]:>10}" for level in LEVELS))
    print(f"\nsesiuni CRITICAL: {result['critical_sessions_percent']}%   "
          f"scorul sesiunilor: {result['session_score_percentiles']}")
    print(f"blocklist acum (suma >= {MIN_SCORE}): {result['blocklist_now']} IP-uri;  "
          f"cu scor pe sesiune (cel putin o sesiune HIGH): {result['blocklist_by_session']} IP-uri")
    print("\nregulile cu cele mai multe alerte:")
    for rule, count in result["top_rules"]:
        print(f"  {count:>8}  {rule}")
    print("\nregulile din sesiunile CRITICAL:")
    for rule, count in result["rules_in_critical_sessions"]:
        print(f"  {count:>8}  {rule}")
    journeys = result["journeys"]
    print(f"\nIP-uri cu comenzi, dupa parcurs (journey.py): {sum(journeys['hybrid'].values())}")
    print(f"{'':24}" + "".join(f"{level:>10}" for level in JOURNEY_LEVELS))
    for name, key in (("reguli vechi, fara login", "rules"), ("tipologie", "typology"), ("hibrid", "hybrid")):
        print(f"{name:24}" + "".join(f"{journeys[key][level]:>10}" for level in JOURNEY_LEVELS))
    print("tipologii: " + ", ".join(f"{code} {count}" for code, count in journeys["types"].items()))


def main(argv=None):
    parser = argparse.ArgumentParser(description="Praguri de severitate, alese pe jurnalul real.")
    parser.add_argument("--days", type=int, help="doar ultimele N zile din jurnal")
    parser.add_argument("--json", action="store_true", help="rezultatul ca JSON")
    args = parser.parse_args(argv)
    if not os.path.exists(EVENTS_FILE):
        print(f"[EROARE] nu exista jurnalul {EVENTS_FILE}")
        return 1
    since = datetime.now(timezone.utc) - timedelta(days=args.days) if args.days else None
    result = analyze(read_journal(EVENTS_FILE, since), load_weights())
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        show(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
