# label_journeys.py - etichetarea parcursurilor si invatarea tabelului hibrid (journey.py).
#
#   1. export: din jurnal, un rand pentru fiecare parcurs diferit (botii aceluiasi botnet = un rand),
#      intai cele la care regulile vechi si tipologia nu sunt de acord:
#        docker compose run --rm threat-engine python label_journeys.py export --out /data/de_etichetat.jsonl
#   2. un om completeaza "label" (NONE / LOW / MEDIUM / HIGH / CRITICAL) la cate randuri poate
#   3. train: tabelul hibrid, verificat pe randuri tinute deoparte, scris in journey_weights.json:
#        python label_journeys.py train de_etichetat.jsonl

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timedelta, timezone

from fingerprint import normalize
from journey import (LEVELS, MIN_SAMPLES, WEIGHTS_FILE, assess, fit_table, hybrid_level, journeys_by_ip,
                     labeled_levels, load_weights, make_weights)
from tune_thresholds import EVENTS_FILE, read_journal

MAX_COMMANDS = 60
FOLDS = 5


def export_rows(events, weights=None, max_commands=MAX_COMMANDS):
    """Un rand pe parcurs diferit (aceleasi comenzi normalizate = acelasi parcurs, oricate IP-uri)."""
    rows = {}
    for ip, (commands, downloads) in journeys_by_ip(events).items():
        if not commands:
            continue
        key = hashlib.sha256("\n".join(sorted({normalize(c) for c in commands})).encode("utf-8")).hexdigest()[:16]
        if key in rows:
            rows[key]["ips"] += 1
            if len(rows[key]["example_ips"]) < 3:
                rows[key]["example_ips"].append(ip)
            continue
        result = assess(commands, downloads, weights)
        rows[key] = {"id": key, "ips": 1, "example_ips": [ip], "commands": commands[:max_commands],
                     "downloads": sorted(downloads)[:10], "moves": result["moves"], "type": result["type"],
                     "rules_severity": result["rules_severity"], "typology_severity": result["typology_severity"],
                     "hybrid_severity": result["severity"], "label": ""}

    def disagreement(row):
        return abs(LEVELS.index(row["rules_severity"]) - LEVELS.index(row["typology_severity"]))
    return sorted(rows.values(), key=lambda row: (-disagreement(row), -row["ips"]))


def scores(pairs):
    """Cat de bine se potrivesc nivelurile date cu etichetele oamenilor: [(dat, eticheta)]."""
    total = max(len(pairs), 1)
    critical = [given for given, label in pairs if label == LEVELS.index("CRITICAL")]
    return {
        "exact": round(100 * sum(given == label for given, label in pairs) / total, 1),
        "near": round(100 * sum(abs(given - label) <= 1 for given, label in pairs) / total, 1),
        "much_lower": round(100 * sum(given < label - 1 for given, label in pairs) / total, 1),
        "critical_caught": f"{critical.count(LEVELS.index('CRITICAL'))}/{len(critical)}",
    }


def cross_check(samples, min_samples=MIN_SAMPLES, folds=FOLDS):
    """Fiecare metoda judecata pe randuri pe care nu le-a vazut la invatare (validare incrucisata)."""
    predictions = {"rules": [], "typology": [], "max": [], "table": []}
    for fold in range(folds):
        held_out = samples[fold::folds]
        table, _ = fit_table([s for i, s in enumerate(samples) if i % folds != fold], min_samples)
        for rules, typology_level, label in held_out:
            predictions["rules"].append((rules, label))
            predictions["typology"].append((typology_level, label))
            predictions["max"].append((max(rules, typology_level), label))
            predictions["table"].append((hybrid_level(rules, typology_level, {"table": table}), label))
    return {name: scores(pairs) for name, pairs in predictions.items()}


def read_labeled(path):
    rows = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(row, dict):
                rows.append(row)
    return rows


def train_file(path, out, min_samples=MIN_SAMPLES, source=None):
    samples = labeled_levels(read_labeled(path))
    if not samples:
        print(f"[EROARE] niciun rand etichetat in {path}")
        return 1
    weights = make_weights(samples, min_samples, source or os.path.basename(path),
                           datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    table, counts = weights["table"], weights["counts"]
    print(f"{len(samples)} parcursuri etichetate, {len(table)} celule cu cel putin {min_samples} exemple")
    if len(samples) >= 2 * FOLDS:
        print("\nverificat pe randuri nevazute la invatare:")
        for name, result in cross_check(samples, min_samples).items():
            print(f"  {name:9} exact {result['exact']:5}%  la +-1 nivel {result['near']:5}%  "
                  f"mult prea jos {result['much_lower']:5}%  CRITICAL prinse {result['critical_caught']}")
    print("\ntabelul (vechi, tipologie) -> nivel:")
    for key, level in table.items():
        rules, typology_level = (LEVELS[int(n)] for n in key.split(","))
        print(f"  {rules:>8} + {typology_level:<8} -> {LEVELS[level]:8} ({sum(counts[key])} exemple)")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(weights, f, indent=2)
        f.write("\n")
    print(f"\nscris in {out}")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="Etichetarea parcursurilor si tabelul hibrid.")
    commands = parser.add_subparsers(dest="action", required=True)
    export = commands.add_parser("export", help="parcursurile din jurnal, de etichetat")
    export.add_argument("--out", default=os.path.join(os.path.dirname(EVENTS_FILE), "de_etichetat.jsonl"))
    export.add_argument("--days", type=int, help="doar ultimele N zile din jurnal")
    export.add_argument("--max-commands", type=int, default=MAX_COMMANDS)
    learn = commands.add_parser("train", help="invata tabelul din randurile etichetate")
    learn.add_argument("labeled")
    learn.add_argument("--out", default=WEIGHTS_FILE)
    learn.add_argument("--min-samples", type=int, default=MIN_SAMPLES)
    learn.add_argument("--source", help="de unde sunt etichetele (scris in fisier)")
    args = parser.parse_args(argv)

    if args.action == "train":
        return train_file(args.labeled, args.out, args.min_samples, args.source)
    if not os.path.exists(EVENTS_FILE):
        print(f"[EROARE] nu exista jurnalul {EVENTS_FILE}")
        return 1
    since = datetime.now(timezone.utc) - timedelta(days=args.days) if args.days else None
    rows = export_rows(read_journal(EVENTS_FILE, since), load_weights(), args.max_commands)
    with open(args.out, "w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    disagree = sum(1 for row in rows if row["rules_severity"] != row["typology_severity"])
    print(f"{len(rows)} parcursuri diferite in {args.out} ({disagree} la care vechiul si tipologia difera, primele)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
