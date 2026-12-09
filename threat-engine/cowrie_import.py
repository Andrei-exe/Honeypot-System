# cowrie_import.py - transforma loguri de la alte honeypot-uri (Cowrie) in evenimentele noastre,
# ca sa putem trece prin engine sesiuni reale din seturi de date publice.
#
#   python cowrie_import.py loguri/*.json --out importat.jsonl
#   python tune_thresholds.py --journal importat.jsonl
#
# Formate: Cowrie standard ("eventid": "cowrie.command.input", ...) si exportul "tshark"
# din shell-attack-evolution-dataset ("info": "command.input", "tshark": "<comanda>").

import argparse
import ast
import glob
import hashlib
import json
import re
import sys
from datetime import datetime, timezone

from events import validate_event

NODE_ID = "cowrie-import"
URL = re.compile(r"(?:https?|ftp|tftp)://[^\s'\";|&<>()]+")
TSHARK_LOGIN = re.compile(r"""\[(b'(?:[^'\\]|\\.)*'|b"(?:[^"\\]|\\.)*")/(b'(?:[^'\\]|\\.)*'|b"(?:[^"\\]|\\.)*")\]\s*(succeeded|failed)""")


def iso_time(text):
    """'2024-03-01 16:43:02.222970' sau '2024-03-01T16:43:02.222970Z' -> '2024-03-01T16:43:02.222Z' (UTC)."""
    try:
        when = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    when = when.astimezone(timezone.utc)
    return when.strftime("%Y-%m-%dT%H:%M:%S.") + f"{when.microsecond // 1000:03d}Z"


def port(value):
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return number if 0 <= number <= 65535 else None


def short_id(*parts):
    return hashlib.sha256("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()[:16]


def bytes_text(literal):
    """b'root' (asa cum il scrie exportul tshark) -> 'root'. literal_eval accepta doar literali."""
    try:
        return ast.literal_eval(literal).decode("utf-8", errors="replace")
    except (ValueError, SyntaxError, AttributeError):
        return None


def base_event(when, ip, src_port, dst_port, protocol, session):
    event = {"timestamp": when, "node_id": NODE_ID, "source_ip": ip, "protocol": protocol, "session_id": session}
    for name, value in (("source_port", port(src_port)), ("target_port", port(dst_port))):
        if value is not None:
            event[name] = value
    return event


def command_event(event, command):
    url = URL.search(command)
    event.update(event_type="command_exec",
                 payload_details={"command": command, "extracted_url": url.group(0) if url else ""})
    return event


class Converter:
    """Tine minte protocolul fiecarei sesiuni Cowrie (il spune doar evenimentul de conectare)."""

    def __init__(self):
        self.protocols = {}

    def convert(self, record):
        if not isinstance(record, dict):
            return None
        if "eventid" in record:
            return self.from_cowrie(record)
        if "info" in record and "tshark" in record:
            return self.from_tshark(record)
        return None

    def from_cowrie(self, record):
        kind = str(record.get("eventid", ""))
        session = re.sub(r"[^A-Za-z0-9_-]", "", str(record.get("session", "")))[:64] or None
        if kind == "cowrie.session.connect":
            self.protocols[session] = "TELNET" if str(record.get("protocol", "")).lower() == "telnet" else "SSH"
        when = iso_time(record.get("timestamp"))
        if when is None:
            return None
        event = base_event(when, record.get("src_ip"), record.get("src_port"), record.get("dst_port"),
                           self.protocols.get(session, "SSH"), session)
        if kind in ("cowrie.login.success", "cowrie.login.failed"):
            event.update(event_type="login_attempt",
                         credentials={"username": str(record.get("username", "")),
                                      "password": str(record.get("password", "")),
                                      "success": kind == "cowrie.login.success"})
            return event
        if kind == "cowrie.command.input":
            return command_event(event, str(record.get("input", "")))
        if kind == "cowrie.session.file_download" and record.get("url"):
            event.update(event_type="file_download", payload_details={"extracted_url": str(record["url"])})
            return event
        return None

    def from_tshark(self, record):
        when = iso_time(record.get("timestamp"))
        if when is None:
            return None
        ip, src_port = record.get("src_host"), record.get("src_port")
        protocol = "TELNET" if str(record.get("protocol", "")).lower() == "telnet" else "SSH"
        # exportul n-are id de sesiune: o conexiune = IP + port sursa, in aceeasi zi
        event = base_event(when, ip, src_port, record.get("dst_port"), protocol, short_id(ip, src_port, when[:10]))
        info, text = record.get("info"), str(record.get("tshark", ""))
        if info == "userlogin":
            match = TSHARK_LOGIN.search(text)
            if not match:
                return None
            user, password = bytes_text(match.group(1)), bytes_text(match.group(2))
            if user is None or password is None:
                return None
            event.update(event_type="login_attempt",
                         credentials={"username": user, "password": password, "success": match.group(3) == "succeeded"})
            return event
        if info == "command.input" and text.strip():
            return command_event(event, text.strip())
        return None


def read_records(paths):
    for path in paths:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue


def convert_files(paths):
    """Evenimentele valide (trec prin events.validate_event), in ordinea din fisiere."""
    converter = Converter()
    for record in read_records(paths):
        event = converter.convert(record)
        if event is None:
            continue
        event, problem = validate_event(event)
        if problem is None:
            yield event


def main(argv=None):
    parser = argparse.ArgumentParser(description="Loguri Cowrie -> evenimentele threat-engine (JSONL).")
    parser.add_argument("files", nargs="+", help="fisiere sau tipare (loguri/*.json)")
    parser.add_argument("--out", required=True, help="unde scrie evenimentele (un JSON pe linie)")
    args = parser.parse_args(argv)
    paths = sorted({path for pattern in args.files for path in (glob.glob(pattern) or [pattern])})
    counts = {}
    with open(args.out, "w", encoding="utf-8") as out:
        for event in convert_files(paths):
            counts[event["event_type"]] = counts.get(event["event_type"], 0) + 1
            out.write(json.dumps(event, ensure_ascii=False) + "\n")
    print(f"{len(paths)} fisiere -> {sum(counts.values())} evenimente {counts}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
