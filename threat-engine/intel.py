# intel.py - ce spun sursele externe despre IP-urile si adresele vazute de noi:
# liste de reputatie (FireHOL, blocklist.de...), AbuseIPDB, GreyNoise, OTX, DShield, URLhaus, VirusTotal
# si verificarea FCrDNS a scanerelor (shodan.io, censys...).
#
# Engine-ul n-are internet (reteaua backend e internal: true). Cautarile le face containerul intel/
# (profilul "intel" din docker-compose.yml): cere de aici ce e de cautat (GET /api/intel/pending) si
# trimite raspunsurile inapoi (POST /api/intel/results), cu INTEL_TOKEN.
#
# Raspunsurile stau DOAR in RAM, nu in baza de date: dupa o repornire, intel/ le trimite din nou
# din cache-ul lui (fara cereri noi spre surse). Ce primim e verificat strict: forma, marimea, tipurile.

import ipaddress
import re
import threading
from collections import OrderedDict
from datetime import datetime, timedelta, timezone

INTEL_TTL = timedelta(hours=24)   # dupa cat timp cerem din nou acelasi IP / aceeasi adresa
MAX_ITEMS = 50_000                # cate IP-uri / adrese tinem minte (cele mai vechi pleaca primele)
PENDING_LIMIT = 200               # cate cereri dam o data
MAX_SOURCES = 16                  # surse pe un raspuns
MAX_FIELDS = 20                   # campuri pe o sursa
MAX_TEXT = 300                    # caractere pe un text
MAX_LIST = 20                     # elemente intr-o lista
MAX_URL = 2048
NAME = re.compile(r"^[a-z0-9_]{1,40}$")
KINDS = ("ip", "url")


def now_utc():
    return datetime.now(timezone.utc)


def public_ip(text):
    """True pentru un IP de pe internet (nu 192.168.x, 127.x, fara zona IPv6): doar pe ele are rost sa le cautam."""
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return False
    return address.is_global and not getattr(address, "scope_id", None)


def clean_value(value):
    """Un camp dintr-o sursa: text scurt, numar, da/nu, None, sau o lista scurta din acestea. Altfel None."""
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return value[:MAX_TEXT]
    if isinstance(value, list):
        return [clean_value(item) for item in value[:MAX_LIST] if not isinstance(item, (list, dict))]
    return None


def clean_sources(sources):
    """{sursa: {camp: valoare}} verificat, sau None daca forma e gresita."""
    if not isinstance(sources, dict) or len(sources) > MAX_SOURCES:
        return None
    result = {}
    for name, fields in sources.items():
        if not isinstance(name, str) or not NAME.match(name) or not isinstance(fields, dict):
            return None
        result[name] = {key: clean_value(value) for key, value in list(fields.items())[:MAX_FIELDS]
                        if isinstance(key, str) and NAME.match(key)}
    return result


def valid_item(kind, value):
    if kind == "ip":
        return isinstance(value, str) and public_ip(value)
    if kind == "url":
        return isinstance(value, str) and 0 < len(value) <= MAX_URL
    return False


class IntelStore:
    """Raspunsurile surselor externe, in RAM: (tip, valoare) -> {"sources": ..., "updated": ora}."""

    def __init__(self, ttl=INTEL_TTL, max_items=MAX_ITEMS):
        self.ttl = ttl
        self.max_items = max_items
        self.items = OrderedDict()
        self.lock = threading.Lock()

    def get(self, kind, value):
        """Ce stim despre un IP / o adresa: {"sources": {...}, "updated": "..."} sau None."""
        with self.lock:
            entry = self.items.get((kind, value))
            if entry is None:
                return None
            return {"sources": entry["sources"], "updated": entry["updated"].isoformat()}

    def pending(self, candidates, now=None, limit=PENDING_LIMIT):
        """Din candidati ({"kind", "value", ...}), cei pe care nu i-am cautat sau i-am cautat demult."""
        now = now or now_utc()
        result = []
        seen = set()
        with self.lock:
            for item in candidates:
                key = (item.get("kind"), item.get("value"))
                if key in seen or not valid_item(*key):
                    continue
                seen.add(key)
                entry = self.items.get(key)
                if entry is None or now - entry["updated"] >= self.ttl:
                    result.append(item)
                    if len(result) >= limit:
                        break
        return result

    def merge(self, results, now=None):
        """Pune raspunsurile primite de la intel/. Intoarce (cate au intrat, cate au fost refuzate)."""
        now = now or now_utc()
        accepted = refused = 0
        if not isinstance(results, list):
            return 0, 0
        with self.lock:
            for item in results:
                if not isinstance(item, dict) or not valid_item(item.get("kind"), item.get("value")):
                    refused += 1
                    continue
                sources = clean_sources(item.get("sources"))
                if sources is None:
                    refused += 1
                    continue
                key = (item["kind"], item["value"])
                self.items[key] = {"sources": sources, "updated": now}
                self.items.move_to_end(key)
                while len(self.items) > self.max_items:
                    self.items.popitem(last=False)
                accepted += 1
        return accepted, refused

    def benign_actor(self, ip):
        """Numele scanerului de cercetare, daca o sursa l-a confirmat (FCrDNS sau GreyNoise "benign")."""
        entry = self.get("ip", ip)
        return benign_actor(entry["sources"]) if entry else None


def benign_actor(sources):
    """'shodan' daca FCrDNS a confirmat un scaner cunoscut sau GreyNoise zice "benign"; altfel None."""
    fcrdns = sources.get("fcrdns") or {}
    if fcrdns.get("verified") is True and isinstance(fcrdns.get("actor"), str) and fcrdns["actor"]:
        return fcrdns["actor"]
    greynoise = sources.get("greynoise") or {}
    if greynoise.get("classification") == "benign":
        name = greynoise.get("name")
        return name if isinstance(name, str) and name and name != "unknown" else "greynoise_benign"
    return None


def intel_summary(entry):
    """Pe scurt, pentru fisa atacatorului: in ce liste e, scorul AbuseIPDB, cine e (daca e benign)."""
    if not entry:
        return None
    sources = entry["sources"]
    lists = sources.get("lists") or {}
    abuse = sources.get("abuseipdb") or {}
    return {
        "listed_in": sorted(name for name, listed in lists.items() if listed is True),
        "abuse_score": abuse.get("score"),
        "benign_actor": benign_actor(sources),
        "updated": entry["updated"],
        "sources": sources,
    }
