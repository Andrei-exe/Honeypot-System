# intel_service.py - looks up the threat-engine's IPs and URLs in external threat-intel sources.
#
# The threat-engine has no internet (the backend network is internal: true). This container does:
# every INTEL_INTERVAL seconds it asks the engine what to look up (GET /api/intel/pending), queries
# the sources that are configured and posts the answers back (POST /api/intel/results). The engine keeps
# them in RAM only (threat-engine/intel.py) and shows them in the attacker profile; a research scanner
# confirmed here (FCrDNS, GreyNoise "benign") leaves the blocklist.
#
# Sources (each one optional):
#   free, no key:  reputation lists (FireHOL level1, blocklist.de, ET compromised, CINS, Spamhaus DROP),
#                  DShield (isc.sans.edu), FCrDNS (reverse DNS + forward check of known scanners)
#   with a key:    AbuseIPDB, GreyNoise Community, AlienVault OTX, URLhaus, VirusTotal
#   opt-in output: report blocked IPs to AbuseIPDB (ABUSEIPDB_REPORT=true), submit unknown URLs to
#                  VirusTotal (VT_SUBMIT=true). Only rule codes are sent, never the attacker's text.
#
# Answers are cached in CACHE_FILE: a restart (ours or the engine's) costs no API quota.
# Only the standard library: a small image, nothing to update.

import base64
import bisect
import ipaddress
import json
import os
import signal
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from datetime import datetime, timedelta, timezone


def env_flag(name):
    return os.environ.get(name, "false").strip().lower() == "true"


ENGINE_URL = os.environ.get("ENGINE_URL", "http://threat-engine:8000").rstrip("/")
INTEL_TOKEN = os.environ.get("INTEL_TOKEN", "")
INTERVAL = int(os.environ.get("INTEL_INTERVAL", "300"))
BATCH = int(os.environ.get("INTEL_BATCH", "100"))
CACHE_FILE = os.environ.get("CACHE_FILE", "/data/intel-cache.json")
# Some services ask API clients to identify themselves; a generic name by default (set your own in .env).
USER_AGENT = os.environ.get("INTEL_USER_AGENT", "honeypot-intel/1.0")
ABUSEIPDB_KEY = os.environ.get("ABUSEIPDB_KEY", "")
ABUSEIPDB_REPORT = env_flag("ABUSEIPDB_REPORT")
GREYNOISE_KEY = os.environ.get("GREYNOISE_KEY", "")
OTX_KEY = os.environ.get("OTX_KEY", "")
URLHAUS_KEY = os.environ.get("URLHAUS_KEY", "")
VT_KEY = os.environ.get("VT_KEY", "")
VT_SUBMIT = env_flag("VT_SUBMIT")
USE_LISTS = not env_flag("INTEL_NO_LISTS")
USE_DSHIELD = not env_flag("INTEL_NO_DSHIELD")
USE_FCRDNS = not env_flag("INTEL_NO_FCRDNS")

IP_TTL = timedelta(hours=24)      # how long a cached answer counts as fresh
URL_TTL = timedelta(days=7)
LIST_REFRESH = timedelta(hours=24)
HTTP_TIMEOUT = 15
MAX_API_BYTES = 5 * 1024 * 1024
MAX_LIST_BYTES = 40 * 1024 * 1024
DNS_TIMEOUT = 5

REPUTATION_LISTS = {
    "firehol_level1": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
    "blocklist_de": "https://lists.blocklist.de/lists/all.txt",
    "et_compromised": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
    "cins_army": "https://cinsscore.com/list/ci-badguys.txt",
    "spamhaus_drop": "https://www.spamhaus.org/drop/drop_v4.json",
}

# PTR domains of well-known research scanners. Counted only if the name resolves back to the same IP
# (forward-confirmed reverse DNS): anyone can put "shodan.io" in their own PTR record.
SCANNER_DOMAINS = {
    "shodan.io": "shodan",
    "censys-scanner.com": "censys",
    "binaryedge.ninja": "binaryedge",
    "shadowserver.org": "shadowserver",
    "internet-measurement.com": "driftnet",
    "onyphe.net": "onyphe",
}

# threat-engine rule codes -> AbuseIPDB report categories (https://www.abuseipdb.com/categories)
ABUSE_CATEGORIES = [
    ({"brute_force", "distributed_brute_force", "critical_user_login", "login_success", "honeypot_login",
      "honeytoken_login"}, 18),                     # Brute-Force
    ({"web_sql_injection"}, 16),                    # SQL Injection
    ({"port_probe", "network_scan"}, 14),           # Port Scan
]
WEB_CATEGORY = 21       # Web App Attack: every web_* rule
HACKING_CATEGORY = 15   # Hacking: commands after a login (downloads, persistence, miners...)

# Requests per day (UTC) and the minimum pause between two requests, per source (free tiers).
BUDGETS = {
    "abuseipdb": (int(os.environ.get("ABUSEIPDB_DAILY", "900")), 1),
    "abuseipdb_report": (int(os.environ.get("ABUSEIPDB_REPORT_DAILY", "500")), 1),
    "greynoise": (int(os.environ.get("GREYNOISE_DAILY", "50")), 2),
    "otx": (int(os.environ.get("OTX_DAILY", "1000")), 1),
    "dshield": (int(os.environ.get("DSHIELD_DAILY", "500")), 2),
    "urlhaus": (int(os.environ.get("URLHAUS_DAILY", "1000")), 1),
    "virustotal": (int(os.environ.get("VT_DAILY", "450")), 16),   # free API: 4 requests/minute
}

running = True


def now_utc():
    return datetime.now(timezone.utc)


# --- HTTP -----------------------------------------------------------------------------------------

def http(url, method="GET", headers=None, data=None, limit=MAX_API_BYTES):
    """(status, body bytes). Never raises for HTTP errors; network errors raise OSError."""
    request = urllib.request.Request(url, method=method, data=data,
                                     headers={"User-Agent": USER_AGENT, **(headers or {})})
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT) as response:
            return response.status, response.read(limit)
    except urllib.error.HTTPError as error:
        return error.code, error.read(limit)


def http_json(url, **kwargs):
    """(status, parsed JSON or None)."""
    status, body = http(url, **kwargs)
    try:
        return status, json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return status, None


class Budget:
    """At most per_day requests per UTC day, and at least `pause` seconds between two of them."""

    def __init__(self, per_day, pause):
        self.per_day = per_day
        self.pause = pause
        self.day = None
        self.used = 0
        self.last = 0.0

    def take(self, clock=time.monotonic, sleep=time.sleep, today=None):
        today = today or now_utc().date()
        if today != self.day:
            self.day, self.used = today, 0
        if self.used >= self.per_day:
            return False
        wait = self.last + self.pause - clock()
        if wait > 0:
            sleep(wait)
        self.last = clock()
        self.used += 1
        return True


budgets = {name: Budget(*limits) for name, limits in BUDGETS.items()}


# --- reputation lists -----------------------------------------------------------------------------

def parse_list(text):
    """Networks from a list file: one IP / CIDR per line, '#' or ';' comments, Spamhaus JSON lines
    ({"cidr": ...}) and 'CIDR ; SBL123' lines. Bad lines are skipped."""
    networks = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#;":
            continue
        if line.startswith("{"):
            try:
                line = str(json.loads(line).get("cidr") or "")
            except (ValueError, AttributeError):
                continue
        token = line.replace(";", " ").split()[0] if line else ""
        try:
            networks.append(ipaddress.ip_network(token, strict=False))
        except ValueError:
            continue
    return networks


class IpSet:
    """Fast 'is this IP in the list?' for thousands of networks: sorted, merged ranges + binary search."""

    def __init__(self, networks):
        ranges = {4: [], 6: []}
        for network in networks:
            ranges[network.version].append((int(network.network_address), int(network.broadcast_address)))
        self.starts, self.ends = {}, {}
        for version, items in ranges.items():
            merged = []
            for start, end in sorted(items):
                if merged and start <= merged[-1][1] + 1:
                    merged[-1][1] = max(merged[-1][1], end)
                else:
                    merged.append([start, end])
            self.starts[version] = [start for start, _ in merged]
            self.ends[version] = [end for _, end in merged]

    def __contains__(self, ip):
        address = ipaddress.ip_address(ip)
        starts, ends = self.starts[address.version], self.ends[address.version]
        value = int(address)
        position = bisect.bisect_right(starts, value) - 1
        return position >= 0 and value <= ends[position]


class Lists:
    def __init__(self):
        self.sets = {}
        self.loaded_at = None

    def refresh(self, fetch=http):
        if self.loaded_at and now_utc() - self.loaded_at < LIST_REFRESH:
            return
        for name, url in REPUTATION_LISTS.items():
            try:
                status, body = fetch(url, limit=MAX_LIST_BYTES)
            except OSError as error:
                print(f"[!] list {name}: {error}")
                continue
            if status == 200:
                self.sets[name] = IpSet(parse_list(body.decode("utf-8", "replace")))
            else:
                print(f"[!] list {name}: HTTP {status}")
        self.loaded_at = now_utc()

    def lookup(self, ip):
        return {name: ip in found for name, found in self.sets.items()}


# --- per-IP sources -------------------------------------------------------------------------------

def abuseipdb(ip):
    query = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90})
    status, body = http_json(f"https://api.abuseipdb.com/api/v2/check?{query}",
                             headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"})
    data = (body or {}).get("data") if status == 200 and isinstance(body, dict) else None
    if not isinstance(data, dict):
        return None
    return {"score": data.get("abuseConfidenceScore"), "reports": data.get("totalReports"),
            "country": data.get("countryCode"), "usage": data.get("usageType"), "isp": data.get("isp"),
            "last_reported": data.get("lastReportedAt")}


def greynoise(ip):
    headers = {"key": GREYNOISE_KEY} if GREYNOISE_KEY else {}
    status, body = http_json(f"https://api.greynoise.io/v3/community/{ip}", headers=headers)
    if status == 404:
        return {"noise": False, "riot": False, "classification": "unknown"}
    if status != 200 or not isinstance(body, dict):
        return None
    return {"noise": body.get("noise"), "riot": body.get("riot"), "classification": body.get("classification"),
            "name": body.get("name"), "last_seen": body.get("last_seen")}


def otx(ip):
    kind = "IPv6" if ":" in ip else "IPv4"
    status, body = http_json(f"https://otx.alienvault.com/api/v1/indicators/{kind}/{ip}/general",
                             headers={"X-OTX-API-KEY": OTX_KEY})
    if status != 200 or not isinstance(body, dict):
        return None
    pulses = body.get("pulse_info") or {}
    return {"pulses": pulses.get("count", 0)}


def dshield(ip):
    status, body = http_json(f"https://isc.sans.edu/api/ip/{ip}?json")
    data = body.get("ip") if status == 200 and isinstance(body, dict) else None
    if not isinstance(data, dict):
        return None
    feeds = data.get("threatfeeds") or {}
    return {"count": data.get("count"), "attacks": data.get("attacks"), "first_seen": data.get("mindate"),
            "last_seen": data.get("maxdate"), "threatfeeds": sorted(feeds) if isinstance(feeds, dict) else []}


def with_timeout(function, *args, seconds=DNS_TIMEOUT):
    """The system resolver ignores socket timeouts: run it in a thread and stop waiting after `seconds`."""
    pool = ThreadPoolExecutor(max_workers=1)
    try:
        return pool.submit(function, *args).result(timeout=seconds)
    finally:
        pool.shutdown(wait=False)


def fcrdns(ip, reverse=socket.gethostbyaddr, forward=socket.getaddrinfo):
    """{"hostname", "verified", "actor"}: verified = the PTR name of a known scanner resolves back to the IP."""
    try:
        hostname = with_timeout(reverse, ip)[0].lower().rstrip(".")
    except (OSError, FutureTimeout, IndexError):
        return {"hostname": None, "verified": False, "actor": None}
    actor = None
    for domain, name in SCANNER_DOMAINS.items():
        if hostname == domain or hostname.endswith("." + domain):
            actor = name
    verified = False
    if actor:
        try:
            addresses = {info[4][0] for info in with_timeout(forward, hostname, None)}
            verified = ipaddress.ip_address(ip) in {ipaddress.ip_address(a.split("%")[0]) for a in addresses}
        except (OSError, FutureTimeout, ValueError):
            verified = False
    return {"hostname": hostname[:253], "verified": verified, "actor": actor if verified else None}


# --- per-URL sources ------------------------------------------------------------------------------

def urlhaus(url):
    status, body = http_json("https://urlhaus-api.abuse.ch/v1/url/", method="POST",
                             headers={"Auth-Key": URLHAUS_KEY},
                             data=urllib.parse.urlencode({"url": url}).encode())
    if status != 200 or not isinstance(body, dict):
        return None
    if body.get("query_status") != "ok":
        return {"status": body.get("query_status")}
    return {"status": body.get("url_status"), "threat": body.get("threat"), "tags": body.get("tags") or [],
            "first_seen": body.get("date_added")}


def vt_url_id(url):
    """VirusTotal's id for a URL: unpadded URL-safe base64."""
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def virustotal(url):
    status, body = http_json(f"https://www.virustotal.com/api/v3/urls/{vt_url_id(url)}",
                             headers={"x-apikey": VT_KEY})
    if status == 404:
        if VT_SUBMIT and budgets["virustotal"].take():
            http("https://www.virustotal.com/api/v3/urls", method="POST", headers={"x-apikey": VT_KEY},
                 data=urllib.parse.urlencode({"url": url}).encode())
            return {"found": False, "submitted": True}
        return {"found": False}
    stats = ((body or {}).get("data") or {}).get("attributes", {}).get("last_analysis_stats") \
        if status == 200 and isinstance(body, dict) else None
    if not isinstance(stats, dict):
        return None
    return {"found": True, "malicious": stats.get("malicious"), "suspicious": stats.get("suspicious"),
            "harmless": stats.get("harmless")}


# --- reporting (opt-in) ---------------------------------------------------------------------------

def abuse_categories(rules):
    """Rule codes -> sorted AbuseIPDB categories."""
    categories = set()
    for codes, category in ABUSE_CATEGORIES:
        if codes & set(rules):
            categories.add(category)
    if any(rule.startswith("web_") for rule in rules):
        categories.add(WEB_CATEGORY)
    known = set().union(*(codes for codes, _ in ABUSE_CATEGORIES))
    if any(not rule.startswith("web_") and rule not in known for rule in rules):
        categories.add(HACKING_CATEGORY)
    return sorted(categories)


def report_abuse(ip, rules):
    categories = abuse_categories(rules)
    if not categories:
        return False
    comment = "Honeypot: " + ", ".join(sorted(rules))
    status, _ = http("https://api.abuseipdb.com/api/v2/report", method="POST",
                     headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
                     data=urllib.parse.urlencode({"ip": ip, "categories": ",".join(map(str, categories)),
                                                  "comment": comment[:1000]}).encode())
    return status == 200


# --- the loop -------------------------------------------------------------------------------------

IP_SOURCES = [("abuseipdb", lambda: ABUSEIPDB_KEY, abuseipdb), ("greynoise", lambda: True, greynoise),
              ("otx", lambda: OTX_KEY, otx), ("dshield", lambda: USE_DSHIELD, dshield)]
URL_SOURCES = [("urlhaus", lambda: URLHAUS_KEY, urlhaus), ("virustotal", lambda: VT_KEY, virustotal)]


def look_up(item, lists):
    """{source: answer} for one pending item; sources that fail or are out of budget are left out."""
    sources = {}
    if item["kind"] == "ip":
        if lists.sets:
            sources["lists"] = lists.lookup(item["value"])
        if USE_FCRDNS:
            sources["fcrdns"] = fcrdns(item["value"])
        table = IP_SOURCES
    else:
        table = URL_SOURCES
    for name, enabled, function in table:
        if not enabled() or not budgets[name].take():
            continue
        try:
            answer = function(item["value"])
        except OSError as error:
            print(f"[!] {name} {item['value']}: {error}")
            continue
        if answer is not None:
            sources[name] = answer
    return sources


class Cache:
    """{"ip:1.2.3.4": {"at": iso, "sources": {...}, "reported": iso}} in a JSON file."""

    def __init__(self, path):
        self.path = path
        self.data = {}
        try:
            with open(path, "r", encoding="utf-8") as f:
                self.data = json.load(f)
        except (OSError, ValueError):
            self.data = {}

    def fresh(self, item, now):
        entry = self.data.get(f"{item['kind']}:{item['value']}")
        if not entry:
            return None
        ttl = IP_TTL if item["kind"] == "ip" else URL_TTL
        when = datetime.fromisoformat(entry["at"])
        return entry if now - when < ttl else None

    def put(self, item, sources, now):
        key = f"{item['kind']}:{item['value']}"
        entry = self.data.setdefault(key, {})
        entry.update({"at": now.isoformat(), "sources": sources})
        return entry

    def save(self, now=None):
        now = now or now_utc()
        self.data = {key: entry for key, entry in self.data.items()
                     if now - datetime.fromisoformat(entry["at"]) < URL_TTL}   # forget what is long expired
        temporary = self.path + ".tmp"
        with open(temporary, "w", encoding="utf-8") as f:
            json.dump(self.data, f)
        os.replace(temporary, self.path)


def engine_headers():
    return {"Authorization": f"Bearer {INTEL_TOKEN}", "Content-Type": "application/json"}


def cycle(cache, lists, now=None):
    """One round: pending -> look up (or cache) -> post back. Returns how many answers were sent."""
    now = now or now_utc()
    if USE_LISTS:
        lists.refresh()
    status, body = http_json(f"{ENGINE_URL}/api/intel/pending?limit={BATCH}", headers=engine_headers())
    if status != 200 or not isinstance(body, dict):
        print(f"[!] engine: HTTP {status}")
        return 0
    results = []
    for item in body.get("items", []):
        if not isinstance(item, dict) or item.get("kind") not in ("ip", "url") or not isinstance(item.get("value"), str):
            continue
        entry = cache.fresh(item, now)
        if entry is None:
            entry = cache.put(item, look_up(item, lists), now)
        if (ABUSEIPDB_REPORT and ABUSEIPDB_KEY and item["kind"] == "ip" and item.get("block")
                and isinstance(item.get("rules"), list) and not entry.get("reported")
                and budgets["abuseipdb_report"].take()):
            try:
                if report_abuse(item["value"], [r for r in item["rules"] if isinstance(r, str)]):
                    entry["reported"] = now.isoformat()
            except OSError as error:
                print(f"[!] abuseipdb report {item['value']}: {error}")
        results.append({"kind": item["kind"], "value": item["value"], "sources": entry["sources"]})
    if results:
        status, answer = http_json(f"{ENGINE_URL}/api/intel/results", method="POST", headers=engine_headers(),
                                   data=json.dumps({"results": results}).encode())
        print(f"[+] sent {len(results)} answers: HTTP {status} {answer}")
    cache.save(now)
    return len(results)


def stop(*_):
    global running
    running = False


def main():
    if not INTEL_TOKEN:
        print("[ERROR] INTEL_TOKEN is empty: set it in .env (the same value for threat-engine and intel)")
        return 1
    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    cache, lists = Cache(CACHE_FILE), Lists()
    print(f"intel: every {INTERVAL}s -> {ENGINE_URL}; keys: "
          + ", ".join(name for name, key in (("abuseipdb", ABUSEIPDB_KEY), ("greynoise", GREYNOISE_KEY),
                                              ("otx", OTX_KEY), ("urlhaus", URLHAUS_KEY), ("virustotal", VT_KEY))
                      if key))
    while running:
        try:
            cycle(cache, lists)
        except OSError as error:   # engine not up yet, network down: try again next round
            print(f"[!] {error}")
        for _ in range(INTERVAL):
            if not running:
                break
            time.sleep(1)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
