# reputation.py - reputatia IP-urilor FARA internet (inlocuieste containerul intel/).
#
# Serverul nu iese pe internet. Listele le descarci tu, pe PC, in threat-engine/lists/ (FireHOL level1/level2,
# blocklist.de...), si le copiezi pe server, in volumul engine-ului:
#   docker compose cp ./threat-engine/lists/. threat-engine:/data/lists/
# Engine-ul le citeste singur si le reciteste cand se schimba (verifica cel mult o data pe minut).
#
# Un fisier = o lista: <nume>.txt / .netset / .ipset / .list, pe fiecare linie un IP, o retea
# (1.2.3.0/24) sau un interval (1.2.3.4-1.2.3.9); dupa # sau ; e comentariu.
# scanner-<nume>.txt = IP-urile unui scaner de cercetare (ex. scanner-shodan.txt): ies "benign"
# si nu intra in blocklist, ca cele din classification.KNOWN_SCANNERS.
# Cu GeoLite2-ASN (geo.py), retelele organizatiilor de cercetare (RESEARCH_ORGS) ies tot "benign".

import ipaddress
import os
import re
import threading
import time
from array import array
from bisect import bisect_right

from geo import asn_available, asn_lookup

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LISTS_DIR = os.environ.get("LISTS_DIR", os.path.join(BASE_DIR, "lists"))
SUFFIXES = (".txt", ".netset", ".ipset", ".list")
SCANNER_PREFIX = "scanner-"
NAME = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,39}$")
MAX_FILES = 64
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_FILE_ENTRIES = 300_000
MAX_ENTRIES = 1_000_000
RECHECK_SECONDS = 60
# Mai larg de atat e o greseala in lista (ex. 0.0.0.0/0 sau bogon-urile 224.0.0.0/3 din FireHOL level1).
MAX_SPAN = {4: 2 ** 24, 6: 2 ** 112}
# Numele ASN-ului il pune registrul (RIPE, ARIN), nu atacatorul: nu se poate falsifica dintr-un User-Agent.
RESEARCH_ORGS = ("censys", "shadowserver", "onyphe")


def parse_line(line):
    """(versiune, inceput, sfarsit) ca numere, sau None pentru comentarii si linii stricate."""
    text = line.split("#", 1)[0].split(";", 1)[0].strip()
    if not text:
        return None
    token = text.split(None, 1)[0].split(",", 1)[0]
    try:
        if "-" in token:
            first, last = token.split("-", 1)
            first, last = ipaddress.ip_address(first), ipaddress.ip_address(last)
            if first.version != last.version or first > last:
                return None
            version, start, end = first.version, int(first), int(last)
        elif "/" in token:
            network = ipaddress.ip_network(token, strict=False)
            version, start, end = network.version, int(network.network_address), int(network.broadcast_address)
        else:
            address = ipaddress.ip_address(token)
            version, start, end = address.version, int(address), int(address)
    except ValueError:
        return None
    if end - start + 1 > MAX_SPAN[version]:
        return None
    return version, start, end


def merge(pairs):
    """Intervalele sortate si lipite: (inceputuri, sfarsituri), pentru bisect."""
    pairs.sort()
    starts, ends = [], []
    for start, end in pairs:
        if ends and start <= ends[-1] + 1:
            ends[-1] = max(ends[-1], end)
        else:
            starts.append(start)
            ends.append(end)
    return starts, ends


def contains(starts, ends, value):
    i = bisect_right(starts, value) - 1
    return i >= 0 and value <= ends[i]


def list_name(filename):
    """('shodan', True) pentru scanner-shodan.txt, ('firehol_level1', False), sau None daca nu e o lista."""
    stem, suffix = os.path.splitext(filename.lower())
    if suffix not in SUFFIXES:
        return None
    scanner = stem.startswith(SCANNER_PREFIX)
    if scanner:
        stem = stem[len(SCANNER_PREFIX):]
    return (stem, scanner) if NAME.match(stem) else None


def read_list(path, budget):
    """{4: (inceputuri, sfarsituri), 6: (...)} si cate intrari are, citind cel mult budget intrari."""
    pairs = {4: [], 6: []}
    count = 0
    with open(path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            found = parse_line(line)
            if found is None:
                continue
            pairs[found[0]].append(found[1:])
            count += 1
            if count >= budget:
                break
    starts4, ends4 = merge(pairs[4])
    return {4: (array("L", starts4), array("L", ends4)), 6: merge(pairs[6])}, count


def research_org(ip):
    org = (asn_lookup(ip).get("as_org") or "").lower()
    for name in RESEARCH_ORGS:
        if name in org:
            return name
    return None


class Reputation:
    def __init__(self, folder=LISTS_DIR, recheck=RECHECK_SECONDS, on_change=None):
        """on_change() e chemat dupa ce s-au incarcat liste noi (engine-ul isi uita blocklist-ul)."""
        self.folder = folder
        self.recheck = recheck
        self.on_change = on_change
        self.lists = []          # [(nume, e_scaner, {versiune: (inceputuri, sfarsituri)}, intrari)]
        self.signature = None
        self.checked = None
        self.loading = False
        self.lock = threading.Lock()

    def files(self):
        """[(nume, e_scaner, cale, mtime, marime)] pentru fisierele din folder (cel mult MAX_FILES)."""
        found = []
        try:
            entries = sorted(os.scandir(self.folder), key=lambda entry: entry.name)
        except OSError:
            return found
        for entry in entries:
            named = list_name(entry.name)
            try:
                if named is None or not entry.is_file(follow_symlinks=False):
                    continue
                info = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if info.st_size <= MAX_FILE_BYTES:
                found.append((*named, entry.path, info.st_mtime_ns, info.st_size))
            if len(found) >= MAX_FILES:
                break
        return found

    def load(self, files=None):
        """Citeste listele acum (la pornire si in teste; altfel refresh() o face pe un fir separat)."""
        files = self.files() if files is None else files
        lists = []
        total = 0
        for name, scanner, path, _, _ in files:
            budget = min(MAX_FILE_ENTRIES, MAX_ENTRIES - total)
            if budget <= 0:
                print(f"[!] reputatie: peste {MAX_ENTRIES} intrari, restul listelor nu se mai citesc")
                break
            try:
                ranges, count = read_list(path, budget)
            except OSError as error:
                print(f"[!] reputatie: nu pot citi {os.path.basename(path)}: {error}")
                continue
            total += count
            lists.append((name, scanner, ranges, count))
        self.lists = lists
        self.signature = [file[:2] + file[3:] for file in files]
        if lists:
            print(f"[*] reputatie: {len(lists)} liste, {total} intrari din {self.folder}")
        if self.on_change is not None:
            self.on_change()

    def refresh(self):
        """Daca s-au schimbat fisierele, le reciteste pe un fir separat (cererile nu asteapta)."""
        now = time.monotonic()
        with self.lock:
            if self.loading or (self.checked is not None and now - self.checked < self.recheck):
                return
            self.checked = now
            files = self.files()
            if [file[:2] + file[3:] for file in files] == self.signature:
                return
            self.loading = True

        def work():
            try:
                self.load(files)
            finally:
                with self.lock:
                    self.loading = False

        threading.Thread(target=work, name="reputation-load", daemon=True).start()

    def check(self, ip):
        """{"listed_in": [...], "actor": "shodan" | None} pentru un IP de pe internet.
        None daca IP-ul nu e public sau n-avem de unde sti (nicio lista, nici baza ASN)."""
        self.refresh()
        lists = self.lists
        try:
            address = ipaddress.ip_address(ip)
        except (TypeError, ValueError):
            return None
        if not address.is_global or not (lists or asn_available()):
            return None
        value = int(address)
        listed = []
        actor = None
        for name, scanner, ranges, _ in lists:
            if contains(*ranges[address.version], value):
                if not scanner:
                    listed.append(name)
                elif actor is None:
                    actor = name
        return {"listed_in": listed, "actor": actor or research_org(ip)}

    def actor(self, ip):
        found = self.check(ip)
        return found["actor"] if found else None

    def status(self):
        self.refresh()
        lists = self.lists
        return {"lists": sum(1 for item in lists if not item[1]), "scanners": sum(1 for item in lists if item[1]),
                "entries": sum(item[3] for item in lists)}
