# texts.py - TOATE textele afisate, intr-un singur loc.
#
# In date (fisiere, baza de date) salvam doar CODURI fixe: "brute_force", "persistence",
# "web_scanner". Textul pe care il vede omul se face din cod, aici, abia la afisare.
# Asa putem traduce sau reformula textele oricand: datele vechi si cele noi raman la fel.
#
# Regula: un cod odata salvat nu se mai redenumeste. Un text se poate schimba oricand.

UNKNOWN = "necunoscut"
LOG_TEXT = 300   # cate caractere din textul atacatorului intra intr-o linie de log


def terminal_safe(text, limit=LOG_TEXT):
    """Text de la atacator, bun de pus in log: doar ASCII afisabil, restul scris ca \\x1b / \\u202e.
    ESC schimba titlul sau culorile terminalului care citeste `docker logs`, \\r rescrie linia, bidi si
    literele care seamana intre ele pacalesc ochiul; o consola Windows (cp1252) s-ar opri cu eroare. Scurtat la limit."""
    text = str(text)
    safe = "".join(ch if " " <= ch <= "~" else ch.encode("unicode_escape").decode("ascii") for ch in text[:limit])
    return safe + "..." if len(text) > limit else safe

# --- motivele alertelor (filters.py) ----------------------------------------

# regulile care cauta un text in comanda sau in adresa web: "<eticheta> (<ce s-a gasit>)..."
RULE_LABELS = {
    # comenzi
    "reverse_shell": "reverse shell",
    "ssh_key_persistence": "isi lasa cheia SSH (persistenta)",
    "read_shadow": "citeste parolele",
    "clear_logs": "sterge log-urile",
    "decode_payload": "decodeaza un payload ascuns",
    "python_exec": "ruleaza cod Python",
    "perl_exec": "ruleaza cod Perl",
    "read_passwd": "citeste lista de utilizatori",
    "clear_history": "sterge istoricul comenzilor",
    "make_executable": "face un fisier executabil",
    "background_process": "porneste ceva in fundal",
    "shell_probe": "testeaza daca shell-ul e real (echo -e, tipic Mirai)",
    "cron_persistence": "programeaza o comanda (persistenta)",
    "boot_persistence": "se pune sa porneasca la boot (persistenta)",
    "service_persistence": "isi face serviciu systemd (persistenta)",
    "persistence_check": "se uita ce porneste singur (crontab -l, rc.local)",
    "account_create": "isi face un cont nou",
    "cryptominer": "porneste un miner",
    "download_command": "descarcare",
    "netcat": "netcat",
    "network_scan": "scaneaza reteaua",
    "busybox_probe": "testeaza busybox (tipic Mirai)",
    "user_discovery": "afla cu ce cont a intrat",
    "system_discovery": "afla ce sistem e",
    "hardware_discovery": "afla procesorul si placa video (pregatire de miner)",
    "competitor_check": "cauta sau opreste minerii concurenti",
    "credential_harvest": "cauta sesiunea Telegram",
    "sms_harvest": "cauta modemuri GSM si SMS-uri",
    "password_change": "schimba parola",
    "attribute_change": "schimba atributele fisierelor (chattr)",
    "firewall_tamper": "slabeste firewall-ul sau restrictiile de acces",
    "lateral_movement": "se intinde spre alte masini (vierme SSH)",
    "honeypot_check": "verifica daca e un honeypot",
    # web
    "web_php_cgi": "exploit PHP-CGI (CVE-2024-4577)",
    "web_log4shell": "Log4Shell",
    "web_shellshock": "Shellshock",
    "web_command_injection": "incearca sa ruleze comenzi",
    "web_sql_injection": "SQL injection",
    "web_code_injection": "incearca sa ruleze cod",
    "web_shadow_probe": "cauta fisierul cu parole",
    "web_webshell_probe": "cauta un webshell",
    "web_path_traversal": "path traversal",
    "web_xss": "XSS",
    "web_env_probe": "cauta parolele aplicatiei",
    "web_git_probe": "cauta codul sursa",
    "web_wordpress_probe": "cauta WordPress",
    "web_phpmyadmin_probe": "cauta phpMyAdmin",
    "web_actuator_probe": "cauta panoul de administrare Spring",
}

COMMAND_TEMPLATE = "{label} ({match}): {command}"
HTTP_TEMPLATE = "{label} ({match}) pe ruta: {path}"
# gasit in alt loc decat adresa: "Log4Shell (${jndi: in User-Agent) pe ruta: /"
# (acelasi tipar "... pe ruta: ...": dashboard-ul il traduce la fel, vezi dashboard/services/translate.py)
HTTP_FIELD_TEMPLATE = "{label} ({match} in {field}) pe ruta: {path}"
HTTP_FIELD_LABELS = {
    "user_agent": "User-Agent",
    "body": "body",
}

# regulile cu text propriu. {command}, {url}, {path}, {user}, {password}, {port} vin din eveniment,
# restul din detaliile alertei (count, minutes, file, secret).
REASON_TEMPLATES = {
    "download_attempt": "incercare de descarcare: {url}",
    "file_download": "descarcare fisier suspect: {url}",
    "login_success": "login REUSIT cu {user}:{password}",
    "critical_user_login": "login pe cont critic: {user}",
    "brute_force": "atac brute-force detectat ({count} parole gresite in {minutes} minute)",
    "port_probe": "probe pe portul {port}",
    "honeytoken_read": "citeste fisier-momeala ({secret} din {file}): {command}",
    "honeytoken_login": ("login cu secret-momeala ({secret} din {file}): {user}:{password}"
                         " - cineva a citit fisierul inainte"),
    "honeypot_login": "login de test pentru honeypot ({match}): {user}:{password}",
    "distributed_brute_force": ("brute force distribuit pe contul {user}: {count} IP-uri, fiecare cu cel mult"
                                " {quiet} parole gresite in {minutes} minute"),
}

# numele scurt al regulilor care au text propriu (pentru liste: incidente, fisa unui atacator)
SHORT_LABELS = {
    "download_attempt": "incercare de descarcare",
    "file_download": "descarcare fisier",
    "login_success": "login reusit",
    "critical_user_login": "login pe cont critic",
    "brute_force": "brute force",
    "port_probe": "probe pe port",
    "honeytoken_read": "citeste fisier-momeala",
    "honeytoken_login": "login cu secret-momeala",
    "honeypot_login": "login de test pentru honeypot",
    "distributed_brute_force": "brute force distribuit",
}


def rule_label(code):
    """Numele scurt al unei reguli, dupa cod."""
    return RULE_LABELS.get(code) or SHORT_LABELS.get(code) or code


# --- etichete (tags.py, sessions.py, profiles.py) ----------------------------

TAG_LABELS = {
    "redtail": "Redtail (botnet de minat)",
    "nmap": "Nmap",
    "nuclei": "Nuclei",
    "sqlmap": "sqlmap",
    "nikto": "Nikto",
    "wpscan": "WPScan",
    "zgrab": "ZGrab",
    "masscan": "masscan",
    "metasploit": "Metasploit",
    "go_http": "client HTTP scris in Go",
    "python_requests": "Python requests",
    "python_urllib": "Python urllib",
    "curl": "curl",
    "wget": "wget",
    "censys": "Censys (scaner de cercetare)",
    "expanse": "Palo Alto Expanse (scaner de cercetare)",
    "driftnet": "Driftnet (scaner de cercetare)",
    "bot_345gs5662d34": "botnetul 345gs5662d34",
    "command_as_username": "trimite comenzi in loc de user (bot)",
    "fast_persistence": "persistenta la cateva secunde dupa login (vierme automat)",
    "human_like": "ritm de om: merita citita de mana",
    "returned_after_pause": "revine dupa o pauza lunga",
    "iot_default_passwords": "parole din fabrica IoT (lista Mirai)",
}

CLASSIFICATION_LABELS = {
    "benign": "benign (scaner cunoscut)",
    "malicious": "malitios",
    "unknown": "necunoscut",
}

# ce secret e intr-un fisier-momeala
SECRET_LABELS = {
    "wifi_password": "parola Wi-Fi",
    "pppoe_password": "parola PPPoE",
    "pppoe_account": "contul PPPoE",
}

# --- etapele kill chain (sessions.py) ---------------------------------------

STAGE_LABELS = {
    "connect": "conectare",
    "login_attempt": "incercare login",
    "login_success": "login reusit",
    "commands": "comenzi",
    "download": "descarcare",
    "persistence": "persistenta",
}

# --- parcursul atacatorului (journey.py) ------------------------------------

MOVE_LABELS = {
    "look": "se uita",
    "trap": "verifica daca e capcana",
    "get": "aduce o unealta",
    "run": "o ruleaza",
    "stay": "isi asigura revenirea",
    "hide": "se ascunde",
    "compete": "da afara concurenta",
    "cpu": "foloseste procesorul",
    "take": "fura date",
    "spread": "ataca mai departe",
    "control": "preia controlul de la distanta",
    "destroy": "distruge",
}

JOURNEY_TYPE_LABELS = {
    "remote_control": "preia controlul (reverse shell)",
    "cryptominer": "miner de cripto",
    "botnet_loader": "recruteaza masina in botnet (aduce si ruleaza)",
    "tool_fetch": "aduce unelte, dar nu le-a rulat inca",
    "runs_code": "ruleaza ceva pe masina",
    "persistence": "isi lasa usa deschisa (persistenta)",
    "destroyer": "distruge",
    "data_thief": "hot de date",
    "pivot": "foloseste masina ca trambulina",
    "competitor_killer": "pregateste masina pentru el (da afara concurenta)",
    "covers_tracks": "isi ascunde urmele",
    "honeypot_tester": "verifica daca e capcana",
    "recon": "curios / recunoastere",
    "no_goal": "fara un scop recunoscut",
}

# --- campanii (correlation.py) si familii (clustering.py) -------------------

CAMPAIGN_REASONS = {
    "honeytoken_passed_on": "un IP a citit fisierul-momeala, altul i-a folosit secretul",
    "honeytoken_shared": "acelasi secret-momeala folosit la login",
    "same_server": "acelasi server de malware",
    "same_malware": "acelasi fisier de malware",
    "similar_passwords": "liste de parole asemanatoare",
    "same_script": "acelasi script (aceleasi comenzi, in aceeasi ordine)",
    "same_subnet": "aceeasi retea /24, acelasi protocol, in aceeasi ora",
}

FAMILY_LABELS = {
    "iot_botnet": "botnet IoT (tip Mirai)",
    "ssh_worm": "vierme SSH (se intinde singur)",
    "cryptominer": "miner de cripto",
    "reverse_shell": "acces prin reverse shell",
    "ssh_key": "isi lasa cheia SSH",
    "web_scanner": "scanner web",
    "ftp_probe": "cauta FTP deschis",
    "telnet_attack": "atac pe Telnet",
    "ssh_access": "acces SSH (brute force reusit)",
    "ssh_bruteforce": "brute force pe SSH",
    "unknown": "familie necunoscuta",
}


# --- din coduri in ce primeste dashboard-ul (API) ---------------------------
# Dashboard-ul primeste aceleasi campuri ca inainte (cu texte), plus codurile alaturi.

def stage_labels(codes):
    return [STAGE_LABELS.get(code, code) for code in codes]


def present_stages(item):
    """Fisa unei sesiuni sau a unui atacator: 'stages' = textele, 'stage_codes' = codurile;
    'tags' raman coduri, textele lor sunt in 'tag_labels' (la fel 'classification')."""
    view = dict(item)
    view["stage_codes"] = list(item["stages"])
    view["stages"] = stage_labels(item["stages"])
    view["tag_labels"] = [TAG_LABELS.get(tag, tag) for tag in item.get("tags", [])]
    if "classification" in item:
        view["classification_label"] = CLASSIFICATION_LABELS.get(item["classification"], item["classification"])
    if item.get("journey"):
        view["journey"] = present_journey(item["journey"])
    return view


def present_journey(journey):
    view = dict(journey)
    view["type_label"] = JOURNEY_TYPE_LABELS.get(journey["type"], journey["type"])
    view["move_labels"] = [MOVE_LABELS.get(move, move) for move in journey["moves"]]
    view["also_labels"] = [JOURNEY_TYPE_LABELS.get(code, code) for code in journey["also"]]
    return view


def present_incident(incident):
    view = dict(incident)
    view["rule_labels"] = [rule_label(code) for code in incident["rules"]]
    return view


def present_funnel(funnel):
    """[('connect', 18), ...] -> [{'stage': 'conectare', 'code': 'connect', 'sessions': 18}, ...]"""
    result = []
    for code, count in funnel:
        result.append({"stage": STAGE_LABELS.get(code, code), "code": code, "sessions": count})
    return result


def present_campaign(campaign):
    view = dict(campaign)
    view["reasons"] = sorted(CAMPAIGN_REASONS.get(code, code) for code in campaign["reason_codes"])
    return view


def sign_label(sign):
    """'stage:login_success' -> 'stage:login reusit'; celelalte semne raman cum sunt."""
    if sign.startswith("stage:"):
        return "stage:" + STAGE_LABELS.get(sign[len("stage:"):], sign[len("stage:"):])
    return sign


def present_family(family):
    view = dict(family)
    view["label"] = FAMILY_LABELS.get(family["code"], family["code"])
    view["behavior_codes"] = list(family["common_behavior"])
    view["common_behavior"] = sorted(sign_label(sign) for sign in family["common_behavior"])
    return view
