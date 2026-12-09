DEFAULT_RECOMMENDATION = "Urmareste IP-ul si blocheaza-l in firewall daca revine."

# (codurile regulilor din filters.py, ce ar trebui facut pe un server REAL atacat la fel)
RECOMMENDATIONS = [
    (["honeytoken_read"], "Tine parolele (Wi-Fi, PPPoE) in fisiere citibile doar de root si schimba-le daca cineva a avut shell."),
    (["honeytoken_login"], "Parolele furate din fisiere sunt refolosite: schimba-le peste tot unde apar, nu doar pe acest aparat."),
    (["login_success"], "Schimba parolele implicite; nu lasa conturi root sau admin cu parole simple."),
    (["brute_force"], "Dezactiveaza login-ul cu parola pe SSH (doar chei) si pune fail2ban."),
    (["critical_user_login"], "Interzice login-ul direct ca root (PermitRootLogin no) si foloseste chei SSH."),
    (["reverse_shell"], "Filtreaza conexiunile de iesire si urmareste procesele bash/nc pornite de servicii."),
    (["ssh_key_persistence", "cron_persistence"], "Verifica periodic crontab si ~/.ssh/authorized_keys pe serverele reale."),
    (["boot_persistence", "service_persistence"], "Verifica periodic /etc/rc.local, /etc/init.d si serviciile systemd noi (systemctl list-unit-files --state=enabled)."),
    (["persistence_check"], "Doar s-a uitat ce porneste singur; urmareste daca dupa asta scrie in crontab sau in rc.local."),
    (["account_create"], "Cauta conturi noi in /etc/passwd (mai ales cu UID 0) si sterge-le; doar chei SSH, fara parole."),
    (["cryptominer"], "Opreste procesul, blocheaza porturile pool-urilor de minat (3333, 4444, 5555) spre exterior si cauta cum a pornit (cron, systemd)."),
    (["clear_logs", "clear_history"], "Trimite log-urile pe alt server, ca un atacator sa nu le poata sterge."),
    (["download_attempt", "download_command", "file_download"], "Blocheaza traficul de iesire neasteptat si monteaza /tmp cu noexec."),
    (["make_executable"], "Monteaza /tmp si /dev/shm cu noexec, ca fisierele de acolo sa nu poata rula."),
    (["read_shadow", "read_passwd"], "Restrange accesul la fisierele de sistem si nu folosi conturi cu drepturi de root."),
    (["busybox_probe", "shell_probe"], "Schimba parolele din fabrica ale routerelor si camerelor; dezactiveaza Telnet."),
    (["web_log4shell"], "Actualizeaza Log4j la o versiune reparata si blocheaza LDAP/RMI spre exterior."),
    (["web_shellshock"], "Actualizeaza bash si nu lasa scripturi CGI vechi expuse pe internet."),
    (["web_sql_injection"], "Foloseste interogari parametrizate in aplicatie si un WAF in fata ei."),
    (["web_command_injection", "web_code_injection"], "Nu trimite niciodata date de la utilizator direct in comenzi sau in eval()."),
    (["python_exec", "perl_exec"], "Urmareste procesele: un serviciu web sau SSH n-ar trebui sa porneasca python/perl."),
    (["decode_payload"], "Urmareste procesele si comenzile cu base64: asa se ascunde malware-ul."),
    (["background_process"], "Urmareste procesele pornite cu nohup sau & de conturile de servicii."),
    (["netcat"], "Sterge netcat de pe serverele unde nu e nevoie de el si filtreaza iesirea."),
    (["network_scan"], "Separa reteaua, ca un server compromis sa nu le poata vedea pe celelalte."),
    (["web_path_traversal"], "Valideaza caile primite si ruleaza aplicatia web cu drepturi minime."),
    (["web_xss"], "Escapeaza tot textul venit de la utilizatori inainte sa-l afisezi."),
    (["web_shadow_probe", "web_webshell_probe", "web_env_probe", "web_git_probe",
      "web_wordpress_probe", "web_phpmyadmin_probe", "web_actuator_probe"],
     "Nu publica fisiere de configurare (.env, .git) sau panouri de administrare pe internet."),
    (["system_discovery", "user_discovery"], "Normal dupa un login reusit: important e cum a intrat, vezi alertele de login."),
    (["hardware_discovery"], "Urmareste procesele care tin procesorul sau placa video la 100%: dupa recunoasterea asta urmeaza de obicei un miner."),
    (["competitor_check"], "Cine cauta alti mineri vrea masina doar pentru el: cauta xmrig si procese ascunse pe serverele reale."),
    (["credential_harvest"], "Nu lasa Telegram Desktop logat pe servere; inchide sesiunile active (Settings > Devices) daca cineva a avut shell."),
    (["sms_harvest"], "Tine modemurile GSM departe de serverele expuse si restrange accesul la /dev/ttyGSM* si la folderul cu SMS-uri."),
    (["password_change"], "Foloseste doar chei SSH si verifica parola root: un atacator care o schimba te lasa pe dinafara."),
    (["attribute_change"], "Cauta cu lsattr fisierele imutabile (chattr +i): asa se apara malware-ul de stergere."),
    (["firewall_tamper"], "Urmareste schimbarile din firewall si din /etc/hosts.deny (ex. cu AIDE) si alerteaza la orice modificare."),
    (["lateral_movement"], "Sterge sshpass de pe servere si limiteaza SSH-ul spre exterior: un server compromis nu trebuie sa intre in altele."),
    (["honeypot_check", "honeypot_login"], "Atacatorul verifica daca e intr-o capcana: e unul mai atent, urmareste ce face mai departe."),
    (["web_php_cgi"], "Actualizeaza PHP (CVE-2024-4577) si nu rula PHP ca CGI pe Windows."),
    (["distributed_brute_force"], "Brute force-ul impartit pe multe IP-uri ocoleste fail2ban: pe SSH doar chei, fara parole."),
    (["port_probe"], "Inchide in firewall porturile pe care nu le folosesti."),
]

BY_RULE = {}
for rules, recommendation in RECOMMENDATIONS:
    for rule in rules:
        BY_RULE[rule] = recommendation


def recommend(rule):
    """Ce ar trebui facut pe un server REAL atacat la fel, dupa codul regulii care a dat alerta."""
    return BY_RULE.get(rule, DEFAULT_RECOMMENDATION)
