#!/bin/sh
# Takes a dated backup of the honeypot's data into honeypot-backups/, next to the repository: a consistent
# copy of the database, the journal (received_events.jsonl, from which the database can be rebuilt), the
# rejected events and the threat engine's report. Not the SSH host key, not the reputation lists.
# The archive holds attackers' IPs and passwords (personal data): only the repository's owner can read it.
# Usage (on the server, as root, from anywhere): sh deploy/backup.sh
set -eu

cd "$(dirname "$0")/.." || exit 2   # the repository

if [ "$(id -u)" -ne 0 ]; then
	echo "error: run it as root: sudo sh deploy/backup.sh" >&2
	exit 2
fi
if [ "$(docker inspect -f '{{.State.Status}}' threat-engine 2>/dev/null || true)" != running ]; then
	echo "error: the threat-engine is not running (docker compose up -d)" >&2
	exit 1
fi

owner=$(stat -c %U .)
dest="$(dirname "$(pwd)")/honeypot-backups"
name="honeypot-backup-$(date -u +%Y-%m-%d-%H%M%S)"

# Room for it? Until the archive is done, the disk holds up to two extra copies of everything (the files and
# the archive, if they don't compress at all). MIN_FREE_GB must stay free besides: under it the threat-engine
# saves nothing (MIN_FREE_BYTES in threat-engine/storage.py), so a backup must not be what fills the disk.
MIN_FREE_GB=2
data_kb=$(docker exec threat-engine python -c '
import os
db = os.environ["DB_FILE"]
files = [db, db + "-wal", os.environ["EVENTS_FILE"], os.environ["REJECTED_FILE"]]
print(sum(os.path.getsize(f) for f in files if os.path.exists(f)) // 1024)')
need_kb=$((2 * data_kb + MIN_FREE_GB * 1048576))
# Docker's data and the backups may be on different disks: the one with less room counts.
free_kb=$(df -Pk "$(docker info -f '{{.DockerRootDir}}')" "$(dirname "$dest")" |
	awk 'NR == 2 || (NR > 2 && $4 < min) { min = $4 } END { print min }')
if [ "$free_kb" -lt "$need_kb" ]; then
	echo "error: not enough disk space: $((need_kb / 1024)) MB needed, $((free_kb / 1024)) MB free; nothing was written" >&2
	echo "       (old archives in $dest are the first thing to delete, once they are copied elsewhere)" >&2
	exit 1
fi

mkdir -p "$dest"
chmod 700 "$dest"
work=$(mktemp -d "$dest/.tmp.XXXXXX")   # on the same disk as the archive
# Whatever happens, the temporary copies go away (Ctrl+C and a lost SSH connection included).
trap 'rm -rf "$work"; docker exec threat-engine rm -f /data/copy.db' EXIT
trap 'exit 1' HUP INT TERM
mkdir "$work/$name"

# 1. The database through SQLite's backup API (a plain copy of a database in WAL mode can miss the latest
#    writes). Taken BEFORE the journal, so the journal holds at least everything in the copy.
docker exec threat-engine python -c '
import os, sqlite3
copy = sqlite3.connect("/data/copy.db")
sqlite3.connect(os.environ["DB_FILE"]).backup(copy)
copy.execute("PRAGMA journal_mode=DELETE")
copy.close()'
docker cp -q threat-engine:/data/copy.db "$work/$name/honeypot.db"
docker exec threat-engine rm /data/copy.db

# 2. The journal and the rejected events. A line being written at that moment may come out cut:
#    rebuild_db.py skips it.
for f in received_events.jsonl rejected_events.jsonl; do
	docker cp -q "threat-engine:/data/$f" "$work/$name/" 2>/dev/null || echo "backup: no $f yet"
done

# 3. The report (Markdown), as the dashboard's export shows it.
if ! docker exec threat-engine python -c '
import urllib.request
print(urllib.request.urlopen("http://localhost:8000/api/report", timeout=120).read().decode())' >"$work/$name/report.md"; then
	echo "backup: the report failed; the data is saved anyway"
	rm -f "$work/$name/report.md"
fi

# 4. The archive, readable only by the repository's owner (so it can be copied with scp).
tar -czf "$work/$name.tar.gz" -C "$work" "$name"
chmod 600 "$work/$name.tar.gz"
chown "$owner" "$dest" "$work/$name.tar.gz"
mv "$work/$name.tar.gz" "$dest/"

echo "backup: $dest/$name.tar.gz ($(du -h "$dest/$name.tar.gz" | cut -f1))"
(cd "$work/$name" && du -h -- *) | sed 's/^/  /'   # what is inside, uncompressed
echo "to copy it home: scp -P <ssh port> $owner@<server>:$dest/$name.tar.gz ."
