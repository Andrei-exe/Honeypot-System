import json
import os

# fisierul de date din shared (mock-ul), cu calea normalizata
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_FILE = os.path.normpath(os.path.join(BASE_DIR, "..", "shared", "mock_events.jsonl"))


def read_events(file_path=DATA_FILE):
    """Evenimentele dintr-un fisier JSONL, linie cu linie. Liniile goale si cele cu # sunt sarite,
    cele stricate sunt numarate (cu primele lor numere de linie). Fisier lipsa -> FileNotFoundError."""
    events = []
    bad_lines = []

    with open(file_path, "r", encoding="utf-8") as f:
        for line_no, line in enumerate(f, start=1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                bad_lines.append(line_no)
                continue
            if isinstance(data, dict):
                events.append(data)
            else:
                bad_lines.append(line_no)

    if bad_lines:
        shown = ", ".join(str(n) for n in bad_lines[:10]) + (", ..." if len(bad_lines) > 10 else "")
        print(f"[WARN] am sarit {len(bad_lines)} linii invalide din {os.path.basename(file_path)} (liniile {shown})")

    return events
