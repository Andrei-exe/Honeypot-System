# Dashboard backend tests

Run from the repo root (venv active): `python -m pytest dashboard/tests -q` (about 3 s, no network).

- `test_normalizer.py` – alerts/sessions normalization: sha256, tags, honeytokens, credentials vs raw_data, tarpit, HTTP sessions, hostile/null input.
- `test_translate.py` – every Romanian engine text (read from `threat-engine/texts.py`, `recommendations.py`) comes out English; unknown text passes through.
- `test_exporters.py` – CSV (headers, formula injection), JSON, iptables/ufw scripts (only valid IPs), Markdown report.
- `test_copilot.py` – every copilot intent on full, empty and null data.
- `test_api_fake_engine.py` – all `/api/v1/*` and export routes against a fake engine: normal/empty/null/garbage data, engine down, security headers, hostile IPs, query abuse.
- `test_integration_engine.py` – starts the real `threat-engine/receiver.py` on port 8100 (`BTEST_ENGINE_PORT`) with a temp DB, feeds `engine_scenario.py` + seeded `generator.py` traffic, checks the dashboard end to end. Skips if the port is busy or the engine cannot start.
