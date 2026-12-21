# Browser end-to-end tests

Start a dashboard first (e.g. `cd dashboard && THREAT_ENGINE_URL=http://127.0.0.1:8000 PORT=8050 python app.py`), then from the repo root:
`DASH_URL=http://127.0.0.1:8050 node dashboard/tests/e2e/smoke.mjs` (all 7 pages at 1440x1000, 1024x768 and 390x844 plus every interaction; about 6 minutes; exits 1 on failure).
Modes: `E2E_MODE=empty` (engine with no events), `offline` (THREAT_ENGINE_URL unreachable), `hostile` (engine fed with XSS / huge / RTL / emoji strings). Only some sizes: `E2E_SIZES=desktop,phone`.
`E2E_PERF=1` adds long-task and frame-time numbers at 390px with 4x CPU throttling; `E2E_SHOTS=/tmp/shots` saves a screenshot of every page.
Needs Node + Playwright (`PLAYWRIGHT=/path/to/playwright/index.mjs`, default `/opt/node-tools/...`) and Chrome (`CHROME=/usr/bin/google-chrome`).
