"""Shared fixtures: import path, Flask test client, and a fake threat-engine behind urllib."""

import io
import json
import os
import re
import sys
import urllib.error
import urllib.parse

import pytest

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
DASHBOARD_DIR = os.path.dirname(TESTS_DIR)
REPO_DIR = os.path.dirname(DASHBOARD_DIR)
ENGINE_DIR = os.path.join(REPO_DIR, "threat-engine")

# Never talk to a real engine by accident (the shared one on :8000): port 9 (discard) refuses.
# Set before config.py is imported, since it reads the environment at import time.
os.environ["THREAT_ENGINE_URL"] = "http://127.0.0.1:9"
os.environ.setdefault("ENGINE_TIMEOUT", "3")
sys.dont_write_bytecode = True
for path in (DASHBOARD_DIR, TESTS_DIR):
    if path not in sys.path:
        sys.path.insert(0, path)

from services import engine_client as engine_client_module  # noqa: E402
from services.engine_client import engine_client  # noqa: E402

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}
CSP_DIRECTIVES = [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "connect-src 'self'",
    "font-src 'self'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
]


# Romanian words that must never reach the UI in an alert reason / recommendation
ROMANIAN = re.compile(
    r"\b(pe ruta|parole gresite|incercare|descarcare|fisier|citeste|momeala|necunoscut|cineva|REUSIT|"
    r"contul|IP-uri|fiecare|minute|probe pe portul|cont critic|si|nu|sau|din|cu|la|pentru|daca|"
    r"schimba|cauta|porneste|sterge|afla|urmareste|blocheaza|foloseste|parola|parolele|retea)\b")


def assert_english(text):
    m = ROMANIAN.search(text)
    assert m is None, f"Romanian word {m.group(0)!r} left in: {text!r}"


def assert_security_headers(resp):
    for name, value in SECURITY_HEADERS.items():
        assert resp.headers.get(name) == value, name
    csp = resp.headers.get("Content-Security-Policy", "")
    for directive in CSP_DIRECTIVES:
        assert directive in csp, directive
    assert "unsafe-eval" not in csp
    assert "'unsafe-inline'" not in csp.split("script-src", 1)[1].split(";", 1)[0]


def assert_no_leak(resp):
    body = resp.get_data(as_text=True)
    for marker in ("Traceback", "File \"/", "Werkzeug Debugger", "urlopen error", "Errno"):
        assert marker not in body, f"{marker!r} leaked: {body[:300]}"


@pytest.fixture(scope="session")
def app():
    from app import create_app
    application = create_app()
    application.config["TESTING"] = False   # behave like production: errors become 500 pages
    return application


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture(autouse=True)
def _fresh_engine_client():
    """Each test starts with an empty cache and clean metrics on the shared singleton."""
    engine_client.invalidate_cache()
    saved_url = engine_client.base_url
    yield
    engine_client.invalidate_cache()
    engine_client.base_url = saved_url


class _FakeResponse:
    def __init__(self, data):
        self._buf = io.BytesIO(data)

    def read(self, *args):
        return self._buf.read(*args)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeEngine:
    """Stands in for urllib.request.urlopen inside services/engine_client.py.

    routes: path (no query) -> body | (status, body) | Exception | callable(query[, ip]) -> one of those.
    Paths starting with "/api/attackers/" use the "/api/attackers/" key and get the decoded ip.
    """

    def __init__(self, routes=None):
        self.routes = dict(routes or {})
        self.calls = []
        self.default = (404, {"error": "not found"})

    def set_all(self, value):
        for key in list(self.routes) or ["/", "/api/alerts", "/api/stats", "/api/sessions", "/api/campaigns",
                                         "/api/families", "/api/navigator", "/api/blocklist", "/api/attackers/"]:
            self.routes[key] = value

    def __call__(self, req, timeout=None):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        parts = urllib.parse.urlsplit(url)
        self.calls.append(parts.path + (("?" + parts.query) if parts.query else ""))
        query = dict(urllib.parse.parse_qsl(parts.query))
        if parts.path.startswith("/api/attackers/"):
            value = self.routes.get("/api/attackers/", self.default)
            if callable(value) and not isinstance(value, BaseException):
                value = value(query, ip=urllib.parse.unquote(parts.path[len("/api/attackers/"):]))
        else:
            value = self.routes.get(parts.path, self.default)
            if callable(value) and not isinstance(value, BaseException):
                value = value(query)
        if isinstance(value, BaseException):
            raise value
        status, body = value if isinstance(value, tuple) else (200, value)
        data = body if isinstance(body, bytes) else (
            body.encode("utf-8") if isinstance(body, str) else json.dumps(body).encode("utf-8"))
        if status >= 400:
            raise urllib.error.HTTPError(url, status, "error", {}, io.BytesIO(data))
        return _FakeResponse(data)


@pytest.fixture
def fake_engine(monkeypatch):
    import fake_data
    fake = FakeEngine(fake_data.normal_routes())
    monkeypatch.setattr(engine_client_module.urllib.request, "urlopen", fake)
    return fake
