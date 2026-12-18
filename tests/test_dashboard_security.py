"""Security tests for the dashboard: auth, rate limiting, TLS, headers."""
import logging
import threading

import pytest

from src.dashboard.server import DashboardTLSError, CONTENT_SECURITY_POLICY
from conftest import basic_auth

GET_ROUTES = [
    "/",
    "/api/csrf-token",
    "/api/stats",
    "/api/alerts",
    "/api/dns",
    "/api/traffic",
    "/api/threat_intel",
    "/api/suricata",
    "/api/apps",
    "/api/apps/cache/stats",
]

POST_ROUTES = [
    "/api/dns/block",
    "/api/dns/unblock",
    "/api/threat_intel/check_ip",
    "/api/threat_intel/check_domain",
    "/api/apps/block",
    "/api/apps/unblock",
    "/api/apps/cache/invalidate",
    "/api/apps/panic",
]


# ── Auth ──────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("path", GET_ROUTES)
def test_get_routes_401_without_auth(client, path):
    r = client.get(path)
    assert r.status_code == 401
    assert r.headers["WWW-Authenticate"] == 'Basic realm="Sentinel"'


@pytest.mark.parametrize("path", GET_ROUTES)
def test_get_routes_401_with_wrong_password(client, path):
    r = client.get(path, headers=basic_auth(password="wrong"))
    assert r.status_code == 401


@pytest.mark.parametrize("path", GET_ROUTES)
def test_get_routes_200_with_auth(client, auth, path):
    assert client.get(path, headers=auth).status_code == 200


@pytest.mark.parametrize("path", POST_ROUTES)
def test_post_routes_401_without_auth(client, path):
    assert client.post(path, json={}).status_code == 401


def test_every_registered_route_is_covered(dashboard):
    """Fails if someone adds a route without adding it to the lists above."""
    rules = {r.rule for r in dashboard.app.url_map.iter_rules()
             if r.endpoint != "static"}
    assert rules == set(GET_ROUTES) | set(POST_ROUTES)


def test_auth_enabled_with_empty_password_rejects_everything(make_dashboard):
    d = make_dashboard()
    d._auth_password = ""
    c = d.app.test_client()
    assert c.get("/api/stats").status_code == 401
    assert c.get("/api/stats", headers=basic_auth(password="")).status_code == 401


def test_non_basic_authorization_header_is_401_not_500(client):
    r = client.get("/api/stats", headers={"Authorization": "Bearer abc"})
    assert r.status_code == 401


def test_socketio_connect_rejected_without_auth(dashboard):
    sio = dashboard.socketio.test_client(dashboard.app)
    assert not sio.is_connected()


def test_socketio_connect_rejected_with_wrong_password(dashboard):
    sio = dashboard.socketio.test_client(
        dashboard.app, headers=basic_auth(password="wrong"))
    assert not sio.is_connected()


def test_socketio_connect_accepted_with_auth(dashboard):
    sio = dashboard.socketio.test_client(dashboard.app, headers=basic_auth())
    assert sio.is_connected()
    sio.disconnect()


# ── Rate limiting ─────────────────────────────────────────────────────────

def test_panic_429_after_exceeding_limit(client, auth_csrf):
    # No WFP controller attached -> handler returns 400, but each call
    # still counts against the 3/minute limit.
    codes = [client.post("/api/apps/panic", headers=auth_csrf).status_code
             for _ in range(4)]
    assert codes == [400, 400, 400, 429]


def test_429_body_is_json_with_retry_after(client, auth_csrf):
    for _ in range(3):
        client.post("/api/apps/panic", headers=auth_csrf)
    r = client.post("/api/apps/panic", headers=auth_csrf)
    assert r.status_code == 429
    assert r.is_json
    body = r.get_json()
    assert body["error"] == "rate_limited"
    assert "Try again in" in body["message"]
    retry_after = int(r.headers["Retry-After"])
    assert 1 <= retry_after <= 61
    assert body["retry_after"] == retry_after


def test_rate_limit_hit_logs_warning(client, auth_csrf, caplog):
    with caplog.at_level(logging.WARNING, logger="sentinel.dashboard"):
        for _ in range(4):
            client.post("/api/apps/panic", headers=auth_csrf)
    hits = [r for r in caplog.records
            if r.name == "sentinel.dashboard" and "Rate limit exceeded" in r.message]
    assert len(hits) == 1
    assert hits[0].levelno == logging.WARNING


def test_failed_auth_attempts_are_counted(client):
    """10 failed logins per minute, then everything is 429 -- even a request
    with correct credentials, so the attacker cannot keep guessing."""
    bad = basic_auth(password="wrong")
    codes = [client.get("/api/stats", headers=bad).status_code for _ in range(10)]
    assert codes == [401] * 10
    assert client.get("/api/stats", headers=bad).status_code == 429
    assert client.get("/api/stats", headers=basic_auth()).status_code == 429


def test_failed_auth_budget_is_shared_across_routes(client):
    bad = basic_auth(password="wrong")
    for path in GET_ROUTES:  # 10 routes, one failure each
        assert client.get(path, headers=bad).status_code == 401
    assert client.get("/api/alerts", headers=basic_auth()).status_code == 429


def test_successful_requests_do_not_use_failed_auth_budget(client, auth):
    codes = {client.get("/api/stats", headers=auth).status_code for _ in range(30)}
    assert codes == {200}


def test_failed_auth_counts_toward_route_limit(client, dashboard):
    """@limiter.limit sits outside _require_auth, so 401s use up the
    panic route's own 3/min budget too."""
    bad = {**basic_auth(password="wrong"), "X-CSRF-Token": dashboard._csrf_token}
    codes = [client.post("/api/apps/panic", headers=bad).status_code for _ in range(3)]
    assert codes == [401, 401, 401]
    good = {**basic_auth(), "X-CSRF-Token": dashboard._csrf_token}
    assert client.post("/api/apps/panic", headers=good).status_code == 429


def test_bad_csrf_counts_toward_route_limit(client, auth):
    bad = {**auth, "X-CSRF-Token": "nope"}
    codes = [client.post("/api/apps/panic", headers=bad).status_code for _ in range(4)]
    assert codes == [403, 403, 403, 429]


@pytest.mark.parametrize("path,limit", [
    ("/api/apps/block", 30),
    ("/api/apps/unblock", 30),
    ("/api/dns/block", 30),
    ("/api/dns/unblock", 30),
    ("/api/threat_intel/check_ip", 60),
    ("/api/threat_intel/check_domain", 60),
])
def test_per_route_limits(client, auth_csrf, path, limit):
    for _ in range(limit):
        assert client.post(path, headers=auth_csrf, json={}).status_code != 429
    assert client.post(path, headers=auth_csrf, json={}).status_code == 429


def test_default_limit_200_per_minute(client, auth):
    codes = [client.get("/api/stats", headers=auth).status_code for _ in range(200)]
    assert set(codes) == {200}
    assert client.get("/api/stats", headers=auth).status_code == 429


def test_socketio_polling_not_counted_against_default_limit(client, auth):
    """Flask's test client goes through app.wsgi_app, i.e. the Flask-SocketIO
    middleware, the same way a real request does."""
    codes = [client.get("/socket.io/?EIO=4&transport=polling", headers=auth).status_code
             for _ in range(250)]
    assert 429 not in codes
    assert client.get("/api/stats", headers=auth).status_code == 200


def test_limits_are_per_instance(make_dashboard):
    """Sanity check for the test suite itself: no shared limiter state."""
    a, b = make_dashboard(), make_dashboard()
    ca, cb = a.app.test_client(), b.app.test_client()
    for _ in range(11):
        ca.get("/api/stats", headers=basic_auth(password="wrong"))
    assert ca.get("/api/stats", headers=basic_auth()).status_code == 429
    assert cb.get("/api/stats", headers=basic_auth()).status_code == 200


# ── TLS ───────────────────────────────────────────────────────────────────

def _dashboard_threads():
    return [t for t in threading.enumerate() if t.name == "dashboard"]


@pytest.fixture
def no_server(monkeypatch):
    """Fail the test if anything tries to actually start the server."""
    def _boom(*a, **k):
        raise AssertionError("socketio.run() must not be called")
    monkeypatch.setattr("flask_socketio.SocketIO.run", _boom)


def test_refuses_to_start_with_tls_and_missing_cert(make_dashboard, tmp_path,
                                                    caplog, no_server):
    key = tmp_path / "dashboard-key.pem"
    key.write_text("not used")
    d = make_dashboard(tls_enabled=True,
                       tls_cert_file=str(tmp_path / "missing.pem"),
                       tls_key_file=str(key))
    before = len(_dashboard_threads())
    with caplog.at_level(logging.ERROR, logger="sentinel.dashboard"):
        with pytest.raises(DashboardTLSError, match="cert_file not found"):
            d.start()
    assert len(_dashboard_threads()) == before
    assert any("Refusing to start dashboard" in r.message for r in caplog.records)


def test_refuses_to_start_with_tls_and_missing_key(make_dashboard, tmp_path, no_server):
    cert = tmp_path / "dashboard.pem"
    cert.write_text("not used")
    d = make_dashboard(tls_enabled=True, tls_cert_file=str(cert),
                       tls_key_file=str(tmp_path / "missing-key.pem"))
    with pytest.raises(DashboardTLSError, match="key_file not found"):
        d.start()


def test_refuses_to_start_with_tls_and_unset_paths(make_dashboard, no_server):
    d = make_dashboard(tls_enabled=True, tls_cert_file=None, tls_key_file=None)
    with pytest.raises(DashboardTLSError, match="cert_file is not set"):
        d.start()


def test_refuses_to_start_with_tls_and_invalid_cert(make_dashboard, tmp_path, no_server):
    cert, key = tmp_path / "dashboard.pem", tmp_path / "dashboard-key.pem"
    cert.write_text("-----BEGIN CERTIFICATE-----\ngarbage\n-----END CERTIFICATE-----\n")
    key.write_text("garbage")
    d = make_dashboard(tls_enabled=True, tls_cert_file=str(cert), tls_key_file=str(key))
    with pytest.raises(DashboardTLSError, match="could not load"):
        d.start()


def test_tls_disabled_uses_http_and_no_ssl_context(make_dashboard):
    d = make_dashboard()
    assert d._build_ssl_context() is None
    assert d.url == "http://127.0.0.1:8080"


def test_tls_enabled_url_scheme(make_dashboard):
    d = make_dashboard(tls_enabled=True, port=8443)
    assert d.url == "https://127.0.0.1:8443"


def test_non_loopback_bind_warns(make_dashboard, caplog):
    with caplog.at_level(logging.WARNING, logger="sentinel.dashboard"):
        make_dashboard(host="0.0.0.0")
    msgs = " ".join(r.message for r in caplog.records)
    assert "not loopback" in msgs
    assert "WITHOUT TLS" in msgs


def test_loopback_bind_does_not_warn(make_dashboard, caplog):
    with caplog.at_level(logging.WARNING, logger="sentinel.dashboard"):
        make_dashboard(host="127.0.0.1")
    assert not any("not loopback" in r.message for r in caplog.records)


# ── Security headers ──────────────────────────────────────────────────────

@pytest.mark.parametrize("path,use_auth", [("/", True), ("/api/stats", True),
                                           ("/api/stats", False)])
def test_security_headers(client, auth, path, use_auth):
    r = client.get(path, headers=auth if use_auth else {})
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["Referrer-Policy"] == "no-referrer"
    assert r.headers["Content-Security-Policy"] == CONTENT_SECURITY_POLICY
    assert "Strict-Transport-Security" not in r.headers


def test_hsts_only_when_tls_enabled(make_dashboard):
    d = make_dashboard(tls_enabled=True)  # not started; just header logic
    r = d.app.test_client().get("/api/stats", headers=basic_auth())
    assert r.headers["Strict-Transport-Security"] == "max-age=31536000"


def test_security_headers_on_429(client, auth_csrf):
    for _ in range(4):
        r = client.post("/api/apps/panic", headers=auth_csrf)
    assert r.status_code == 429
    assert r.headers["X-Frame-Options"] == "DENY"


def test_csp_allows_exactly_the_expected_sources():
    directives = dict(
        (d.split()[0], d.split()[1:]) for d in CONTENT_SECURITY_POLICY.split("; "))
    assert directives["script-src"] == ["'self'", "https://cdn.socket.io",
                                        "https://cdn.jsdelivr.net"]
    assert directives["style-src"] == ["'self'", "https://fonts.googleapis.com"]
    assert directives["font-src"] == ["https://fonts.gstatic.com"]
    assert directives["default-src"] == ["'self'"]
    assert directives["frame-ancestors"] == ["'none'"]
    assert "unsafe-inline" not in CONTENT_SECURITY_POLICY
    assert "unsafe-eval" not in CONTENT_SECURITY_POLICY
    assert "*" not in CONTENT_SECURITY_POLICY


def test_template_has_no_inline_handlers_or_styles(dashboard):
    """Inline handlers/styles would be blocked by the CSP."""
    html = dashboard.app.test_client().get("/", headers=basic_auth()).get_data(as_text=True)
    import re
    assert not re.search(r"\son[a-z]+\s*=", html)
    assert "style=" not in html
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html)
