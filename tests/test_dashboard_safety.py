"""Tests for the dashboard redirect normaliser and login rate-limit cleanup."""

import os

import pytest

# Skip cleanly where Flask is not installed.
pytest.importorskip("flask")

# Importing dashboard runs module-level credential init. Set SENTINEL_PASS so
# the credential auto-gen branch does not touch ~/.sentinel on import.
os.environ.setdefault("SENTINEL_PASS", "test-import-only")

from droidnet.web import dashboard as dash


# ── _safe_next rejects off-site redirect targets ────────────────────

@pytest.mark.parametrize("good", [
    "/",
    "/dashboard",
    "/host/192.168.1.1?network=home",
    "/a/b/c#frag",
])
def test_safe_next_allows_same_site_paths(good):
    assert dash._safe_next(good) == good


@pytest.mark.parametrize("bad", [
    "//evil.com",
    "//evil.com/path",
    r"/\evil.com",
    r"/foo\bar",
    "/ok\r\nSet-Cookie: a=b",
    "http://evil.com",
    "https://evil.com/x",
    "javascript:alert(1)",
    "evil.com",
    "",
    None,
])
def test_safe_next_rejects_offsite(bad):
    # Anything that could leave the origin collapses to "/".
    assert dash._safe_next(bad) == "/"


def test_login_redirect_preserves_query_string():
    from urllib.parse import parse_qs, urlparse
    resp = dash.app.test_client().get("/alerts?network=Lab&ip=192.0.2.1")
    assert resp.status_code == 302
    params = parse_qs(urlparse(resp.headers["Location"]).query)
    assert params["next"] == ["/alerts?network=Lab&ip=192.0.2.1"]


# ── stale login buckets get swept; limiter still works ─────────────

def test_sweep_drops_expired_and_empty_keeps_fresh():
    dash._login_attempts.clear()
    try:
        now = 1000.0
        # Fully-expired bucket.
        dash._login_attempts["1.1.1.1"].append(now - dash._LOGIN_WINDOW_SEC - 5)
        # Empty bucket (defaultdict access leaves a dangling key).
        _ = dash._login_attempts["2.2.2.2"]
        # Fresh bucket inside the window.
        dash._login_attempts["3.3.3.3"].append(now - 1)

        dash._sweep_login_attempts(now)

        assert "1.1.1.1" not in dash._login_attempts
        assert "2.2.2.2" not in dash._login_attempts
        assert "3.3.3.3" in dash._login_attempts
    finally:
        dash._login_attempts.clear()


def test_rate_limiter_blocks_after_max_then_records():
    dash._login_attempts.clear()
    try:
        ip = "9.9.9.9"
        # First _LOGIN_MAX_TRIES attempts are allowed.
        assert all(not dash._login_rate_limited(ip)
                   for _ in range(dash._LOGIN_MAX_TRIES))
        # The next one is blocked.
        assert dash._login_rate_limited(ip) is True
    finally:
        dash._login_attempts.clear()


# ── DB init happens at serve-time, not on import ───────────────────

def test_startup_banner_initialises_db(monkeypatch, capsys):
    called = []
    monkeypatch.setattr(dash, "init_db", lambda: called.append(True))
    dash._print_startup_banner(host="127.0.0.1")
    assert called == [True]


# ── security headers on every response ──────────────────────────────

def test_security_headers_present():
    resp = dash.app.test_client().get("/login")
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("Referrer-Policy") == "same-origin"
    csp = resp.headers.get("Content-Security-Policy", "")
    assert "default-src 'self'" in csp
    assert "style-src 'self'" in csp
    assert "unsafe-inline" not in csp


def test_logout_requires_post_and_valid_csrf():
    client = dash.app.test_client()
    with client.session_transaction() as sess:
        sess["authenticated"] = True
        sess["_csrf_token"] = "tok-123"

    # GET /logout is refused; session stays intact.
    assert client.get("/logout").status_code == 405
    with client.session_transaction() as sess:
        assert sess.get("authenticated") is True

    # POST /logout without valid CSRF is rejected with 400; session stays intact.
    assert client.post("/logout", data={"_csrf": "wrong"}).status_code == 400
    with client.session_transaction() as sess:
        assert sess.get("authenticated") is True

    # POST /logout with valid CSRF clears session and redirects to /login.
    resp = client.post("/logout", data={"_csrf": "tok-123"})
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]
    with client.session_transaction() as sess:
        assert not sess.get("authenticated")


def test_guard_log_web_and_api_views(monkeypatch, tmp_path):
    from droidnet.core import database as db

    monkeypatch.setattr(db, "DB_PATH", tmp_path / "guard.db")
    db.init_db()
    db.record_guard_event("guard_start", network=None, reason="daemon")
    db.record_guard_event("cut", ip="192.0.2.50", network="<script>x</script>", reason="not in trusted_ips")
    db.record_guard_event("restore", ip="192.0.2.50", network="Home")

    # Requires authentication.
    anon = dash.app.test_client()
    assert anon.get("/guard-log").status_code == 302
    assert anon.get("/api/guard-log").status_code == 302

    client = dash.app.test_client()
    with client.session_transaction() as sess:
        sess["authenticated"] = True

    page = client.get("/guard-log").get_data(as_text=True)
    assert "<script>x</script>" not in page
    assert "&lt;script&gt;x&lt;/script&gt;" in page
    assert "192.0.2.50" in page

    filtered = client.get("/guard-log?action=cut").get_data(as_text=True)
    assert "not in trusted_ips" in filtered

    api_all = client.get("/api/guard-log").get_json()
    assert len(api_all) == 3
    api_cut = client.get("/api/guard-log?action=cut&limit=10").get_json()
    assert [e["action"] for e in api_cut] == ["cut"]
    assert client.get("/api/guard-log?limit=abc").status_code == 400


def test_create_app_honours_secure_cookies_env(monkeypatch):
    monkeypatch.setenv("SENTINEL_SECURE_COOKIES", "1")
    app_secure = dash.create_app()
    assert app_secure.config["SESSION_COOKIE_SECURE"] is True

    monkeypatch.delenv("SENTINEL_SECURE_COOKIES", raising=False)
    app_default = dash.create_app()
    assert app_default.config["SESSION_COOKIE_SECURE"] is False


def test_wifi_web_and_api_views(monkeypatch, tmp_path):
    from droidnet.core import database as db

    monkeypatch.setattr(db, "DB_PATH", tmp_path / "wifi.db")
    db.init_db()
    db.save_wifi_audit([
        {
            "ssid": "<script>evil</script>", "bssid": "11:22:33:44:55:66",
            "channel": 6, "signal": -48.0, "security": "OPEN", "ciphers": [],
            "pmf": "disabled", "wps": "enabled", "associated": True,
            "deauth_vulnerable": True, "risk": "CRITICAL",
            "issues": ["Weak/absent encryption (OPEN)"],
        },
        {
            "ssid": "SafeNet", "bssid": "AA:BB:CC:DD:EE:FF",
            "channel": 36, "signal": -60.0, "security": "WPA3", "ciphers": ["CCMP"],
            "pmf": "required", "wps": "disabled", "associated": False,
            "deauth_vulnerable": False, "risk": "MINIMAL", "issues": [],
        },
    ], "20261201_120000")

    anon = dash.app.test_client()
    assert anon.get("/wifi").status_code == 302
    assert anon.get("/api/wifi").status_code == 302

    client = dash.app.test_client()
    with client.session_transaction() as sess:
        sess["authenticated"] = True

    page = client.get("/wifi").get_data(as_text=True)
    assert "<script>evil</script>" not in page
    assert "&lt;script&gt;evil&lt;/script&gt;" in page
    assert "SafeNet" in page
    assert "-48 dBm" in page

    filtered = client.get("/wifi?ssid=SafeNet").get_data(as_text=True)
    assert "SafeNet" in filtered
    assert "11:22:33:44:55:66" not in filtered

    api_all = client.get("/api/wifi").get_json()
    assert len(api_all) == 2
    api_one = client.get("/api/wifi?ssid=SafeNet").get_json()
    assert [a["ssid"] for a in api_one] == ["SafeNet"]


def test_export_scan_download_formats_auth_and_safe_filename(monkeypatch, tmp_path):
    from droidnet.core import database as db

    monkeypatch.setattr(db, "DB_PATH", tmp_path / "export.db")
    db.init_db()
    scan_id = db.save_scan(
        '../../Evil"\r\nNet',
        "20261201_130000",
        {"192.0.2.1": ["80/tcp open http nginx 1.18.0"]},
    )

    assert dash.app.test_client().get(f"/scan/{scan_id}/export").status_code == 302

    client = dash.app.test_client()
    with client.session_transaction() as sess:
        sess["authenticated"] = True

    for fmt, ctype, marker in (
        ("html", "text/html", "<!DOCTYPE html>"),
        ("md",   "text/markdown", "# DroidNet Sentinel"),
        ("json", "application/json", '"total_hosts": 1'),
    ):
        resp = client.get(f"/scan/{scan_id}/export?format={fmt}")
        assert resp.status_code == 200
        assert ctype in resp.content_type
        disp = resp.headers["Content-Disposition"]
        assert "attachment;" in disp
        assert ".." not in disp and "\r" not in disp and "\n" not in disp
        assert disp.endswith(f'.{fmt}"')
        assert marker in resp.get_data(as_text=True)

    assert client.get(f"/scan/{scan_id}/export?format=pdf").status_code == 400
    assert client.get("/scan/999999/export?format=html").status_code == 404
