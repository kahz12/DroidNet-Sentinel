"""Unit tests for dashboard credentials persistence (~/.sentinel/credentials)."""

import os
from pathlib import Path

import pytest

# Skip cleanly on environments where Flask is not installed.
pytest.importorskip("flask")

# Importing dashboard runs module-level credential init. Set SENTINEL_PASS
# beforehand so the auto-gen branch (which would touch ~/.sentinel) does not
# fire on import.
os.environ.setdefault("SENTINEL_PASS", "test-import-only")

from droidnet.web import dashboard as dash


@pytest.fixture
def cred_paths(tmp_path: Path, monkeypatch):
    """Redirect _CRED_DIR / _CRED_FILE to a tmp location for the test."""
    cred_dir  = tmp_path / ".sentinel"
    cred_file = cred_dir / "credentials"
    monkeypatch.setattr(dash, "_CRED_DIR", cred_dir)
    monkeypatch.setattr(dash, "_CRED_FILE", cred_file)
    return cred_dir, cred_file


def test_persist_writes_file_with_0600(cred_paths):
    _, cred_file = cred_paths
    ok = dash._persist_password("hunter2")
    assert ok is True
    assert cred_file.read_text() == "hunter2"
    mode = cred_file.stat().st_mode & 0o777
    assert mode == 0o600, f"expected 0600 got {oct(mode)}"


def test_persist_creates_dir_with_0700(cred_paths):
    cred_dir, _ = cred_paths
    dash._persist_password("x")
    mode = cred_dir.stat().st_mode & 0o777
    assert mode == 0o700, f"expected 0700 got {oct(mode)}"


def test_read_returns_none_when_missing(cred_paths):
    assert dash._read_persisted_password() is None


def test_read_round_trip(cred_paths):
    dash._persist_password("super-secret")
    assert dash._read_persisted_password() == "super-secret"


def test_read_rejects_world_readable_file(cred_paths):
    _, cred_file = cred_paths
    dash._persist_password("leaky")
    # Loosen perms — read must refuse.
    os.chmod(cred_file, 0o644)
    assert dash._read_persisted_password() is None


def test_read_rejects_group_readable_file(cred_paths):
    _, cred_file = cred_paths
    dash._persist_password("leaky")
    os.chmod(cred_file, 0o640)
    assert dash._read_persisted_password() is None


def test_persist_overwrites_existing(cred_paths):
    _, cred_file = cred_paths
    dash._persist_password("first")
    dash._persist_password("second")
    assert cred_file.read_text() == "second"
    assert (cred_file.stat().st_mode & 0o777) == 0o600


def test_read_strips_trailing_whitespace(cred_paths):
    _, cred_file = cred_paths
    cred_file.parent.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(cred_file, os.O_WRONLY | os.O_CREAT, 0o600)
    os.write(fd, b"padded  \n")
    os.close(fd)
    assert dash._read_persisted_password() == "padded"


def test_unicode_login_and_invalid_csrf(monkeypatch):
    monkeypatch.setattr(dash, "_USER", "José")
    monkeypatch.setattr(dash, "_PASS", "contraseña🔐")
    monkeypatch.setattr(dash, "_login_rate_limited", lambda _: False)
    client = dash.app.test_client()
    client.get("/login")
    with client.session_transaction() as session:
        token = session["_csrf_token"]
    assert client.post("/login", data={"_csrf": "ñ"}).status_code == 400
    assert client.post("/login", data={"_csrf": token, "username": "José", "password": "incorrecta"}).status_code == 200
    response = client.post("/login", data={"_csrf": token, "username": "José", "password": "contraseña🔐"})
    assert response.status_code == 302
    with client.session_transaction() as session:
        assert session["authenticated"] is True


# On POSIX, os.environ decodes non-UTF-8 bytes with surrogateescape, so a
# binary SENTINEL_PASS arrives as a str holding lone surrogates.
_BINARY_PASS = b"\xff\xfe\x80secret".decode("utf-8", "surrogateescape")


def test_binary_env_password_does_not_crash_compare(monkeypatch):
    monkeypatch.setattr(dash, "_PASS", _BINARY_PASS)
    assert dash._check_credentials(dash._USER, "wrong") is False
    # Same str on both sides still compares equal.
    assert dash._check_credentials(dash._USER, _BINARY_PASS) is True


def test_binary_env_password_login_fails_cleanly(monkeypatch):
    monkeypatch.setattr(dash, "_USER", "admin")
    monkeypatch.setattr(dash, "_PASS", _BINARY_PASS)
    monkeypatch.setattr(dash, "_login_rate_limited", lambda _: False)
    client = dash.app.test_client()
    client.get("/login")
    with client.session_transaction() as session:
        token = session["_csrf_token"]
    resp = client.post("/login", data={"_csrf": token, "username": "admin", "password": "x"})
    assert resp.status_code == 200
    assert b"Invalid credentials" in resp.data


def test_startup_banner_warns_on_untypeable_credentials(monkeypatch, capsys):
    monkeypatch.setattr(dash, "init_db", lambda: None)
    monkeypatch.setattr(dash, "_PASS", _BINARY_PASS)
    monkeypatch.setattr(dash, "_GENERATED_PASS", False)
    dash._print_startup_banner()
    out = capsys.readouterr().out
    assert "SENTINEL_PASS" in out and "UTF-8" in out


def test_startup_banner_quiet_on_normal_credentials(monkeypatch, capsys):
    monkeypatch.setattr(dash, "init_db", lambda: None)
    monkeypatch.setattr(dash, "_PASS", "contraseña🔐")
    monkeypatch.setattr(dash, "_GENERATED_PASS", False)
    dash._print_startup_banner()
    assert "UTF-8" not in capsys.readouterr().out


def test_credentials_are_lazy_and_only_persisted_on_first_use(cred_paths, monkeypatch):
    _, cred_file = cred_paths
    monkeypatch.delenv("SENTINEL_PASS", raising=False)
    monkeypatch.setattr(dash, "_PASS", None)
    monkeypatch.setattr(dash, "_GENERATED_PASS", False)
    monkeypatch.setattr(dash, "_PASS_PERSISTED", False)

    # Creating the Flask app must not touch ~/.sentinel/credentials.
    dash.create_app()
    assert not cred_file.exists()

    # First credential check resolves and persists the password with mode 0600.
    user, pwd = dash._ensure_credentials()
    assert user and pwd
    assert cred_file.exists()
    assert cred_file.read_text() == pwd
    assert (cred_file.stat().st_mode & 0o777) == 0o600


def test_secret_key_persisted_with_0600_and_reused(tmp_path: Path, monkeypatch):
    secret_file = tmp_path / ".sentinel" / "secret"
    monkeypatch.setattr(dash, "_SECRET_FILE", secret_file)
    monkeypatch.delenv("SENTINEL_SECRET", raising=False)

    first = dash._ensure_secret_key()
    assert len(first) == 64
    assert secret_file.exists()
    assert (secret_file.stat().st_mode & 0o777) == 0o600
    assert dash._ensure_secret_key() == first

    monkeypatch.setenv("SENTINEL_SECRET", "explicit-env-secret")
    assert dash._ensure_secret_key() == "explicit-env-secret"


def test_serve_dashboard_uses_waitress_when_available(tmp_path: Path, monkeypatch):
    import sys
    from types import SimpleNamespace

    served = []
    fake_waitress = SimpleNamespace(serve=lambda app_obj, **kw: served.append((app_obj, kw)))
    monkeypatch.setitem(sys.modules, "waitress", fake_waitress)
    monkeypatch.setattr(dash, "_print_startup_banner", lambda **kw: None)
    monkeypatch.setattr(dash, "_SECRET_FILE", tmp_path / ".sentinel" / "secret")
    monkeypatch.delenv("SENTINEL_SECRET", raising=False)

    dash.serve_dashboard(host="127.0.0.1", port=5050)
    assert len(served) == 1
    assert served[0][0] is dash.app
    assert served[0][1] == {"host": "127.0.0.1", "port": 5050, "threads": 4}
