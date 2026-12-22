"""Unit tests for config.json schema validation."""

import json
from pathlib import Path


import droidnet.config as cfg
from droidnet.config import _validate_config


# ── _validate_config (pure, no I/O) ─────────────────────────────────

def test_validate_fills_defaults_when_keys_missing():
    out = _validate_config({})
    assert out == {"excluded_ips": [], "trusted_ips": [], "db_retention_days": 90}


def test_validate_accepts_well_formed():
    raw = {
        "excluded_ips":      ["192.168.1.100"],
        "trusted_ips":       ["192.168.1.1", "192.168.1.50"],
        "db_retention_days": 30,
    }
    assert _validate_config(raw) == raw


def test_validate_drops_non_string_list_entries():
    raw = {"excluded_ips": ["1.1.1.1", 42, None, "2.2.2.2"]}
    out = _validate_config(raw)
    assert out["excluded_ips"] == ["1.1.1.1", "2.2.2.2"]


def test_validate_replaces_wrong_type_with_default():
    raw = {"excluded_ips": "not-a-list", "db_retention_days": "ninety"}
    out = _validate_config(raw)
    assert out["excluded_ips"] == []
    assert out["db_retention_days"] == 90


def test_validate_drops_invalid_ip_entries():
    raw = {"trusted_ips": ["192.168.1.1", "not-an-ip", "10.0.0.0/24", "999.1.1.1"]}
    out = _validate_config(raw)
    assert out["trusted_ips"] == ["192.168.1.1", "10.0.0.0/24"]


def test_validate_rejects_bool_for_int_field():
    # bool is a subclass of int in Python, so it must be rejected explicitly.
    raw = {"db_retention_days": True}
    out = _validate_config(raw)
    assert out["db_retention_days"] == 90


def test_validate_rejects_negative_retention_but_keeps_zero():
    assert _validate_config({"db_retention_days": -5})["db_retention_days"] == 90
    assert _validate_config({"db_retention_days": 0})["db_retention_days"] == 0


def test_validate_rejects_non_dict_top_level():
    out = _validate_config(["not", "a", "dict"])  # type: ignore[arg-type]
    assert out == {"excluded_ips": [], "trusted_ips": [], "db_retention_days": 90}


def test_validate_ignores_unknown_keys():
    raw = {"trusted_ips": ["1.1.1.1"], "rogue_key": "x"}
    out = _validate_config(raw)
    assert "rogue_key" not in out
    assert out["trusted_ips"] == ["1.1.1.1"]


# ── load_user_config (file-backed) ──────────────────────────────────

def test_load_returns_defaults_when_file_missing(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(cfg, "CONFIG_FILE", tmp_path / "absent.json")
    out = cfg.load_user_config()
    assert out == {"excluded_ips": [], "trusted_ips": [], "db_retention_days": 90}


def test_load_validates_real_file(tmp_path: Path, monkeypatch):
    p = tmp_path / "config.json"
    p.write_text(json.dumps({
        "excluded_ips": ["1.1.1.1", 42],
        "db_retention_days": "bad",
    }))
    monkeypatch.setattr(cfg, "CONFIG_FILE", p)
    out = cfg.load_user_config()
    assert out["excluded_ips"] == ["1.1.1.1"]
    assert out["db_retention_days"] == 90


def test_load_returns_defaults_on_corrupt_json(tmp_path: Path, monkeypatch):
    p = tmp_path / "config.json"
    p.write_text("{ this is not json")
    monkeypatch.setattr(cfg, "CONFIG_FILE", p)
    out = cfg.load_user_config()
    assert out["excluded_ips"] == []


# ── default lists must not be shared across calls ───────────────────

def test_validate_returns_independent_default_lists():
    a = _validate_config({})
    b = _validate_config({})
    a["excluded_ips"].append("1.2.3.4")
    # Mutating one call's default must not affect another's.
    assert b["excluded_ips"] == []
    assert a["trusted_ips"] is not b["trusted_ips"]


def test_validate_non_dict_returns_independent_default_lists():
    a = _validate_config(["not", "a", "dict"])  # type: ignore[arg-type]
    b = _validate_config(["not", "a", "dict"])  # type: ignore[arg-type]
    a["excluded_ips"].append("x")
    assert b["excluded_ips"] == []


def test_load_returns_independent_default_lists(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(cfg, "CONFIG_FILE", tmp_path / "absent.json")
    a = cfg.load_user_config()
    b = cfg.load_user_config()
    a["trusted_ips"].append("10.0.0.1")
    assert b["trusted_ips"] == []


# ── resolve_data_dirs (checkout vs DROIDNET_HOME vs XDG) ────────────

def test_resolve_data_dirs_prefers_droidnet_home(tmp_path: Path):
    home = tmp_path / "custom-home"
    dirs = cfg.resolve_data_dirs(base_dir=tmp_path, env={"DROIDNET_HOME": str(home)})
    assert dirs == {
        "config_dir": home,
        "data_dir":   home,
        "cache_dir":  home,
        "log_dir":    home / "logs",
    }


def test_resolve_data_dirs_uses_local_checkout_when_writable(tmp_path: Path):
    (tmp_path / "pyproject.toml").write_text("[project]\nname='x'\n", encoding="utf-8")
    dirs = cfg.resolve_data_dirs(base_dir=tmp_path, env={})
    assert dirs == {
        "config_dir": tmp_path,
        "data_dir":   tmp_path,
        "cache_dir":  tmp_path,
        "log_dir":    tmp_path / "logs",
    }


def test_resolve_data_dirs_uses_xdg_for_site_packages_install(tmp_path: Path):
    site_pkgs = tmp_path / "site-packages"
    site_pkgs.mkdir()
    env = {
        "XDG_CONFIG_HOME": str(tmp_path / "xdg-cfg"),
        "XDG_DATA_HOME":   str(tmp_path / "xdg-data"),
        "XDG_CACHE_HOME":  str(tmp_path / "xdg-cache"),
        "XDG_STATE_HOME":  str(tmp_path / "xdg-state"),
    }
    dirs = cfg.resolve_data_dirs(base_dir=site_pkgs, env=env)
    assert dirs == {
        "config_dir": tmp_path / "xdg-cfg" / "droidnet",
        "data_dir":   tmp_path / "xdg-data" / "droidnet",
        "cache_dir":  tmp_path / "xdg-cache" / "droidnet",
        "log_dir":    tmp_path / "xdg-state" / "droidnet" / "logs",
    }


def test_init_db_creates_missing_parent_directories(tmp_path: Path, monkeypatch):
    from droidnet.core import database as dbmod

    nested = tmp_path / "deep" / "xdg" / "sentinel.db"
    monkeypatch.setattr(dbmod, "DB_PATH", nested)
    dbmod.init_db()
    assert nested.exists()
