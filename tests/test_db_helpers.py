"""Unit tests for database helpers (_compute_diff + purge_old_scans + _has_open_ports)."""

import sqlite3
from pathlib import Path

import pytest

from droidnet.core.database import _compute_diff, _has_open_ports


# ── _compute_diff ────────────────────────────────────────────────

def test_diff_no_changes():
    a = {"1.1.1.1": ["80/tcp open http"]}
    new, gone, changes = _compute_diff(a, a)
    assert (new, gone, changes) == ([], [], {})


def test_diff_new_ip():
    curr = {"1.1.1.1": ["80/tcp open http"], "2.2.2.2": ["22/tcp open ssh"]}
    prev = {"1.1.1.1": ["80/tcp open http"]}
    new, gone, changes = _compute_diff(curr, prev)
    assert new == ["2.2.2.2"]
    assert gone == []
    assert changes == {}


def test_diff_gone_ip():
    curr = {"1.1.1.1": ["80/tcp open http"]}
    prev = {"1.1.1.1": ["80/tcp open http"], "9.9.9.9": ["22/tcp open ssh"]}
    new, gone, changes = _compute_diff(curr, prev)
    assert new == []
    assert gone == ["9.9.9.9"]
    assert changes == {}


def test_diff_port_added_and_removed():
    curr = {"1.1.1.1": ["80/tcp open http", "443/tcp open https"]}
    prev = {"1.1.1.1": ["80/tcp open http", "21/tcp open ftp"]}
    new, gone, changes = _compute_diff(curr, prev)
    assert new == [] and gone == []
    assert changes == {"1.1.1.1": {
        "added":   ["443/tcp open https"],
        "removed": ["21/tcp open ftp"],
    }}


def test_diff_host_that_closed_every_port_shows_only_removed_ports():
    # Seen in a real scan: a Cast device's ports closed. "Shield intact" is a
    # host state, not a service, and must not be listed as an added port.
    curr = {"1.1.1.1": ["Shield intact"]}
    prev = {"1.1.1.1": ["8008/tcp open http", "8009/tcp open ajp13"]}
    _, _, changes = _compute_diff(curr, prev)
    assert changes == {"1.1.1.1": {
        "added":   [],
        "removed": ["8008/tcp open http", "8009/tcp open ajp13"],
    }}


def test_diff_host_that_opened_ports_shows_only_added_ports():
    curr = {"1.1.1.1": ["22/tcp open ssh"]}
    prev = {"1.1.1.1": ["Shield intact"]}
    _, _, changes = _compute_diff(curr, prev)
    assert changes == {"1.1.1.1": {"added": ["22/tcp open ssh"], "removed": []}}


def test_diff_marker_only_hosts_have_no_port_changes():
    curr = {"1.1.1.1": ["Shield intact"], "2.2.2.2": []}
    prev = {"1.1.1.1": [], "2.2.2.2": ["Shield intact"]}
    assert _compute_diff(curr, prev) == ([], [], {})


@pytest.mark.parametrize("curr, prev", [
    (["80/tcp open http"], ["Error: timeout"]),     # failed before: no baseline
    (["Error"],            ["80/tcp open http"]),   # failed now: state unknown
    (["Error: host unreachable"], ["Shield intact"]),
])
def test_diff_skips_hosts_whose_scan_failed_on_either_side(curr, prev):
    assert _compute_diff({"1.1.1.1": curr}, {"1.1.1.1": prev}) == ([], [], {})


def test_diff_banner_mentioning_error_is_still_a_port():
    # Only the exact markers are errors; a banner may contain the word.
    curr = {"1.1.1.1": ["80/tcp open http Apache httpd (Error page)"]}
    prev = {"1.1.1.1": ["Shield intact"]}
    _, _, changes = _compute_diff(curr, prev)
    assert changes["1.1.1.1"]["added"] == ["80/tcp open http Apache httpd (Error page)"]


def test_diff_results_are_sorted():
    curr = {"3.3.3.3": [], "1.1.1.1": [], "2.2.2.2": []}
    prev = {}
    new, _, _ = _compute_diff(curr, prev)
    assert new == ["1.1.1.1", "2.2.2.2", "3.3.3.3"]


# ── purge_old_scans (uses temp DB) ───────────────────────────────

def test_purge_deletes_old_scans(tmp_path: Path, monkeypatch):
    """Insert two scans, purge with retention=1 day, expect only the recent one to survive."""
    db = tmp_path / "test.db"
    monkeypatch.setattr("droidnet.core.database.DB_PATH", db)

    # The connection helper reads DB_PATH on every call, so the path set by
    # monkeypatch above applies to everything below.
    from droidnet.core import database as dbmod
    dbmod.init_db()

    conn = sqlite3.connect(db)
    # One old (10 days ago), one fresh (now).
    conn.execute(
        "INSERT INTO scans (network, scan_time, total_devices, created_at) "
        "VALUES ('old', '20260101_000000', 0, datetime('now', '-10 days'))"
    )
    conn.execute(
        "INSERT INTO scans (network, scan_time, total_devices, created_at) "
        "VALUES ('new', '20260420_000000', 0, datetime('now'))"
    )
    conn.commit()
    conn.close()

    deleted = dbmod.purge_old_scans(days=1)
    assert deleted == 1

    conn = sqlite3.connect(db)
    rows = conn.execute("SELECT network FROM scans").fetchall()
    conn.close()
    assert [r[0] for r in rows] == ["new"]


def test_purge_zero_or_negative_is_optout():
    # Non-positive retention is an opt-out: returns 0 without deleting.
    from droidnet.core.database import purge_old_scans
    assert purge_old_scans(0) == 0
    assert purge_old_scans(-5) == 0


def test_cli_purge_initialises_a_fresh_database(tmp_path, monkeypatch, capsys):
    from droidnet.cli.args import _run_db_purge
    from droidnet.core import database
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "fresh.db")
    _run_db_purge(90)
    assert database.count_scans() == 0
    assert "Purged 0 scans" in capsys.readouterr().out


# ── cve_alerts dedup includes network ────────────────────────────

def test_cve_alert_dedup_includes_network(tmp_path: Path, monkeypatch):
    """Same CVE/ip/service under different SSIDs must both register; an exact
    repeat on the same network is deduped."""
    db = tmp_path / "cve.db"
    monkeypatch.setattr("droidnet.core.database.DB_PATH", db)
    from droidnet.core import database as dbmod
    dbmod.init_db()

    common = dict(cve_id="CVE-2024-0001", severity="HIGH", score=7.5,
                  service="http", ip="192.168.1.10", summary="x", impact=None)

    dbmod.save_cve_alert(network="home",   **common)
    dbmod.save_cve_alert(network="office", **common)
    dbmod.save_cve_alert(network="home",   **common)  # exact repeat

    networks = sorted(r["network"] for r in dbmod.get_cve_alerts())
    assert networks == ["home", "office"]   # one row per network, repeat deduped


# ── legacy Spanish → English data migration (init_db) ─────────────

def test_init_db_migrates_legacy_spanish_values(tmp_path: Path, monkeypatch):
    """An older DB holding Spanish risk labels / markers is rewritten to
    English on the next init_db() call."""
    db = tmp_path / "legacy.db"
    monkeypatch.setattr("droidnet.core.database.DB_PATH", db)
    from droidnet.core import database as dbmod
    dbmod.init_db()

    conn = sqlite3.connect(db)
    conn.execute("INSERT INTO scans (id, network, scan_time) VALUES (1, 'n', 't')")
    conn.execute("INSERT INTO hosts (scan_id, ip, risk) VALUES (1, '10.0.0.5', 'CRÍTICO')")
    conn.execute("INSERT INTO hosts (scan_id, ip, risk) VALUES (1, '10.0.0.6', 'MÍNIMO')")
    host_id = conn.execute("SELECT id FROM hosts WHERE ip = '10.0.0.6'").fetchone()[0]
    conn.execute("INSERT INTO ports (host_id, port_entry) VALUES (?, 'Escudo intacto')", (host_id,))
    conn.commit()
    conn.close()

    dbmod.init_db()  # idempotent re-init triggers the migration

    conn = sqlite3.connect(db)
    risks = {r[0] for r in conn.execute("SELECT risk FROM hosts").fetchall()}
    ports = {r[0] for r in conn.execute("SELECT port_entry FROM ports").fetchall()}
    conn.close()
    assert risks == {"CRITICAL", "MINIMAL"}
    assert ports == {"Shield intact"}


# ── cve_alerts UNIQUE key schema migration (init_db) ──────────────

def test_init_db_migrates_cve_alerts_unique_key(tmp_path: Path, monkeypatch):
    """An older cve_alerts keyed on (cve_id, ip, service) is rebuilt to include
    `network`, preserving existing rows."""
    db = tmp_path / "legacy_cve.db"
    monkeypatch.setattr("droidnet.core.database.DB_PATH", db)
    from droidnet.core import database as dbmod
    dbmod.init_db()

    # Recreate cve_alerts with the pre-network UNIQUE key and seed one row.
    conn = sqlite3.connect(db)
    conn.executescript("""
        DROP TABLE cve_alerts;
        CREATE TABLE cve_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cve_id TEXT NOT NULL, severity TEXT NOT NULL DEFAULT 'UNKNOWN',
            score REAL, service TEXT NOT NULL, ip TEXT NOT NULL,
            summary TEXT NOT NULL, impact TEXT, network TEXT NOT NULL,
            scan_id INTEGER, created_at TEXT NOT NULL DEFAULT (datetime('now')),
            UNIQUE(cve_id, ip, service)
        );
        INSERT INTO cve_alerts (cve_id, severity, score, service, ip, summary, impact, network)
            VALUES ('CVE-2024-1', 'HIGH', 7.5, 'http', '10.0.0.9', 's', NULL, 'home');
    """)
    conn.commit()
    conn.close()

    dbmod.init_db()  # triggers the cve_alerts rebuild

    # The seeded row survives the rebuild.
    rows = dbmod.get_cve_alerts()
    assert any(r["cve_id"] == "CVE-2024-1" and r["network"] == "home" for r in rows)

    # With `network` in the key, the same CVE/ip/service can be stored again
    # for a second network.
    new_id = dbmod.save_cve_alert(cve_id="CVE-2024-1", severity="HIGH", score=7.5,
                                  service="http", ip="10.0.0.9", summary="s",
                                  impact=None, network="office")
    assert new_id is not None

    conn = sqlite3.connect(db)
    sql = conn.execute(
        "SELECT sql FROM sqlite_master WHERE name = 'cve_alerts'").fetchone()[0]
    conn.close()
    assert "service, network)" in sql


# ── _has_open_ports ──────────────────────────────────────────────

def test_has_open_ports_real_tcp():
    assert _has_open_ports(["80/tcp open http"]) is True


def test_has_open_ports_multiple_real():
    assert _has_open_ports(["22/tcp open ssh", "443/tcp open https"]) is True


def test_has_open_ports_real_udp():
    # The regex covers udp too; if the scanner ever emits udp lines
    # we want them recognised as services.
    assert _has_open_ports(["53/udp open domain"]) is True


def test_has_open_ports_closed_marker():
    assert _has_open_ports(["Shield intact"]) is False


def test_has_open_ports_error_marker():
    assert _has_open_ports(["Error"]) is False


def test_has_open_ports_error_with_message():
    assert _has_open_ports(["Error: timeout"]) is False


def test_has_open_ports_empty_list():
    assert _has_open_ports([]) is False


def test_has_open_ports_empty_string_entry():
    # Defensive: a stray empty string should not match nor crash.
    assert _has_open_ports([""]) is False


def test_has_open_ports_mixed_real_and_error_real_wins():
    # If even one entry is a real port line, the host has services.
    assert _has_open_ports(["Error: partial", "8080/tcp open http"]) is True


def test_has_open_ports_banner_containing_word_error_still_real():
    # A real port whose banner happens to say "Error" — must count as a service.
    assert _has_open_ports(["80/tcp open http Some Error Page"]) is True


def test_has_open_ports_rejects_filtered_state():
    # Only "open" qualifies — "filtered" or "closed" do not.
    assert _has_open_ports(["80/tcp filtered http"]) is False
    assert _has_open_ports(["80/tcp closed http"]) is False


# ── get_latest_scan_with_services (integration) ──────────────────

def test_get_latest_skips_error_only_scans(tmp_path: Path, monkeypatch):
    """A scan whose only host has ['Error'] must not be returned."""
    db = tmp_path / "test.db"
    monkeypatch.setattr("droidnet.core.database.DB_PATH", db)

    from droidnet.core import database as dbmod
    dbmod.init_db()

    # Scan A: only errors → skip.
    dbmod.save_scan("net-A", "20260101_000000", {"10.0.0.1": ["Error"]})
    # Scan B: only closed → skip.
    dbmod.save_scan("net-B", "20260101_000100", {"10.0.0.2": ["Shield intact"]})
    # Scan C: real services → return.
    dbmod.save_scan("net-C", "20260101_000200",
                    {"10.0.0.3": ["22/tcp open ssh OpenSSH"]})

    result = dbmod.get_latest_scan_with_services()
    assert result is not None
    assert result["network"] == "net-C"
    assert result["targets"]["10.0.0.3"] == ["22/tcp open ssh OpenSSH"]


def test_get_latest_returns_none_when_all_scans_marker_only(tmp_path: Path, monkeypatch):
    db = tmp_path / "test.db"
    monkeypatch.setattr("droidnet.core.database.DB_PATH", db)

    from droidnet.core import database as dbmod
    dbmod.init_db()

    dbmod.save_scan("net-A", "20260101_000000", {"10.0.0.1": ["Error: timeout"]})
    dbmod.save_scan("net-B", "20260101_000100", {"10.0.0.2": ["Shield intact"]})

    assert dbmod.get_latest_scan_with_services() is None


# ── host metadata persistence & migration ─────────────────────────

def test_save_scan_persists_and_loads_host_metadata(tmp_path: Path, monkeypatch):
    db = tmp_path / "meta.db"
    monkeypatch.setattr("droidnet.core.database.DB_PATH", db)
    from droidnet.core import database as dbmod
    dbmod.init_db()

    targets = {
        "10.0.0.10": ["80/tcp open http"],
        "10.0.0.11": ["Shield intact"],
    }
    metadata = {
        "10.0.0.10": {
            "hostname": "living-tv",
            "mac": "02:11:22:33:44:55",
            "vendor": None,
            "model": "Google Nest Mini",
            "os": "Android 14",
        },
        "10.0.0.11": {"hostname": None, "mac": None, "vendor": None},
    }
    scan_id = dbmod.save_scan("home", "20261129_120000", targets, metadata)

    expected_meta = {
        "10.0.0.10": {
            "hostname": "living-tv",
            "mac": "02:11:22:33:44:55",
            "model": "Google Nest Mini",
            "os": "Android 14",
        },
    }
    assert dbmod.get_all_scans()[0]["metadata"] == expected_meta
    assert dbmod.get_all_scans_with_diffs()[0]["metadata"] == expected_meta
    assert dbmod.get_scan_diff(scan_id)["metadata"] == expected_meta


def test_init_db_migrates_legacy_hosts_table_without_metadata_columns(tmp_path: Path, monkeypatch):
    db = tmp_path / "legacy_hosts.db"
    monkeypatch.setattr("droidnet.core.database.DB_PATH", db)
    from droidnet.core import database as dbmod
    dbmod.init_db()

    conn = sqlite3.connect(db)
    conn.executescript("""
        PRAGMA foreign_keys = OFF;
        DROP TABLE ports;
        DROP TABLE hosts;
        CREATE TABLE hosts (
            id      INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
            ip      TEXT    NOT NULL,
            risk    TEXT    NOT NULL DEFAULT 'MINIMAL',
            UNIQUE(scan_id, ip)
        );
        CREATE TABLE ports (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            host_id    INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
            port_entry TEXT    NOT NULL
        );
        INSERT INTO scans (id, network, scan_time, total_devices) VALUES (1, 'old', '20260101_000000', 1);
        INSERT INTO hosts (id, scan_id, ip, risk) VALUES (1, 1, '10.0.0.5', 'MINIMAL');
        INSERT INTO ports (host_id, port_entry) VALUES (1, 'Shield intact');
    """)
    conn.commit()
    conn.close()

    dbmod.init_db()
    scans = dbmod.get_all_scans_with_diffs()
    assert scans[0]["targets"] == {"10.0.0.5": ["Shield intact"]}
    assert scans[0]["metadata"] == {}

    new_id = dbmod.save_scan(
        "old",
        "20261129_130000",
        {"10.0.0.5": ["Shield intact"]},
        {"10.0.0.5": {"hostname": "phone", "os": "Android 15"}},
    )
    assert dbmod.get_scan_diff(new_id)["metadata"] == {
        "10.0.0.5": {"hostname": "phone", "os": "Android 15"},
    }


def test_get_latest_scan_with_services_looks_past_ten_empty_scans(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "deep_history.db"
    monkeypatch.setattr("droidnet.core.database.DB_PATH", db_file)
    from droidnet.core import database as dbmod
    dbmod.init_db()

    dbmod.save_scan("net-old", "20260101_000000", {"10.0.0.1": ["22/tcp open ssh OpenSSH 9.0"]})
    for i in range(15):
        dbmod.save_scan("net-empty", f"20260102_0000{i:02d}", {"10.0.0.2": ["Shield intact"]})

    found = dbmod.get_latest_scan_with_services()
    assert found is not None
    assert found["network"] == "net-old"


def test_refresh_scan_host_risks_ignores_unconfirmed_candidate_cves(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "risk_cand.db"
    monkeypatch.setattr("droidnet.core.database.DB_PATH", db_file)
    from droidnet.core import database as dbmod
    dbmod.init_db()

    scan_id = dbmod.save_scan("lab", "20261130_120000", {"10.0.0.5": ["22/tcp open ssh OpenSSH 9.6"]})
    dbmod.save_cve_alert(
        cve_id="CVE-2026-1111", severity="CRITICAL", score=9.8,
        service="OpenSSH 9.6", ip="10.0.0.5", summary="x", impact="Candidate match: ...",
        network="lab", scan_id=scan_id, match_type="candidate",
    )
    dbmod.refresh_scan_host_risks(scan_id)
    assert dbmod.get_scan_diff(scan_id)["risks"]["10.0.0.5"] == "LOW"

    dbmod.save_cve_alert(
        cve_id="CVE-2026-2222", severity="CRITICAL", score=9.8,
        service="OpenSSH 9.6", ip="10.0.0.5", summary="x", impact="Affected service: ...",
        network="lab", scan_id=scan_id, match_type="cpe",
    )
    dbmod.refresh_scan_host_risks(scan_id)
    assert dbmod.get_scan_diff(scan_id)["risks"]["10.0.0.5"] == "CRITICAL"


def test_refresh_scan_host_risks_ignores_stale_alerts_after_patch_or_close(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "risk_stale.db"
    monkeypatch.setattr("droidnet.core.database.DB_PATH", db_file)
    from droidnet.core import database as dbmod
    dbmod.init_db()

    # Day 1: vulnerable lighttpd 1.4.55 on .5 and OpenSSH 8.2 on .6
    scan1 = dbmod.save_scan(
        "lab", "20261130_100000",
        {
            "10.0.0.5": ["80/tcp open http lighttpd 1.4.55"],
            "10.0.0.6": ["22/tcp open ssh OpenSSH 8.2p1"],
        },
    )
    dbmod.save_cve_alert(
        cve_id="CVE-2024-9999", severity="CRITICAL", score=9.8,
        service="lighttpd 1.4.55", ip="10.0.0.5", summary="x",
        impact="CISA KEV", network="lab", scan_id=scan1, match_type="cpe",
    )
    dbmod.save_exploit_alert(
        edb_id="EDB-50000", title="OpenSSH 8.2p1 PoC", path="https://www.exploit-db.com/exploits/50000",
        date_published="2024-01-01", service="OpenSSH 8.2p1", ip="10.0.0.6",
        network="lab", scan_id=scan1,
    )
    dbmod.refresh_scan_host_risks(scan1)
    assert dbmod.get_scan_diff(scan1)["risks"] == {"10.0.0.5": "CRITICAL", "10.0.0.6": "CRITICAL"}

    # Day 2: .5 patched to 1.4.76; .6 closed / DHCP reassigned to phone ("Shield intact").
    scan2 = dbmod.save_scan(
        "lab", "20261201_100000",
        {
            "10.0.0.5": ["80/tcp open http lighttpd 1.4.76"],
            "10.0.0.6": ["Shield intact"],
        },
    )
    dbmod.refresh_scan_host_risks(scan2)
    assert dbmod.get_scan_diff(scan2)["risks"] == {"10.0.0.5": "MEDIUM", "10.0.0.6": "MINIMAL"}


def test_init_db_drops_duplicate_hosts_index_and_adds_wifi_ssid_index(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "idx.db"
    monkeypatch.setattr("droidnet.core.database.DB_PATH", db_file)
    from droidnet.core import database as dbmod
    dbmod.init_db()

    conn = sqlite3.connect(db_file)
    names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index'")}
    conn.close()
    assert "idx_hosts_scan_ip" not in names
    assert "idx_wifi_ssid_id" in names


def test_conn_sets_busy_timeout_foreign_keys_and_normal_sync(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "pragmas.db"
    monkeypatch.setattr("droidnet.core.database.DB_PATH", db_file)
    from droidnet.core import database as dbmod

    dbmod.init_db()
    with dbmod._conn() as c:
        assert c.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert c.execute("PRAGMA busy_timeout").fetchone()[0] >= 15000
        assert c.execute("PRAGMA synchronous").fetchone()[0] == 1  # NORMAL
