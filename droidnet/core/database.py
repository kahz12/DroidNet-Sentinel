"""
SQLite persistence layer for DroidNet Sentinel.

Schema:
    scans  → one row per scan cycle  (network + timestamp)
    hosts  → one row per discovered IP per scan
    ports  → one row per open port per host

Public API:
    init_db()                   → create tables if absent (idempotent)
    save_scan(...)              → persist a complete scan result
    classify_risk(ports)        → plain-text risk label
    get_all_scans()             → all scans + targets, newest first
    get_all_scans_with_diffs()  → same, plus diff vs previous scan
    get_scan_diff(scan_id)      → single scan + diff data
"""

import json
from pathlib import Path
import sqlite3
import sys
from contextlib import contextmanager
from contextvars import ContextVar

from droidnet.config import DB_PATH
from droidnet.core.logger import get_logger
# classify_risk labels every stored host; callers may also import it from here.
from droidnet.core.risk import classify_risk, elevate_risk, is_port_line, is_scan_error

log = get_logger(__name__)


def _has_open_ports(ports: list[str]) -> bool:
    """True iff *ports* contains at least one real open-port line.

    Markers ("Shield intact", "Error: timeout") are not services; see
    core.risk.is_port_line for how the two are told apart.
    """
    return any(is_port_line(entry) for entry in ports)


# ══════════════════════════════════════════════════════════════════
#  Connection helper
# ══════════════════════════════════════════════════════════════════

@contextmanager
def _conn():
    """Yield a connected, row-factory-enabled SQLite connection."""
    conn = sqlite3.connect(DB_PATH, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 15000")
    conn.execute("PRAGMA synchronous = NORMAL")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


# Holds the active (context_manager, Connection) pair when inside
# batch_transaction(). Opening the connection lazily on the first _shared_conn()
# call means a batch with no writes — or one whose write helper is stubbed in
# unit tests — never touches SQLite on disk.
_batch_holder: ContextVar[list | None] = ContextVar("_batch_holder", default=None)


@contextmanager
def _shared_conn():
    """Reuse the active batch connection when inside batch_transaction(),
    otherwise open a standalone one-shot _conn() transaction."""
    holder = _batch_holder.get()
    if holder is None:
        with _conn() as c:
            yield c
        return
    if holder[0] is None:
        cm = _conn()
        holder[0] = (cm, cm.__enter__())
    yield holder[0][1]


@contextmanager
def batch_transaction():
    """Group multiple database writes into a single SQLite transaction.

    Nested batch_transaction() blocks share the outermost transaction, and
    the underlying connection is committed (or rolled back on exception) once
    when the outermost block exits.
    """
    if _batch_holder.get() is not None:
        yield
        return
    holder = [None]
    token = _batch_holder.set(holder)
    try:
        yield
    except BaseException:
        if holder[0] is not None:
            cm, _ = holder[0]
            cm.__exit__(*sys.exc_info())
            holder[0] = None
        raise
    else:
        if holder[0] is not None:
            cm, _ = holder[0]
            cm.__exit__(None, None, None)
            holder[0] = None
    finally:
        _batch_holder.reset(token)


# ══════════════════════════════════════════════════════════════════
#  Schema
# ══════════════════════════════════════════════════════════════════

def init_db() -> None:
    """Create all tables if they do not exist. Safe to call repeatedly."""
    db_target = str(DB_PATH)
    if db_target != ":memory:" and not db_target.startswith("file:"):
        Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    with _conn() as c:
        # WAL lets the dashboard read while the daemon writes, without blocking.
        # The mode persists in the database file, so setting it once is enough.
        c.execute("PRAGMA journal_mode=WAL")
        c.executescript("""
            CREATE TABLE IF NOT EXISTS scans (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                network       TEXT    NOT NULL,
                scan_time     TEXT    NOT NULL,
                total_devices INTEGER NOT NULL DEFAULT 0,
                created_at    TEXT    NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS hosts (
                id       INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id  INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                ip       TEXT    NOT NULL,
                risk     TEXT    NOT NULL DEFAULT 'MINIMAL',
                hostname TEXT,
                mac      TEXT,
                vendor   TEXT,
                model    TEXT,
                os       TEXT,
                UNIQUE(scan_id, ip)
            );

            CREATE TABLE IF NOT EXISTS ports (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                host_id    INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
                port_entry TEXT    NOT NULL
            );

            CREATE TABLE IF NOT EXISTS cve_alerts (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                cve_id      TEXT    NOT NULL,
                severity    TEXT    NOT NULL DEFAULT 'UNKNOWN',
                score       REAL,
                service     TEXT    NOT NULL,
                ip          TEXT    NOT NULL,
                summary     TEXT    NOT NULL,
                impact      TEXT,
                network     TEXT    NOT NULL,
                scan_id     INTEGER REFERENCES scans(id) ON DELETE SET NULL,
                created_at  TEXT    NOT NULL DEFAULT (datetime('now')),
                match_type   TEXT,  -- 'cpe' (version-confirmed) or 'candidate'
                notified_key TEXT,  -- "SEVERITY|match_type" last announced; NULL = pending
                UNIQUE(cve_id, ip, service, network)
            );

            -- Audit journal for the ARP-cut guardian: one row per cut,
            -- restore, refusal and guardian start/stop. A security trail,
            -- kept independent of the scan history so purging old scans
            -- never erases it.
            CREATE TABLE IF NOT EXISTS guard_events (
                id      INTEGER PRIMARY KEY AUTOINCREMENT,
                ts      TEXT    NOT NULL DEFAULT (datetime('now')),
                action  TEXT    NOT NULL,
                ip      TEXT,
                network TEXT,
                reason  TEXT
            );

            CREATE TABLE IF NOT EXISTS exploit_alerts (
                id             INTEGER PRIMARY KEY AUTOINCREMENT,
                edb_id         TEXT    NOT NULL,
                title          TEXT    NOT NULL,
                path           TEXT    NOT NULL,
                date_published TEXT,
                service        TEXT    NOT NULL,
                ip             TEXT    NOT NULL,
                network        TEXT    NOT NULL,
                source         TEXT    NOT NULL DEFAULT 'exploitdb',
                scan_id        INTEGER REFERENCES scans(id) ON DELETE SET NULL,
                created_at     TEXT    NOT NULL DEFAULT (datetime('now')),
                UNIQUE(edb_id, ip, service, network)
            );

            CREATE TABLE IF NOT EXISTS wifi_audits (
                id                INTEGER PRIMARY KEY AUTOINCREMENT,
                audit_batch       TEXT    NOT NULL,
                ssid              TEXT    NOT NULL,
                bssid             TEXT    NOT NULL,
                channel           INTEGER,
                signal            REAL,
                security          TEXT    NOT NULL,
                ciphers           TEXT,
                pmf               TEXT    NOT NULL,
                wps               TEXT    NOT NULL,
                associated        INTEGER NOT NULL DEFAULT 0,
                deauth_vulnerable INTEGER NOT NULL DEFAULT 1,
                risk              TEXT    NOT NULL DEFAULT 'LOW',
                issues_json       TEXT    NOT NULL DEFAULT '[]',
                created_at        TEXT    NOT NULL DEFAULT (datetime('now'))
            );

            -- Drop obsolete or redundant indexes from earlier schemas:
            --  * idx_guard_ts: get_guard_events orders by id DESC (rowid B-tree).
            --  * idx_hosts_scan_ip: duplicates the UNIQUE(scan_id, ip) autoindex.
            DROP INDEX IF EXISTS idx_guard_ts;
            DROP INDEX IF EXISTS idx_hosts_scan_ip;

            -- Indexes for frequent dashboard and audit queries.
            CREATE INDEX IF NOT EXISTS idx_scans_network_id
                ON scans(network, id DESC);
            CREATE INDEX IF NOT EXISTS idx_ports_host
                ON ports(host_id);
            CREATE INDEX IF NOT EXISTS idx_cve_network_created
                ON cve_alerts(network, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_exploit_network_ip
                ON exploit_alerts(network, ip);
            CREATE INDEX IF NOT EXISTS idx_wifi_batch_ssid
                ON wifi_audits(audit_batch, ssid);
            CREATE INDEX IF NOT EXISTS idx_wifi_ssid_id
                ON wifi_audits(ssid, id DESC);
        """)

        # One-time data migration: rename legacy Spanish risk labels and the
        # closed-host marker to their English equivalents. Probe read-only first
        # so clean databases skip write locks and multi-pass updates on startup.
        if c.execute(
            "SELECT 1 FROM hosts WHERE risk IN ('MÍNIMO', 'BAJO', 'MEDIO', 'CRÍTICO') LIMIT 1"
        ).fetchone():
            c.execute("""
                UPDATE hosts SET risk = CASE risk
                    WHEN 'MÍNIMO'  THEN 'MINIMAL'
                    WHEN 'BAJO'    THEN 'LOW'
                    WHEN 'MEDIO'   THEN 'MEDIUM'
                    WHEN 'CRÍTICO' THEN 'CRITICAL'
                    ELSE risk
                END
                WHERE risk IN ('MÍNIMO', 'BAJO', 'MEDIO', 'CRÍTICO')
            """)
        if c.execute(
            "SELECT 1 FROM ports WHERE port_entry = 'Escudo intacto' LIMIT 1"
        ).fetchone():
            c.execute("UPDATE ports SET port_entry = 'Shield intact' "
                      "WHERE port_entry = 'Escudo intacto'")

        # Schema migration: an older cve_alerts table keyed on
        # UNIQUE(cve_id, ip, service) is rebuilt to include `network`, so the
        # same CVE/ip/service registers separately per network. CREATE TABLE
        # IF NOT EXISTS never alters an existing table, so this is explicit.
        existing = c.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'cve_alerts'"
        ).fetchone()
        if existing and existing["sql"] and "service, network)" not in existing["sql"]:
            c.execute("""
                CREATE TABLE cve_alerts_migrated (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    cve_id      TEXT    NOT NULL,
                    severity    TEXT    NOT NULL DEFAULT 'UNKNOWN',
                    score       REAL,
                    service     TEXT    NOT NULL,
                    ip          TEXT    NOT NULL,
                    summary     TEXT    NOT NULL,
                    impact      TEXT,
                    network     TEXT    NOT NULL,
                    scan_id     INTEGER REFERENCES scans(id) ON DELETE SET NULL,
                    created_at  TEXT    NOT NULL DEFAULT (datetime('now')),
                    UNIQUE(cve_id, ip, service, network)
                )
            """)
            c.execute("""
                INSERT INTO cve_alerts_migrated
                    (id, cve_id, severity, score, service, ip, summary,
                     impact, network, scan_id, created_at)
                SELECT id, cve_id, severity, score, service, ip, summary,
                       impact, network, scan_id, created_at
                FROM cve_alerts
            """)
            c.execute("DROP TABLE cve_alerts")
            c.execute("ALTER TABLE cve_alerts_migrated RENAME TO cve_alerts")
            c.execute("CREATE INDEX IF NOT EXISTS idx_cve_network_created "
                      "ON cve_alerts(network, created_at DESC)")

        # Schema migration: notification state for CVE alerts. Rows that
        # predate these columns are backfilled as already announced (not
        # pending), so adding the columns to a populated database does not
        # re-notify its whole history. Each backfill runs only with its ADD.
        columns = {r["name"] for r in c.execute("PRAGMA table_info(cve_alerts)")}
        if "match_type" not in columns:
            c.execute("ALTER TABLE cve_alerts ADD COLUMN match_type TEXT")
            c.execute("UPDATE cve_alerts SET match_type = CASE "
                      "WHEN impact LIKE 'Candidate match:%' THEN 'candidate' ELSE 'cpe' END")
        if "notified_key" not in columns:
            c.execute("ALTER TABLE cve_alerts ADD COLUMN notified_key TEXT")
            c.execute(f"UPDATE cve_alerts SET notified_key = {_NOTIFIED_KEY_SQL}")

        # Schema migration: device identity columns on hosts (hostname, MAC,
        # vendor, model and passive DHCP OS hint). Nullable so older scans keep
        # reading cleanly without backfill.
        host_columns = {r["name"] for r in c.execute("PRAGMA table_info(hosts)")}
        for col in _HOST_META_COLS:
            if col not in host_columns:
                c.execute(f"ALTER TABLE hosts ADD COLUMN {col} TEXT")


# ══════════════════════════════════════════════════════════════════
#  Internal helpers
# ══════════════════════════════════════════════════════════════════

_HOST_META_COLS = ("hostname", "mac", "vendor", "model", "os")


def _hosts_for_scan(c: sqlite3.Connection, scan_id: int) -> dict[str, list[str]]:
    """Return {ip: [port_entries]} for a given scan_id (reuses open connection)."""
    return _hosts_data_for_scans(c, [scan_id])[0][scan_id]


def _hosts_data_for_scans(
    c: sqlite3.Connection, scan_ids
) -> tuple[
    dict[int, dict[str, list[str]]],
    dict[int, dict[str, str]],
    dict[int, dict[str, dict[str, str]]],
]:
    """Batch-load targets, stored risk labels and device metadata in bounded chunks."""
    ids = list(dict.fromkeys(scan_ids))
    targets:  dict[int, dict[str, list[str]]]      = {scan_id: {} for scan_id in ids}
    risks:    dict[int, dict[str, str]]            = {scan_id: {} for scan_id in ids}
    metadata: dict[int, dict[str, dict[str, str]]] = {scan_id: {} for scan_id in ids}
    for start in range(0, len(ids), 400):
        chunk = ids[start:start + 400]
        placeholders = ",".join("?" for _ in chunk)
        rows = c.execute(f"""
            SELECT h.scan_id, h.ip, h.risk,
                   h.hostname, h.mac, h.vendor, h.model, h.os,
                   p.port_entry
            FROM hosts h LEFT JOIN ports p ON p.host_id = h.id
            WHERE h.scan_id IN ({placeholders}) ORDER BY h.id, p.id
        """, chunk)
        for row in rows:
            scan_id = row["scan_id"]
            ip      = row["ip"]
            ports   = targets[scan_id].setdefault(ip, [])
            if ip not in risks[scan_id]:
                risks[scan_id][ip] = row["risk"]
                meta = {col: row[col] for col in _HOST_META_COLS if row[col]}
                if meta:
                    metadata[scan_id][ip] = meta
            if row["port_entry"] is not None:
                ports.append(row["port_entry"])
    return targets, risks, metadata


def _compute_diff(
    curr_targets: dict[str, list[str]],
    prev_targets: dict[str, list[str]],
) -> tuple[list[str], list[str], dict[str, dict]]:
    """
    Compare two target dicts and return (new_ips, gone_ips, port_changes).

    port_changes: {ip: {"added": [...], "removed": [...]}}, open-port lines
    only. Markers are host states, not services: a host that closed every
    port shows its ports as removed, never "Shield intact" as added. A host
    whose scan failed in either snapshot has no reliable baseline, so it gets
    no port changes at all; its UNKNOWN risk already says it was not assessed.
    """
    curr_ips = set(curr_targets)
    prev_ips = set(prev_targets)

    new_ips  = sorted(curr_ips - prev_ips)
    gone_ips = sorted(prev_ips - curr_ips)

    port_changes: dict[str, dict] = {}
    for ip in curr_ips & prev_ips:
        curr, prev = curr_targets[ip], prev_targets[ip]
        if any(is_scan_error(entry) for entry in (*curr, *prev)):
            continue
        curr_ports = {entry for entry in curr if is_port_line(entry)}
        prev_ports = {entry for entry in prev if is_port_line(entry)}
        added   = sorted(curr_ports - prev_ports)
        removed = sorted(prev_ports - curr_ports)
        if added or removed:
            port_changes[ip] = {"added": added, "removed": removed}

    return new_ips, gone_ips, port_changes


# ══════════════════════════════════════════════════════════════════
#  Write
# ══════════════════════════════════════════════════════════════════

def save_scan(
    network: str,
    scan_time: str,
    targets: dict,
    metadata: dict[str, dict] | None = None,
) -> int:
    """
    Persist a complete scan result to the database.

    Args:
        network   : SSID name.
        scan_time : Timestamp string (YYYYmmdd_HHMMSS).
        targets   : {ip: [port_entry, ...]} dict from deep_scan().
        metadata  : Optional {ip: {hostname, mac, vendor, model, os}} from
                    discovery, device identification and DHCP fingerprinting.

    Returns:
        The auto-generated scan ID.
    """
    metadata = metadata or {}
    with _conn() as c:
        cur = c.execute(
            "INSERT INTO scans (network, scan_time, total_devices) VALUES (?, ?, ?)",
            (network, scan_time, len(targets)),
        )
        scan_id = cur.lastrowid

        for ip, ports in targets.items():
            meta = metadata.get(ip) or {}
            cur = c.execute(
                "INSERT OR IGNORE INTO hosts "
                "(scan_id, ip, risk, hostname, mac, vendor, model, os) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    scan_id,
                    ip,
                    classify_risk(ports),
                    *(meta.get(col) or None for col in _HOST_META_COLS),
                ),
            )
            host_id = cur.lastrowid
            if host_id:
                c.executemany(
                    "INSERT INTO ports (host_id, port_entry) VALUES (?, ?)",
                    [(host_id, p) for p in ports],
                )

    return scan_id


# ══════════════════════════════════════════════════════════════════
#  Read
# ══════════════════════════════════════════════════════════════════

def get_all_scans(limit: int | None = None, offset: int = 0) -> list[dict]:
    """Return scans with targets and device metadata, newest first; optionally paginate."""
    with _conn() as c:
        c.execute("BEGIN")
        scans = c.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ? OFFSET ?",
                          (-1 if limit is None else int(limit), max(0, int(offset)))).fetchall()
        targets, _, metadata = _hosts_data_for_scans(c, [scan["id"] for scan in scans])
        result = []
        for scan in scans:
            d = dict(scan)
            d["targets"]  = targets[d["id"]]
            d["metadata"] = metadata[d["id"]]
            result.append(d)
    return result


def count_scans() -> int:
    """Total number of scans stored. Useful for pagination in the dashboard."""
    with _conn() as c:
        row = c.execute("SELECT COUNT(*) AS n FROM scans").fetchone()
    return int(row["n"]) if row else 0


def get_all_scans_with_diffs(
    limit: int | None = None,
    offset: int = 0,
) -> list[dict]:
    """
    Return scans (newest first) with targets and diff vs the previous
    scan on the same network.

    Args:
        limit  : maximum number of scans to return; None returns every scan.
        offset : number of scans to skip (pagination).

    Extra keys per scan:
        new_ips      : IPs not present in the previous scan
        gone_ips     : IPs that disappeared since the previous scan
        port_changes : {ip: {"added": [...], "removed": [...]}}
        risks        : {ip: plain-text risk label}
        metadata     : {ip: {hostname, mac, vendor, model, os}} (populated keys only)
    """
    with _conn() as c:
        c.execute("BEGIN")
        scans = c.execute("""
            SELECT s.*, (SELECT p.id FROM scans p
                         WHERE p.network = s.network AND p.id < s.id
                         ORDER BY p.id DESC LIMIT 1) AS previous_id
            FROM scans s ORDER BY s.id DESC LIMIT ? OFFSET ?
        """, (-1 if limit is None else int(limit), max(0, int(offset)))).fetchall()
        ids = {row["id"] for row in scans} | {row["previous_id"] for row in scans if row["previous_id"] is not None}
        targets, risks, metadata = _hosts_data_for_scans(c, ids)
        result = []

        for scan in scans:
            d = dict(scan)
            d["targets"]  = targets[d["id"]]
            d["risks"]    = risks[d["id"]]
            d["metadata"] = metadata[d["id"]]

            prev_id = d.pop("previous_id")
            if prev_id is not None:
                prev_targets = targets[prev_id]
                d["new_ips"], d["gone_ips"], d["port_changes"] = _compute_diff(
                    d["targets"], prev_targets
                )
            else:
                d["new_ips"]      = []
                d["gone_ips"]     = []
                d["port_changes"] = {}

            result.append(d)

    return result


def get_scan_diff(scan_id: int) -> dict:
    """
    Return a single scan dict with diff data vs the previous scan on the same network.

    Returns {} if scan_id does not exist.
    """
    with _conn() as c:
        c.execute("BEGIN")
        row = c.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if not row:
            return {}

        d = dict(row)
        prev = c.execute("""
            SELECT id FROM scans
            WHERE network = ? AND id < ?
            ORDER BY id DESC LIMIT 1
        """, (d["network"], scan_id)).fetchone()

        ids = [scan_id, prev["id"]] if prev else [scan_id]
        targets, risks, metadata = _hosts_data_for_scans(c, ids)
        d["targets"]      = targets[scan_id]
        d["risks"]        = risks[scan_id]
        d["metadata"]     = metadata[scan_id]
        d["has_previous"] = prev is not None

        if prev:
            prev_targets = targets[prev["id"]]
            d["new_ips"], d["gone_ips"], d["port_changes"] = _compute_diff(
                d["targets"], prev_targets
            )
        else:
            d["new_ips"]      = []
            d["gone_ips"]     = []
            d["port_changes"] = {}

    return d


# ══════════════════════════════════════════════════════════════════
#  CVE alerts
# ══════════════════════════════════════════════════════════════════

# What an announcement covered: "SEVERITY|match_type" (see _needs_notification).
_NOTIFIED_KEY_SQL = "severity || '|' || COALESCE(match_type, 'cpe')"
_ALERT_KEY_WHERE  = "cve_id = ? AND ip = ? AND service = ? AND network = ?"


def _needs_notification(notified_key: str | None, severity: str, match_type: str) -> bool:
    """New alerts, severity changes and candidate→CPE confirmations are announced.

    A score tweak within the same severity is not, and neither is a CPE match
    later found only by keyword (the CVE was already confirmed once).
    """
    if not notified_key:
        return True
    old_severity, _, old_type = notified_key.partition("|")
    return old_severity != severity or (old_type == "candidate" and match_type == "cpe")


def save_cve_alert(
    cve_id: str,
    severity: str,
    score: float | None,
    service: str,
    ip: str,
    summary: str,
    impact: str | None,
    network: str,
    scan_id: int | None = None,
    match_type: str = "cpe",
) -> bool:
    """
    Insert or refresh the alert keyed on (cve_id, ip, service, network).

    A re-detected alert takes the latest severity, score, texts, match type
    and scan, so a CVE first stored as UNKNOWN is updated once NVD scores it.

    Returns True when the alert should be announced: it was never announced,
    its severity changed, or a candidate match is now CPE-confirmed. Call
    mark_cve_alerts_notified() once the announcement has been delivered.
    """
    key = (cve_id, ip, service, network)
    with _shared_conn() as c:
        c.execute(
            """INSERT INTO cve_alerts
               (cve_id, severity, score, service, ip, summary, impact, network,
                scan_id, match_type)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(cve_id, ip, service, network) DO UPDATE SET
                   severity   = excluded.severity,
                   score      = excluded.score,
                   summary    = excluded.summary,
                   impact     = excluded.impact,
                   scan_id    = excluded.scan_id,
                   match_type = excluded.match_type""",
            (cve_id, severity, score, service, ip, summary, impact, network,
             scan_id, match_type),
        )
        row = c.execute(
            f"SELECT notified_key FROM cve_alerts WHERE {_ALERT_KEY_WHERE}", key,
        ).fetchone()
    return _needs_notification(row["notified_key"] if row else None, severity, match_type)


def mark_cve_alerts_notified(keys) -> None:
    """Record that the (cve_id, ip, service, network) alerts were announced
    with their current severity and match type."""
    with _conn() as c:
        c.executemany(
            f"UPDATE cve_alerts SET notified_key = {_NOTIFIED_KEY_SQL} WHERE {_ALERT_KEY_WHERE}",
            list(keys),
        )


def get_cve_alerts(network: str | None = None, limit: int = 50) -> list[dict]:
    """Return recent CVE alerts, optionally filtered by network."""
    with _conn() as c:
        if network:
            rows = c.execute(
                "SELECT * FROM cve_alerts WHERE network = ? ORDER BY created_at DESC LIMIT ?",
                (network, limit),
            ).fetchall()
        else:
            rows = c.execute(
                "SELECT * FROM cve_alerts ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
    return [dict(r) for r in rows]


# Severity labels CVE Watcher stores, most urgent first. Anything else sorts
# after them. The SQL CASE is built from these literals only, never from input.
CVE_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN")
_SEVERITY_RANK_SQL = (
    "CASE severity "
    + " ".join(f"WHEN '{name}' THEN {rank}" for rank, name in enumerate(CVE_SEVERITIES))
    + f" ELSE {len(CVE_SEVERITIES)} END"
)


def _severity_rank(severity: str) -> int:
    return CVE_SEVERITIES.index(severity) if severity in CVE_SEVERITIES else len(CVE_SEVERITIES)


def list_cve_alerts(network: str | None = None, ip: str | None = None,
                    severity: str | None = None) -> list[dict]:
    """Every stored CVE alert matching the filters, most urgent first.

    Ordered by severity, then CVSS score (unscored last), then newest. A
    None filter is not applied. Unlike get_cve_alerts(), which serves the
    CLI's short recent-first history, this returns the full set: the
    dashboard needs every alert of a host, however old.
    """
    clauses, params = [], []
    for column, value in (("network", network), ("ip", ip), ("severity", severity)):
        if value is not None:
            clauses.append(f"{column} = ?")   # column names come from the tuple above, never from input
            params.append(value)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with _conn() as c:
        rows = c.execute(
            f"SELECT * FROM cve_alerts {where} ORDER BY {_SEVERITY_RANK_SQL}, "
            "score IS NULL, score DESC, created_at DESC, cve_id",
            params,
        ).fetchall()
    return [dict(r) for r in rows]


def list_cve_alert_networks() -> list[str]:
    """Sorted network names that have at least one stored CVE alert."""
    with _conn() as c:
        rows = c.execute(
            "SELECT DISTINCT network FROM cve_alerts ORDER BY network"
        ).fetchall()
    return [row["network"] for row in rows]


def summarize_cve_alerts() -> dict:
    """Alert counts for the dashboard's summary tile and per-host badges.

    Returns:
        total       : number of stored alerts.
        by_severity : {"CRITICAL": n, "HIGH": n, ...} for the labels present.
        by_host     : {(network, ip): {"count": n, "worst": severity}}; the
                      worst severity decides the badge colour.
        networks    : sorted networks that have at least one alert.
    """
    with _conn() as c:
        rows = c.execute(
            "SELECT network, ip, severity, COUNT(*) AS n FROM cve_alerts "
            "GROUP BY network, ip, severity"
        ).fetchall()
    by_severity: dict[str, int] = {}
    by_host: dict[tuple[str, str], dict] = {}
    for row in rows:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + row["n"]
        host = by_host.setdefault((row["network"], row["ip"]), {"count": 0, "worst": row["severity"]})
        host["count"] += row["n"]
        if _severity_rank(row["severity"]) < _severity_rank(host["worst"]):
            host["worst"] = row["severity"]
    return {
        "total":       sum(by_severity.values()),
        "by_severity": by_severity,
        "by_host":     by_host,
        "networks":    sorted({network for network, _ in by_host}),
    }


def purge_old_scans(days: int) -> int:
    """
    Delete scans older than *days*. CASCADE removes their hosts/ports;
    cve_alerts.scan_id flips to NULL (alerts are preserved).

    Returns the number of scan rows deleted. A non-positive *days* is treated
    as an opt-out (retention disabled) and returns 0 without deleting anything.
    """
    if days <= 0:
        return 0

    with _conn() as c:
        cur = c.execute(
            "DELETE FROM scans WHERE created_at < datetime('now', ?)",
            (f"-{int(days)} days",),
        )
        return cur.rowcount or 0


def get_latest_scan_with_services() -> dict | None:
    """
    Return the most recent scan that has at least one host with real open
    ports — not just closed-host markers ("Shield intact") or scan errors
    ("Error", "Error: timeout").

    Returns dict with keys: id, network, scan_time, targets {ip: [port_entries]}.
    """
    with _conn() as c:
        c.execute("BEGIN")
        # Pre-filter candidate scans in SQL so marker/error-only scans are
        # skipped without N+1 queries or an arbitrary 10-scan cap, then verify
        # exact open-port syntax in Python via _has_open_ports().
        scans = c.execute("""
            SELECT s.*
            FROM scans s
            WHERE EXISTS (
                SELECT 1
                FROM hosts h
                JOIN ports p ON p.host_id = h.id
                WHERE h.scan_id = s.id
                  AND (p.port_entry LIKE '%/tcp%open%' OR p.port_entry LIKE '%/udp%open%')
            )
            ORDER BY s.id DESC
        """).fetchall()
        for scan in scans:
            targets = _hosts_for_scan(c, scan["id"])
            if any(_has_open_ports(ports) for ports in targets.values()):
                d = dict(scan)
                d["targets"] = targets
                return d
    return None


# ══════════════════════════════════════════════════════════════════
#  Guard journal
# ══════════════════════════════════════════════════════════════════

# Actions recorded by the ARP-cut guardian. Anything else is rejected so a
# typo cannot quietly fill the journal with a bogus action.
GUARD_ACTIONS = ("cut", "restore", "refused", "guard_start", "guard_stop")
_GUARD_ACTIONS = frozenset(GUARD_ACTIONS)


def record_guard_event(action: str, ip: str | None = None,
                       network: str | None = None, reason: str | None = None) -> None:
    """Append one event to the guard journal. Best-effort: never raises.

    The guardian calls this while cutting and restoring hosts, so a failure
    to write the journal (a locked or read-only database) must not stop it
    from sending the corrective ARP frames. The failure is logged instead.
    """
    if action not in _GUARD_ACTIONS:
        log.warning("guard journal: unknown action %r ignored", action)
        return
    try:
        with _conn() as c:
            c.execute(
                "INSERT INTO guard_events (action, ip, network, reason) "
                "VALUES (?, ?, ?, ?)",
                (action, ip, network, reason),
            )
    except sqlite3.Error as exc:
        log.warning("guard journal write failed (%s): %s", action, exc)


def get_guard_events(limit: int = 50, action: str | None = None) -> list[dict]:
    """Return the most recent guard-journal events, newest first."""
    bounded = max(1, int(limit))
    with _conn() as c:
        if action:
            rows = c.execute(
                "SELECT id, ts, action, ip, network, reason "
                "FROM guard_events WHERE action = ? ORDER BY id DESC LIMIT ?",
                (action, bounded),
            ).fetchall()
        else:
            rows = c.execute(
                "SELECT id, ts, action, ip, network, reason "
                "FROM guard_events ORDER BY id DESC LIMIT ?",
                (bounded,),
            ).fetchall()
    return [dict(row) for row in rows]


# ══════════════════════════════════════════════════════════════════
#  Exploit alerts (Hunter) & composite risk refresh
# ══════════════════════════════════════════════════════════════════

def save_exploit_alert(
    edb_id: str,
    title: str,
    path: str,
    date_published: str | None,
    service: str,
    ip: str,
    network: str,
    source: str = "exploitdb",
    scan_id: int | None = None,
) -> None:
    """Insert or refresh one Hunter exploit hit keyed on (edb_id, ip, service, network)."""
    with _shared_conn() as c:
        c.execute(
            """INSERT INTO exploit_alerts
               (edb_id, title, path, date_published, service, ip, network, source, scan_id)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(edb_id, ip, service, network) DO UPDATE SET
                   title          = excluded.title,
                   path           = excluded.path,
                   date_published = excluded.date_published,
                   source         = excluded.source,
                   scan_id        = excluded.scan_id""",
            (edb_id, title, path, date_published, service, ip, network, source, scan_id),
        )


def list_exploit_alerts(
    network: str | None = None,
    ip: str | None = None,
) -> list[dict]:
    """Return stored Hunter exploit alerts, newest published first."""
    clauses, params = [], []
    for column, value in (("network", network), ("ip", ip)):
        if value is not None:
            clauses.append(f"{column} = ?")
            params.append(value)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with _conn() as c:
        rows = c.execute(
            f"SELECT * FROM exploit_alerts {where} "
            "ORDER BY date_published DESC, id DESC",
            params,
        ).fetchall()
    return [dict(row) for row in rows]


def list_exploit_alert_networks() -> list[str]:
    """Sorted network names that have at least one stored exploit alert."""
    with _conn() as c:
        rows = c.execute(
            "SELECT DISTINCT network FROM exploit_alerts ORDER BY network"
        ).fetchall()
    return [row["network"] for row in rows]


def summarize_exploit_alerts() -> dict:
    """Exploit alert counts for dashboard host badges and summary tiles."""
    with _conn() as c:
        rows = c.execute(
            "SELECT network, ip, COUNT(*) AS n FROM exploit_alerts GROUP BY network, ip"
        ).fetchall()
    by_host = {(row["network"], row["ip"]): int(row["n"]) for row in rows}
    return {
        "total":    sum(by_host.values()),
        "by_host":  by_host,
        "networks": sorted({network for network, _ in by_host}),
    }


def refresh_scan_host_risks(scan_id: int) -> None:
    """Recompute stored ``hosts.risk`` for *scan_id* combining ports, CVEs and exploits.

    Only alerts whose stored ``service`` is still exposed by the host in
    *scan_id* elevate that host's risk, so patched services, closed ports and
    DHCP-reassigned IPs do not inherit stale alerts from earlier scans.

    Uses ``_shared_conn()`` so callers running inside ``batch_transaction()``
    open no extra SQLite connections.
    """
    from droidnet.modules.cpe_catalog import service_matches_ports

    with _shared_conn() as c:
        scan = c.execute("SELECT network FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if not scan:
            return
        network = scan["network"]
        targets, stored_risks, _ = _hosts_data_for_scans(c, [scan_id])
        scan_targets = targets.get(scan_id, {})
        if not scan_targets:
            return

        # Only CPE-confirmed CVEs matching a service currently open on the host
        # elevate stored risk; unconfirmed candidate matches stay advisory.
        cve_rows = c.execute(
            "SELECT ip, severity, impact, service FROM cve_alerts "
            "WHERE network = ? AND COALESCE(match_type, 'cpe') != 'candidate'",
            (network,),
        ).fetchall()
        worst_cve_by_ip: dict[str, str] = {}
        kev_ips: set[str] = set()
        for row in cve_rows:
            ip = row["ip"]
            host_ports = scan_targets.get(ip)
            if not host_ports or not service_matches_ports(row["service"], host_ports):
                continue
            sev = row["severity"]
            prev = worst_cve_by_ip.get(ip)
            if prev is None or _severity_rank(sev) < _severity_rank(prev):
                worst_cve_by_ip[ip] = sev
            if "CISA KEV" in (row["impact"] or ""):
                kev_ips.add(ip)

        exp_rows = c.execute(
            "SELECT ip, service FROM exploit_alerts WHERE network = ?",
            (network,),
        ).fetchall()
        exploits_by_ip: dict[str, int] = {}
        for row in exp_rows:
            ip = row["ip"]
            host_ports = scan_targets.get(ip)
            if not host_ports or not service_matches_ports(row["service"], host_ports):
                continue
            exploits_by_ip[ip] = exploits_by_ip.get(ip, 0) + 1

        updates = []
        for ip, ports in scan_targets.items():
            base = classify_risk(ports)
            effective = elevate_risk(
                base,
                worst_cve=worst_cve_by_ip.get(ip),
                has_kev=ip in kev_ips,
                exploit_count=exploits_by_ip.get(ip, 0),
            )
            if effective != stored_risks[scan_id].get(ip):
                updates.append((effective, scan_id, ip))

        if updates:
            c.executemany(
                "UPDATE hosts SET risk = ? WHERE scan_id = ? AND ip = ?",
                updates,
            )


# ══════════════════════════════════════════════════════════════════
#  Wi-Fi 802.11 audits
# ══════════════════════════════════════════════════════════════════

def save_wifi_audit(aps: list[dict], batch_id: str) -> None:
    """Persist one 802.11 reconnaissance batch of APs."""
    if not aps:
        return
    with _conn() as c:
        c.executemany(
            """INSERT INTO wifi_audits
               (audit_batch, ssid, bssid, channel, signal, security, ciphers,
                pmf, wps, associated, deauth_vulnerable, risk, issues_json)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            [
                (
                    batch_id,
                    ap.get("ssid") or "",
                    ap.get("bssid") or "",
                    ap.get("channel"),
                    ap.get("signal"),
                    ap.get("security") or "UNKNOWN",
                    ", ".join(ap.get("ciphers") or []),
                    ap.get("pmf") or "disabled",
                    ap.get("wps") or "disabled",
                    1 if ap.get("associated") else 0,
                    1 if ap.get("deauth_vulnerable", True) else 0,
                    ap.get("risk") or "LOW",
                    json.dumps(ap.get("issues") or []),
                )
                for ap in aps
            ],
        )


def get_latest_wifi_audit(ssid: str | None = None) -> list[dict]:
    """Return APs from the most recent Wi-Fi audit batch (optionally filtered by SSID)."""
    with _conn() as c:
        if ssid:
            row = c.execute(
                "SELECT audit_batch FROM wifi_audits WHERE ssid = ? ORDER BY id DESC LIMIT 1",
                (ssid,),
            ).fetchone()
        else:
            row = c.execute(
                "SELECT audit_batch FROM wifi_audits ORDER BY id DESC LIMIT 1"
            ).fetchone()
        if not row:
            return []
        if ssid:
            rows = c.execute(
                "SELECT * FROM wifi_audits WHERE audit_batch = ? AND ssid = ? "
                "ORDER BY associated DESC, id ASC",
                (row["audit_batch"], ssid),
            ).fetchall()
        else:
            rows = c.execute(
                "SELECT * FROM wifi_audits WHERE audit_batch = ? "
                "ORDER BY associated DESC, id ASC",
                (row["audit_batch"],),
            ).fetchall()
    return _wifi_rows_to_dicts(rows)


def get_wifi_audit_batch(audit_batch: str) -> list[dict]:
    """Return every AP recorded in one Wi-Fi audit batch, associated AP first."""
    with _conn() as c:
        rows = c.execute(
            "SELECT * FROM wifi_audits WHERE audit_batch = ? "
            "ORDER BY associated DESC, id ASC",
            (audit_batch,),
        ).fetchall()
    return _wifi_rows_to_dicts(rows)


def list_wifi_audit_ssids() -> list[str]:
    """Sorted non-empty SSIDs present in the most recent Wi-Fi audit batch."""
    with _conn() as c:
        row = c.execute(
            "SELECT audit_batch FROM wifi_audits ORDER BY id DESC LIMIT 1"
        ).fetchone()
        if not row:
            return []
        rows = c.execute(
            "SELECT DISTINCT ssid FROM wifi_audits "
            "WHERE audit_batch = ? AND ssid != '' ORDER BY ssid",
            (row["audit_batch"],),
        ).fetchall()
    return [r["ssid"] for r in rows]


def _wifi_rows_to_dicts(rows) -> list[dict]:
    """Decode wifi_audits rows: booleans and the JSON issues list."""
    out = []
    for r in rows:
        item = dict(r)
        item["associated"] = bool(item["associated"])
        item["deauth_vulnerable"] = bool(item["deauth_vulnerable"])
        try:
            item["issues"] = json.loads(item.pop("issues_json") or "[]")
        except ValueError:
            item["issues"] = []
        out.append(item)
    return out
