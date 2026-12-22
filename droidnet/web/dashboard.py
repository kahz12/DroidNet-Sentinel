"""
Flask Command Center — web dashboard for Sentinel audit reports.

Authentication:
    Session-based login (Flask sessions + HMAC credential check).
    Configure via environment variables:
        SENTINEL_USER           → username  (default: admin)
        SENTINEL_PASS           → password  (auto-generated on first use if absent)
        SENTINEL_SECRET         → Flask secret key (auto-generated if absent)
        SENTINEL_SECURE_COOKIES → set to "1" behind a TLS reverse proxy

    Set credentials before exposing to a network:
        export SENTINEL_USER="myuser"
        export SENTINEL_PASS="mypassword"

Routes:
    GET  /login                → login form
    POST /login                → authenticate and start session
    POST /logout               → end session (CSRF-protected)
    GET  /                     → HTML dashboard             (auth required)
    GET  /alerts               → CVE alerts, filterable     (auth required)
    GET  /wifi                 → 802.11 Wi-Fi posture       (auth required)
    GET  /guard-log            → ARP-cut audit journal      (auth required)
    GET  /help                 → in-app user guide          (auth required)
    GET  /scan/<id>/export     → download HTML/MD/JSON      (auth required)
    GET  /api/reports          → paginated scan JSON        (auth required)
    GET  /api/scan/<id>/diff   → diff JSON for one scan     (auth required)
    GET  /api/alerts           → CVE alerts as JSON         (auth required)
    GET  /api/exploits         → Hunter exploits as JSON    (auth required)
    GET  /api/wifi             → latest Wi-Fi audit as JSON (auth required)
    GET  /api/guard-log        → guard events as JSON       (auth required)

Data source:
    SQLite via droidnet.core.database (sentinel.db in the project root).
    HTML templates live under droidnet/web/templates/ and static CSS under
    droidnet/web/static/. Credentials are resolved lazily so merely importing
    this module never writes ~/.sentinel/credentials.
"""

import hmac
import json
import os
import re
import secrets
import stat
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta
from functools import wraps
from pathlib import Path
from threading import Lock
from urllib.parse import urlparse

from flask import (
    Flask, Response, abort, jsonify, redirect, render_template,
    request, session, url_for,
)

from droidnet.core.database import (
    CVE_SEVERITIES,
    GUARD_ACTIONS,
    count_scans,
    get_all_scans,
    get_all_scans_with_diffs,
    get_guard_events,
    get_latest_wifi_audit,
    get_scan_diff,
    init_db,
    list_cve_alert_networks,
    list_cve_alerts,
    list_exploit_alert_networks,
    list_exploit_alerts,
    list_wifi_audit_ssids,
    summarize_cve_alerts,
    summarize_exploit_alerts,
)
from droidnet.core.devices import is_locally_administered
from droidnet.core.logger import get_logger
from droidnet.modules.exporter import (
    collect_audit_bundle,
    render_html_report,
    render_markdown_report,
)
from droidnet.modules.sentinel import _sanitize_ssid
from droidnet.modules.wifi_recon import format_signal

log = get_logger(__name__)

# Content-Security-Policy and related hardening headers. The UI ships no
# JavaScript and loads all CSS from /static/style.css, so both inline scripts
# and inline styles are blocked outright.
_SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'none'; "
        "style-src 'self'; img-src 'self' data:; "
        "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy":        "same-origin",
    "X-Frame-Options":        "DENY",
}

# CVE severity → shared r-* colour class; anything else renders as unknown.
_SEVERITY_CLASS = {
    "CRITICAL": "r-critical",
    "HIGH":     "r-high",
    "MEDIUM":   "r-medium",
    "LOW":      "r-low",
}

# Guard journal action → shared r-* colour class.
_GUARD_ACTION_CLASS = {
    "cut":         "r-critical",
    "restore":     "r-minimal",
    "refused":     "r-medium",
    "guard_start": "r-low",
    "guard_stop":  "r-low",
}


# ══════════════════════════════════════════════════════════════════
#  Lazy credentials (~/.sentinel/credentials)
# ══════════════════════════════════════════════════════════════════

_USER = os.environ.get("SENTINEL_USER", "admin")
_PASS: str | None = None
_GENERATED_PASS = False
_PASS_PERSISTED = False
_cred_lock = Lock()

# Auto-generated credentials are persisted at ~/.sentinel/credentials with
# 0600 perms instead of being printed to stdout, where redirected logs or a
# shared tmux pane could leak them. The env var still wins when set.
_CRED_DIR    = Path.home() / ".sentinel"
_CRED_FILE   = _CRED_DIR / "credentials"
_SECRET_FILE = _CRED_DIR / "secret"


def _read_secret_file(path: Path) -> str | None:
    """Read a single-line secret from *path*, refusing world/group-readable files."""
    try:
        st = path.stat()
    except OSError:
        return None
    if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        log.warning("ignoring %s: not 0600 (mode=%o)", path, st.st_mode & 0o777)
        return None
    try:
        text = path.read_text().strip()
    except OSError:
        return None
    return text or None


def _write_secret_file(path: Path, secret: str) -> bool:
    """Write *secret* to *path* with strict 0700 parent dir and 0600 file perms."""
    try:
        path.parent.mkdir(mode=0o700, exist_ok=True)
        os.chmod(path.parent, 0o700)
        # Open with O_CREAT|O_WRONLY|O_TRUNC and explicit mode so we never
        # widen perms via umask races.
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        fd = os.open(path, flags, 0o600)
        try:
            os.write(fd, secret.encode())
        finally:
            os.close(fd)
        os.chmod(path, 0o600)
        return True
    except OSError as exc:
        log.warning("could not persist secret to %s: %s", path, exc)
        return False


def _read_persisted_password() -> str | None:
    """Return the password stored in ~/.sentinel/credentials, or None."""
    return _read_secret_file(_CRED_FILE)


def _persist_password(password: str) -> bool:
    """Write *password* to ~/.sentinel/credentials with 0600 perms."""
    return _write_secret_file(_CRED_FILE, password)


def _ensure_secret_key() -> str:
    """Resolve Flask's secret key from SENTINEL_SECRET or ~/.sentinel/secret.

    Persisting the generated key keeps user sessions valid across dashboard
    restarts without touching disk at import time.
    """
    env_secret = os.environ.get("SENTINEL_SECRET")
    if env_secret:
        return env_secret
    with _cred_lock:
        persisted = _read_secret_file(_SECRET_FILE)
        if persisted:
            return persisted
        generated = secrets.token_hex(32)
        _write_secret_file(_SECRET_FILE, generated)
        return generated


def _ensure_credentials() -> tuple[str, str]:
    """Resolve credentials on first use instead of at import time.

    Callers or tests that set ``_PASS`` directly bypass env/disk lookup, so
    importing this module never writes ``~/.sentinel/credentials``.
    """
    global _USER, _PASS, _GENERATED_PASS, _PASS_PERSISTED
    if _PASS is not None:
        return _USER, _PASS
    with _cred_lock:
        if _PASS is not None:
            return _USER, _PASS
        _USER = os.environ.get("SENTINEL_USER", _USER)
        env_pass = os.environ.get("SENTINEL_PASS")
        if env_pass:
            _PASS = env_pass
            _GENERATED_PASS = False
            _PASS_PERSISTED = False
        else:
            persisted = _read_persisted_password()
            if persisted:
                _PASS = persisted
                _GENERATED_PASS = False
                _PASS_PERSISTED = True
            else:
                _PASS = secrets.token_urlsafe(16)
                _GENERATED_PASS = True
                _PASS_PERSISTED = _persist_password(_PASS)
        return _USER, _PASS


# ══════════════════════════════════════════════════════════════════
#  Rate limiter for /login (5 attempts / min / IP)
# ══════════════════════════════════════════════════════════════════

_LOGIN_WINDOW_SEC = 60.0
_LOGIN_MAX_TRIES  = 5
_LOGIN_MAX_IPS    = 10_000   # soft cap: beyond this, sweep fully-expired buckets
_login_attempts: dict[str, deque[float]] = defaultdict(deque)
_last_login_sweep = 0.0
_login_lock = Lock()


def _client_ip() -> str:
    """Client IP for rate-limiting. Does not trust X-Forwarded-For by default."""
    return request.remote_addr or "unknown"


def _sweep_login_attempts(now: float) -> None:
    """
    Drop buckets whose entire window has expired. Caller must hold _login_lock.

    The rate-limit check does not remove emptied buckets, so this keeps the map
    from growing once per distinct source IP over time.
    """
    cutoff = now - _LOGIN_WINDOW_SEC
    stale = [ip for ip, bucket in _login_attempts.items()
             if not bucket or bucket[-1] < cutoff]
    for ip in stale:
        del _login_attempts[ip]


def _login_rate_limited(ip: str) -> bool:
    """
    Returns True if *ip* has exhausted its attempt quota in the window.
    Registers the current attempt when there is still quota.
    """
    global _last_login_sweep
    now = time.monotonic()
    with _login_lock:
        if len(_login_attempts) > _LOGIN_MAX_IPS:
            if now - _last_login_sweep >= _LOGIN_WINDOW_SEC:
                _sweep_login_attempts(now)
                _last_login_sweep = now
            # Fail closed for unseen IPs while the table stays saturated so a
            # flood of spoofed sources cannot grow memory unboundedly.
            if len(_login_attempts) > _LOGIN_MAX_IPS and ip not in _login_attempts:
                return True
        bucket = _login_attempts[ip]
        while bucket and bucket[0] < now - _LOGIN_WINDOW_SEC:
            bucket.popleft()
        if len(bucket) >= _LOGIN_MAX_TRIES:
            return True
        bucket.append(now)
        return False


def _safe_next(value: str) -> str:
    """
    Normalise the post-login ``next`` redirect target.

    Only same-site, root-relative paths are returned. Protocol-relative
    (``//host``), backslash-prefixed (``/\\host``) and absolute
    (``scheme://host``) URLs collapse to ``/``.
    """
    if (
        not value
        or not isinstance(value, str)
        or not value.startswith("/")
        or value.startswith("//")
        or "\\" in value
        or any(ord(ch) < 32 for ch in value)
    ):
        return "/"
    parsed = urlparse(value)
    if parsed.scheme or parsed.netloc:
        return "/"
    return value


# ══════════════════════════════════════════════════════════════════
#  CSRF token (per-session, without external dependency)
# ══════════════════════════════════════════════════════════════════

def _get_csrf_token() -> str:
    """Returns the session's CSRF token, generating it if missing."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def _csrf_ok(form_token: str) -> bool:
    """Constant-time comparison of the submitted token vs the session token."""
    expected = session.get("_csrf_token", "")
    if not expected or not form_token:
        return False
    return hmac.compare_digest(form_token.encode("utf-8"), expected.encode("utf-8"))


# ══════════════════════════════════════════════════════════════════
#  Auth helpers
# ══════════════════════════════════════════════════════════════════

def _secret_bytes(value: str) -> bytes:
    """Encode a credential for comparison without ever raising.

    On POSIX, os.environ decodes non-UTF-8 bytes with surrogateescape, so a
    binary SENTINEL_PASS arrives as a str with lone surrogates that a strict
    .encode("utf-8") rejects. surrogatepass encodes any str deterministically.
    """
    return value.encode("utf-8", "surrogatepass")


def _is_typeable(value: str) -> bool:
    """True when *value* is valid UTF-8 and can be entered in the login form."""
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _check_credentials(username: str, password: str) -> bool:
    """Constant-time credential comparison to prevent timing attacks."""
    expected_user, expected_pass = _ensure_credentials()
    ok_user = hmac.compare_digest(_secret_bytes(username), _secret_bytes(expected_user))
    ok_pass = hmac.compare_digest(_secret_bytes(password), _secret_bytes(expected_pass))
    return ok_user and ok_pass


def login_required(f):
    """Route decorator: redirect to /login when no active session exists."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("authenticated"):
            target = request.full_path.rstrip("?") if request.query_string else request.path
            return redirect(url_for("login", next=target))
        return f(*args, **kwargs)
    return decorated


# ══════════════════════════════════════════════════════════════════
#  Data helpers
# ══════════════════════════════════════════════════════════════════

def _fmt_time(ts: str) -> str:
    try:
        return datetime.strptime(ts, "%Y%m%d_%H%M%S").strftime("%d/%m/%Y %H:%M:%S")
    except Exception:
        return ts


_DEFAULT_PAGE_SIZE   = 20
_MAX_PAGE_SIZE       = 100
_DEFAULT_GUARD_LIMIT = 100
_MAX_GUARD_LIMIT     = 500


def _read_pagination(total: int, *, strict: bool) -> tuple[int, int, int]:
    """Read ``page``/``per_page`` from the request; return (page, per_page, total_pages).

    One place owns the shared rules so the HTML dashboard and the JSON API
    cannot drift apart: per_page is held within [1, _MAX_PAGE_SIZE], total_pages
    is at least 1, and page is only floored at 1 — never capped at total_pages.
    Each view then handles an out-of-range page (page > total_pages) its own way:
    the dashboard shows the last page, the API returns an empty array.

    *strict* selects the contract for a non-integer argument. The JSON API is
    strict and aborts with 400; the browser view is lenient and falls back to
    the default, so a stale bookmark with a bad query string still renders.
    """
    def _arg(name: str, default: int) -> int:
        try:
            return int(request.args.get(name, default))
        except (TypeError, ValueError):
            if strict:
                abort(400, description="page and per_page must be integers")
            return default

    page     = max(1, _arg("page", 1))
    per_page = max(1, min(_arg("per_page", _DEFAULT_PAGE_SIZE), _MAX_PAGE_SIZE))
    total_pages = max(1, (total + per_page - 1) // per_page)
    return page, per_page, total_pages


def _read_guard_query(*, strict: bool) -> tuple[int, str | None]:
    """Read ``limit`` and ``action`` filters for /guard-log and /api/guard-log."""
    raw_limit = request.args.get("limit")
    if raw_limit is None or raw_limit == "":
        limit = _DEFAULT_GUARD_LIMIT
    else:
        try:
            limit = int(raw_limit)
        except (TypeError, ValueError):
            if strict:
                abort(400, description="limit must be an integer")
            limit = _DEFAULT_GUARD_LIMIT
    limit = max(1, min(limit, _MAX_GUARD_LIMIT))
    action = (request.args.get("action") or "").strip().lower() or None
    if action not in GUARD_ACTIONS:
        action = None
    return limit, action


def _host_identity(meta: dict | None) -> dict | None:
    """Normalise stored host metadata for rendering on a dashboard card."""
    if not meta:
        return None
    hostname = meta.get("hostname") or None
    mac      = meta.get("mac") or None
    label    = meta.get("model") or meta.get("vendor") or None
    randomized = False
    if not label and is_locally_administered(mac):
        label = "Randomized MAC"
        randomized = True
    system = meta.get("os") or None
    if system and label and system.lower() in label.lower():
        system = None
    if not any((hostname, label, system, mac)):
        return None
    return {
        "hostname":   hostname,
        "device":     label,
        "randomized": randomized,
        "os":         system,
        "mac":        mac,
    }


def _prepare_scans(page: int = 1, per_page: int = _DEFAULT_PAGE_SIZE) -> list[dict]:
    """Load *page* of scans with diffs, formatted timestamps and display identities."""
    offset = max(0, (page - 1) * per_page)
    scans = get_all_scans_with_diffs(limit=per_page, offset=offset)
    for s in scans:
        s["scan_time"] = _fmt_time(s.get("scan_time", ""))
        identities = {}
        for ip, meta in (s.get("metadata") or {}).items():
            ident = _host_identity(meta)
            if ident:
                identities[ip] = ident
        s["identities"] = identities
    return scans


_CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}")
_EXPLOIT_URL_RE = re.compile(
    r"^https://(?:www\.exploit-db\.com/exploits/\d+|vulners\.com/[A-Za-z0-9_:/.-]+)$"
)


def _exploit_for_display(item: dict) -> dict:
    """Only turn trusted Exploit-DB / Vulners HTTPS URLs into clickable hrefs."""
    path = item.get("path") or ""
    item["href"] = path if _EXPLOIT_URL_RE.fullmatch(path) else None
    return item


def _alert_filters() -> dict:
    """network / ip / severity filters from the query string.

    Empty values mean "no filter". An unknown severity is ignored rather
    than rejected, so a stale bookmark still shows every alert.
    """
    severity = (request.args.get("severity") or "").upper() or None
    return {
        "network":  request.args.get("network") or None,
        "ip":       request.args.get("ip") or None,
        "severity": severity if severity in CVE_SEVERITIES else None,
    }


def _alert_for_display(alert: dict) -> dict:
    """Add the NVD link and a readable detection time to a stored alert.

    The link is built only from a well-formed CVE identifier: the id comes
    from NVD data, and anything else is shown as escaped text, never as an
    href. created_at is SQLite's UTC timestamp, so it is labelled as such.
    """
    cve_id = alert.get("cve_id") or ""
    alert["nvd_url"] = (f"https://nvd.nist.gov/vuln/detail/{cve_id}"
                        if _CVE_ID.fullmatch(cve_id) else None)
    created = alert.get("created_at") or ""
    alert["detected"] = f"{created[:16]} UTC" if created else "—"
    return alert


def _summarize(scans: list[dict]) -> dict:
    """Counts shown in the summary tiles at the top of the dashboard."""
    new_count = 0
    crit_count = 0
    for s in scans:
        new_count += len(s.get("new_ips", []))
        risks = s.get("risks", {}) or {}
        crit_count += sum(1 for r in risks.values() if r == "CRITICAL")
    return {"new_count": new_count, "crit_count": crit_count}


# ══════════════════════════════════════════════════════════════════
#  App factory & routes
# ══════════════════════════════════════════════════════════════════

def create_app() -> Flask:
    """Create and configure the Flask dashboard application (no disk/DB side effects)."""
    app = Flask(__name__)
    app.secret_key = os.environ.get("SENTINEL_SECRET") or secrets.token_hex(32)

    secure_cookies = os.environ.get("SENTINEL_SECURE_COOKIES", "").lower() in ("1", "true", "yes")
    app.config.update(
        SESSION_COOKIE_HTTPONLY    = True,
        SESSION_COOKIE_SAMESITE    = "Lax",
        SESSION_COOKIE_SECURE      = secure_cookies,
        PERMANENT_SESSION_LIFETIME = timedelta(hours=8),
    )

    @app.after_request
    def _apply_security_headers(response):
        for header, value in _SECURITY_HEADERS.items():
            response.headers.setdefault(header, value)
        return response

    @app.context_processor
    def _inject_csrf():
        return {"csrf_token": _get_csrf_token()}

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if session.get("authenticated"):
            return redirect(url_for("index"))

        error    = None
        next_url = request.args.get("next") or request.form.get("next") or "/"

        if request.method == "POST":
            ip = _client_ip()
            if _login_rate_limited(ip):
                log.warning("login rate-limited ip=%s", ip)
                error = (
                    f"Too many attempts. Wait {int(_LOGIN_WINDOW_SEC)}s "
                    f"before retrying."
                )
                return render_template("login.html", error=error, next_url=next_url), 429

            if not _csrf_ok(request.form.get("_csrf", "")):
                log.warning("login csrf-fail ip=%s", ip)
                error = "Invalid CSRF token. Reload the page and try again."
                return render_template("login.html", error=error, next_url=next_url), 400

            username = request.form.get("username", "")
            password = request.form.get("password", "")
            if _check_credentials(username, password):
                session.clear()
                session.permanent        = True
                session["authenticated"] = True
                session["user"]          = username
                session["_csrf_token"]   = secrets.token_urlsafe(32)
                log.info("login ok user=%s ip=%s", username, ip)
                return redirect(_safe_next(next_url))
            log.warning("login fail user=%s ip=%s", username, ip)
            error = "Invalid credentials. Try again."

        return render_template("login.html", error=error, next_url=next_url)

    @app.route("/logout", methods=["POST"])
    def logout():
        if not _csrf_ok(request.form.get("_csrf", "")):
            log.warning("logout csrf-fail ip=%s", _client_ip())
            abort(400, description="Invalid CSRF token")
        session.clear()
        return redirect(url_for("login"))

    @app.route("/")
    @login_required
    def index():
        """Render the main HTML dashboard with pagination."""
        total = count_scans()
        page, per_page, total_pages = _read_pagination(total, strict=False)
        page  = min(page, total_pages)   # a page past the end shows the last one

        scans = _prepare_scans(page=page, per_page=per_page)
        stats = _summarize(scans)

        alerts = summarize_cve_alerts()
        exploits_summary = summarize_exploit_alerts()
        critical = alerts["by_severity"].get("CRITICAL", 0)
        high     = alerts["by_severity"].get("HIGH", 0)
        cve = {"total": alerts["total"], "critical": critical, "high": high,
               "urgent": bool(critical or high)}

        return render_template(
            "dashboard.html",
            scans          = scans,
            stats          = stats,
            page           = page,
            per_page       = per_page,
            total          = total,
            total_pages    = total_pages,
            has_prev       = page > 1,
            has_next       = page < total_pages,
            cve            = cve,
            cve_hosts      = alerts["by_host"],
            exploit_hosts  = exploits_summary["by_host"],
            severity_class = _SEVERITY_CLASS,
        )

    @app.route("/help")
    @login_required
    def help_page():
        """In-app help / user guide."""
        return render_template("help.html")

    @app.route("/alerts")
    @login_required
    def alerts_page():
        """CVE alerts stored by CVE Watcher, most urgent first, with optional filters."""
        filters = _alert_filters()
        filtered = any(filters.values())
        alerts = [_alert_for_display(a) for a in list_cve_alerts(**filters)]
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "OTHER": 0}
        for a in alerts:
            counts[a["severity"] if a["severity"] in counts else "OTHER"] += 1
        exploits = [
            _exploit_for_display(e)
            for e in list_exploit_alerts(network=filters["network"], ip=filters["ip"])
        ]
        networks = (
            sorted(set(list_cve_alert_networks()) | set(list_exploit_alert_networks()))
            if filtered
            else sorted({a["network"] for a in alerts} | {e["network"] for e in exploits})
        )
        return render_template(
            "alerts.html",
            alerts         = alerts,
            exploits       = exploits,
            counts         = counts,
            filters        = filters,
            filtered       = filtered,
            networks       = networks,
            severities     = CVE_SEVERITIES,
            severity_class = _SEVERITY_CLASS,
        )

    @app.route("/guard-log")
    @login_required
    def guard_log_page():
        """ARP-cut guardian audit journal, newest first, with optional action filter."""
        limit, selected_action = _read_guard_query(strict=False)
        events = get_guard_events(limit=limit, action=selected_action)
        counts = {"cut": 0, "restore": 0, "refused": 0}
        for e in events:
            if e["action"] in counts:
                counts[e["action"]] += 1
        return render_template(
            "guard_log.html",
            events          = events,
            counts          = counts,
            actions         = GUARD_ACTIONS,
            selected_action = selected_action,
            limit           = limit,
            action_class    = _GUARD_ACTION_CLASS,
        )

    @app.route("/wifi")
    @login_required
    def wifi_page():
        """802.11 Wi-Fi posture from the latest reconnaissance batch."""
        selected_ssid = (request.args.get("ssid") or "").strip() or None
        raw_aps = get_latest_wifi_audit(ssid=selected_ssid)
        aps = [{**ap, "signal_text": format_signal(ap.get("signal"))} for ap in raw_aps]
        counts = {
            "total":      len(aps),
            "critical":   sum(1 for a in aps if a.get("risk") == "CRITICAL"),
            "deauth":     sum(1 for a in aps if a.get("deauth_vulnerable")),
            "wps_open":   sum(1 for a in aps if a.get("wps") == "enabled"),
        }
        ssids = list_wifi_audit_ssids()
        risk_class = {
            "CRITICAL": "r-critical",
            "MEDIUM":   "r-medium",
            "LOW":      "r-low",
            "MINIMAL":  "r-minimal",
        }
        return render_template(
            "wifi.html",
            aps           = aps,
            counts        = counts,
            ssids         = ssids,
            selected_ssid = selected_ssid,
            risk_class    = risk_class,
        )

    @app.route("/scan/<int:scan_id>/export")
    @login_required
    def export_scan_download(scan_id: int):
        """Render and download a self-contained HTML, Markdown or JSON audit report."""
        fmt = (request.args.get("format") or "html").strip().lower()
        if fmt not in ("html", "md", "json"):
            abort(400, description="format must be html, md or json")
        bundle = collect_audit_bundle(scan_id=scan_id)
        if bundle is None:
            abort(404)

        safe_net = _sanitize_ssid(bundle["scan"]["network"])
        safe_ts = _sanitize_ssid(bundle["scan"].get("scan_time") or str(scan_id))
        filename = f"audit_{safe_net}_{safe_ts}.{fmt}"

        if fmt == "html":
            body = render_html_report(bundle)
            mime = "text/html; charset=utf-8"
        elif fmt == "md":
            body = render_markdown_report(bundle)
            mime = "text/markdown; charset=utf-8"
        else:
            body = json.dumps(bundle, indent=2, ensure_ascii=False)
            mime = "application/json; charset=utf-8"

        return Response(
            body,
            mimetype=mime,
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @app.route("/api/wifi")
    @login_required
    def api_wifi():
        """Latest 802.11 Wi-Fi audit batch as a JSON array, optionally filtered by ssid."""
        ssid = (request.args.get("ssid") or "").strip() or None
        return jsonify(get_latest_wifi_audit(ssid=ssid))

    @app.route("/api/alerts")
    @login_required
    def api_alerts():
        """CVE alerts as a JSON array, most urgent first; same filters as /alerts."""
        return jsonify([{k: v for k, v in a.items() if k != "notified_key"}
                        for a in list_cve_alerts(**_alert_filters())])

    @app.route("/api/exploits")
    @login_required
    def api_exploits():
        """Hunter public exploit hits as a JSON array, filterable by network and ip."""
        filters = _alert_filters()
        return jsonify(list_exploit_alerts(network=filters["network"], ip=filters["ip"]))

    @app.route("/api/guard-log")
    @login_required
    def api_guard_log():
        """Guard journal events as a JSON array, newest first."""
        limit, action = _read_guard_query(strict=True)
        return jsonify(get_guard_events(limit=limit, action=action))

    @app.route("/api/reports")
    @login_required
    def api_reports():
        """Return scans as a JSON array for integrations."""
        if "page" not in request.args and "per_page" not in request.args:
            data = get_all_scans()
            response = jsonify(data)
            response.headers["X-Total-Count"] = str(len(data))
            return response
        total = count_scans()
        page, per_page, total_pages = _read_pagination(total, strict=True)
        data = [] if page > total_pages else get_all_scans(limit=per_page,
                                                           offset=(page - 1) * per_page)
        response = jsonify(data)
        response.headers["X-Total-Count"] = str(total)
        response.headers["X-Page"] = str(page)
        response.headers["X-Per-Page"] = str(per_page)
        if page < total_pages:
            next_url = url_for("api_reports", page=page + 1, per_page=per_page, _external=True)
            response.headers["Link"] = f'<{next_url}>; rel="next"'
        return response

    @app.route("/api/scan/<int:scan_id>/diff")
    @login_required
    def api_scan_diff(scan_id: int):
        """Return diff data for a specific scan vs the previous scan."""
        data = get_scan_diff(scan_id)
        if not data:
            abort(404)
        return jsonify(data)

    return app


app = create_app()


# ══════════════════════════════════════════════════════════════════
#  Standalone entry point
# ══════════════════════════════════════════════════════════════════

def _print_startup_banner(host: str = "127.0.0.1", port: int = 5000) -> None:
    """Print server info, bind hint and credential warnings at startup."""
    init_db()
    user, password = _ensure_credentials()
    print("[*] Starting Command Center with authentication...")
    bind_label = "LAN (0.0.0.0)" if host == "0.0.0.0" else "loopback (127.0.0.1)"
    print(f"[+] Bind: {bind_label} port {port}")
    if host == "0.0.0.0":
        print("[!] Dashboard exposed to the LAN. Front it with a TLS proxy")
        print("    (nginx / caddy) — credentials travel in plaintext otherwise.")
    for var, value in (("SENTINEL_USER", user), ("SENTINEL_PASS", password)):
        if not _is_typeable(value):
            print(f"[!] {var} contains bytes that are not valid UTF-8 and cannot be")
            print("    typed into the login form. Set it to a UTF-8 value.")
    if _GENERATED_PASS:
        print("[!] SENTINEL_PASS not configured — a temporary password was generated.")
        if _PASS_PERSISTED:
            print(f"[+] Credentials saved to {_CRED_FILE} (mode 0600).")
            print(f"    Read with:  cat {_CRED_FILE}")
        else:
            print("[!] Could not persist credentials. One-shot output below:")
            print(f"    username={user}  password={password}")
        print(f"[+] http://{host}:{port}  (username: {user})")
        print("[!] Configure SENTINEL_PASS for production:")
        print('      export SENTINEL_PASS="your_secure_password"')
    else:
        print(f"[+] http://{host}:{port}  (username: {user})")


def serve_dashboard(
    host: str = "127.0.0.1",
    port: int = 5000,
    *,
    flask_app: Flask | None = None,
) -> None:
    """Serve the Command Center using Waitress when available, else Flask."""
    target = app if flask_app is None else flask_app
    if port == 5000:
        _print_startup_banner(host=host)
    else:
        _print_startup_banner(host=host, port=port)
    # Compare the underlying function object against Flask.run (bound-method
    # identity changes on each lookup) so a custom app.run override takes
    # precedence over the Waitress WSGI backend.
    using_default_run = getattr(target.run, "__func__", None) is Flask.run
    # Persist and reuse the signing key at serve time so sessions survive
    # restarts without writing ~/.sentinel/secret on module import.
    if target is app and using_default_run:
        target.secret_key = _ensure_secret_key()
    if using_default_run:
        try:
            import waitress
        except ImportError:
            pass
        else:
            log.info("dashboard serving via waitress host=%s port=%d", host, port)
            waitress.serve(target, host=host, port=port, threads=4)
            return
    target.run(host=host, port=port, debug=False, use_reloader=False)


if __name__ == "__main__":
    serve_dashboard(host="127.0.0.1", port=5000)
