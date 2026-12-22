"""
CVE Watcher — matches the software found by the last scan against NVD.

Flow:
    1. Load the newest scan in the history DB that detected services.
    2. Turn each nmap banner into one query per (product, version).
    3. Ask the NIST NVD API for that version's CVEs: a cpeName query (NVD's
       own version match, for products in the CPE map) plus a description
       search, which also reaches CVEs NVD has not analysed yet. By default
       only CVEs published in the last 120 days count; a full audit drops
       the publication-date filter.
    4. Score each match and write a short impact summary for it.
    5. Store the alerts and announce only the new or changed ones, over
       Telegram and a local notification.

Requires:
    Internet access to the NVD API. No key is needed, but keyless clients
    are limited to 5 requests per 30 seconds; NVD_API_KEY raises that to 50.
"""

import hashlib
import json
import os
import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests
from rich import print as rprint
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from droidnet.config import NVD_CACHE_DIR, get_nvd_api_key
from droidnet.core.database import (
    batch_transaction,
    get_cve_alerts,
    get_latest_scan_with_services,
    init_db,
    mark_cve_alerts_notified,
    refresh_scan_host_risks,
    save_cve_alert,
)
from droidnet.core.logger import get_logger
from droidnet.core.markup import esc
from droidnet.core.notifier import escape_html, send_alert
from droidnet.modules.cpe_catalog import (
    _description_name as _description_name,
    build_cpe_names as build_cpe_names,
    build_search_keywords as build_search_keywords,
    parse_service_info as parse_service_info,
)
from droidnet.modules.cve_matcher import (
    _keyword_candidates as _keyword_candidates,
    generate_impact_summary as generate_impact_summary,
)

log = get_logger(__name__)

console = Console()

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_API_KEY = os.environ.get("NVD_API_KEY", "").strip()
_INITIAL_NVD_API_KEY = NVD_API_KEY

# Reuse a persistent HTTP session so paginated NVD lookups share the same TLS
# connection. Falling back to requests.get when monkeypatched keeps offline
# unit tests working without touching the session directly.
_ORIG_REQUESTS_GET = requests.get
_SESSION = requests.Session()

# Minimum spacing between real NVD requests. The public API allows 5
# requests per 30 s without a key and 50 with one. Enforced only in
# _throttle(), right before each HTTP request, so results served from the
# local cache never wait.
_REQUEST_DELAY = 6.5 if not NVD_API_KEY else 1.0
_INITIAL_REQUEST_DELAY = _REQUEST_DELAY
_last_request_at: float | None = None   # time.monotonic() of the last real request


def _nvd_api_key() -> str:
    if NVD_API_KEY != _INITIAL_NVD_API_KEY:
        return NVD_API_KEY.strip()
    return get_nvd_api_key()


def _request_delay() -> float:
    if _REQUEST_DELAY != _INITIAL_REQUEST_DELAY:
        return _REQUEST_DELAY
    return 1.0 if _nvd_api_key() else 6.5

# Attempts per request for transient failures, with exponential backoff from
# 1 s capped at 30 s (or NVD's Retry-After).
_BACKOFF_MAX_RETRIES = 5
_BACKOFF_BASE        = 1.0
_BACKOFF_CAP         = 30.0
_RETRY_STATUSES      = {403, 429, 500, 502, 503, 504}

# Local NVD response cache: JSON file per (query, UTC day).
_CACHE_TTL_SECONDS = 24 * 3600
_CACHE_SCHEMA      = 3  # bump whenever the shape of a parsed CVE changes
_CACHE_FILE_RE     = re.compile(r"^[0-9a-f]{16}_(\d{8})\.json$")


# ══════════════════════════════════════════════════════════════════
#  NVD response cache (JSON per query + UTC day)
# ══════════════════════════════════════════════════════════════════

def _cache_path(query_id: str) -> Path:
    """Cache file path for a specific query + day."""
    day = datetime.now(timezone.utc).strftime("%Y%m%d")
    digest = hashlib.sha1(query_id.encode("utf-8")).hexdigest()[:16]
    return NVD_CACHE_DIR / f"{digest}_{day}.json"


def prune_nvd_cache(max_age_days: int = 1) -> int:
    """Remove stale NVD cache files from earlier UTC days."""
    if max_age_days < 0 or not NVD_CACHE_DIR.is_dir():
        return 0
    cutoff = (datetime.now(timezone.utc) - timedelta(days=max_age_days)).date()
    removed = 0
    try:
        entries = list(NVD_CACHE_DIR.iterdir())
    except OSError:
        return 0
    for entry in entries:
        match = _CACHE_FILE_RE.fullmatch(entry.name)
        if not match:
            continue
        try:
            file_day = datetime.strptime(match.group(1), "%Y%m%d").date()
        except ValueError:
            continue
        if file_day < cutoff:
            try:
                entry.unlink()
                removed += 1
            except OSError:
                continue
    if removed:
        log.debug("nvd cache pruned removed=%d", removed)
    return removed


def _cache_load(query_id: str) -> list[dict] | None:
    """Returns the cached result if it exists and is fresh (<24h)."""
    path = _cache_path(query_id)
    try:
        if (time.time() - path.stat().st_mtime) > _CACHE_TTL_SECONDS:
            return None
        with path.open() as fh:
            cached = json.load(fh)
        if (isinstance(cached, dict) and cached.get("schema") == _CACHE_SCHEMA
                and isinstance(cached.get("results"), list)):
            return cached["results"]
        return None
    except (json.JSONDecodeError, OSError):
        return None


def _cache_store(query_id: str, results: list[dict]) -> None:
    """Persists *results* for *query_id* (best-effort, ignores I/O errors)."""
    try:
        NVD_CACHE_DIR.mkdir(parents=True, exist_ok=True)
        with _cache_path(query_id).open("w") as fh:
            json.dump({"schema": _CACHE_SCHEMA, "results": results}, fh)
    except OSError:
        pass


# ══════════════════════════════════════════════════════════════════
#  NVD API queries
# ══════════════════════════════════════════════════════════════════

def _throttle() -> None:
    """Wait until _request_delay() has passed since the previous real NVD request."""
    global _last_request_at
    if _last_request_at is not None:
        remaining = _request_delay() - (time.monotonic() - _last_request_at)
        if remaining > 0:
            time.sleep(remaining)
    _last_request_at = time.monotonic()


def _nvd_get(params: dict, query_label: str) -> dict | None:
    """GET one NVD page, retrying transient failures with exponential backoff."""
    api_key = _nvd_api_key()
    headers = {"apiKey": api_key} if api_key else {}
    reason = ""

    for attempt in range(1, _BACKOFF_MAX_RETRIES + 1):
        _throttle()
        retry_after = None
        http_get = _SESSION.get if requests.get is _ORIG_REQUESTS_GET else requests.get
        try:
            resp = http_get(NVD_API_URL, params=params, headers=headers, timeout=30)
        except (requests.Timeout, requests.ConnectionError) as exc:
            reason = f"network error: {exc}"
        except requests.RequestException as exc:
            rprint(f"[red]  [✗] NVD request error ({esc(query_label)}): {esc(exc)}[/red]")
            return None
        else:
            if resp.status_code == 200:
                try:
                    return resp.json()
                except ValueError as exc:
                    rprint(f"[red]  [✗] NVD returned invalid JSON ({esc(query_label)}): {esc(exc)}[/red]")
                    return None
            if resp.status_code not in _RETRY_STATUSES:
                rprint(f"[dim]  [-] NVD responded {resp.status_code} for '{esc(query_label)}'[/dim]")
                return None
            reason = f"HTTP {resp.status_code}"
            retry_after = resp.headers.get("Retry-After")

        if attempt == _BACKOFF_MAX_RETRIES:
            break
        if retry_after and retry_after.isdigit():
            delay = min(float(retry_after), _BACKOFF_CAP)
        else:
            delay = min(_BACKOFF_BASE * (2 ** (attempt - 1)), _BACKOFF_CAP)
        rprint(
            f"[yellow]  [-] NVD {esc(reason)} ({esc(query_label)}); retrying in "
            f"{delay:.1f}s (attempt {attempt}/{_BACKOFF_MAX_RETRIES})[/yellow]"
        )
        log.warning("nvd retry reason=%s query=%s delay=%.1fs attempt=%d",
                    reason, query_label, delay, attempt)
        time.sleep(delay)

    rprint(f"[red]  [✗] NVD: retries exhausted for '{esc(query_label)}' ({esc(reason)})[/red]")
    log.warning("nvd retries exhausted query=%s last=%s", query_label, reason)
    return None


def _extract_cwes(cve: dict) -> list[str]:
    """Return the CWE identifiers listed in the CVE's weaknesses block."""
    cwes: list[str] = []
    for weakness in cve.get("weaknesses", []):
        if not isinstance(weakness, dict):
            continue
        for d in weakness.get("description", []):
            if isinstance(d, dict):
                value = d.get("value", "")
                if value.startswith("CWE-") and value not in cwes:
                    cwes.append(value)
    return cwes


def _parse_nvd_payload(data: dict) -> list[dict]:
    """Normalizes the NVD response into a simplified CVE list."""
    results: list[dict] = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id", "?")

        desc = ""
        descs = cve.get("descriptions", [])
        for d in descs:
            if isinstance(d, dict) and d.get("lang") == "en":
                desc = d.get("value", "")
                break
        if not desc:
            first = descs[0] if descs else None
            desc = first.get("value", "") if isinstance(first, dict) else ""

        best = _best_metric(cve)
        score, severity = _extract_cvss(cve, best)

        results.append({
            "cve_id":        cve_id,
            "description":   desc,
            "score":         score,
            "severity":      severity,
            "attack_vector": _extract_attack_vector(cve, best),
            "published":     cve.get("published", ""),
            "cwes":          _extract_cwes(cve),
            "kev":           bool(cve.get("cisaExploitAdd")),
            "analysed":      bool(cve.get("configurations")),
        })
    return results


def _check_days_back(days_back) -> None:
    """Accept None (any publication date) or an int in 1..120."""
    if days_back is None:
        return
    if isinstance(days_back, bool) or not isinstance(days_back, int) or not 1 <= days_back <= 120:
        raise ValueError("days_back must be None or an integer between 1 and 120")


def query_nvd(
    keyword: str,
    days_back: int | None = 120,
    cpe_name: str | None = None,
) -> list[dict] | None:
    """Query NIST NVD for CVEs published in the last *days_back* days or all-time (None)."""
    _check_days_back(days_back)
    window: dict[str, str] = {}
    if days_back is not None:
        now_utc = datetime.now(timezone.utc).replace(microsecond=0)
        window = {
            "pubStartDate": (now_utc - timedelta(days=days_back)).isoformat(timespec="milliseconds"),
            "pubEndDate":   now_utc.isoformat(timespec="milliseconds"),
        }
    window_tag = "all" if days_back is None else days_back

    if cpe_name:
        params = {"cpeName": cpe_name, "isVulnerable": "", **window, "resultsPerPage": 2000}
        cache_key   = f"cpe:{cpe_name}:{window_tag}"
        query_label = cpe_name
    else:
        params = {"keywordSearch": keyword, **window, "resultsPerPage": 2000}
        cache_key   = f"kw:{keyword.lower()}:{window_tag}"
        query_label = keyword

    cached = _cache_load(cache_key)
    if cached is not None:
        rprint(f"[dim]  \\[cache] {esc(query_label)}[/dim]")
        log.debug("nvd cache hit query=%s", query_label)
        return cached
    log.debug("nvd cache miss query=%s", query_label)

    results = []
    start = 0
    while True:
        data = _nvd_get({**params, "startIndex": start}, query_label)
        if not isinstance(data, dict):
            return None
        items = data.get("vulnerabilities")
        total = data.get("totalResults")
        if (not isinstance(items, list) or not isinstance(total, int)
                or total < 0 or data.get("startIndex") != start
                or any(not isinstance(item, dict) or not isinstance(item.get("cve"), dict) for item in items)):
            log.warning("invalid NVD page query=%s", query_label)
            return None
        if not items and start < total:
            log.warning("incomplete NVD pagination query=%s", query_label)
            return None
        results.extend(_parse_nvd_payload(data))
        start += len(items)
        if start >= total:
            break
    _cache_store(cache_key, results)
    return results


# ══════════════════════════════════════════════════════════════════
#  CVSS extraction
# ══════════════════════════════════════════════════════════════════

_CVSS_METRIC_KEYS = ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2")
_CVSS_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"}


def _severity_from_score(score: float, legacy_v2: bool) -> str:
    """Qualitative band for *score* when NVD omits baseSeverity."""
    if legacy_v2:
        return "HIGH" if score >= 7.0 else "MEDIUM" if score >= 4.0 else "LOW"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW" if score > 0 else "NONE"


def _metric_score(entry, legacy_v2: bool) -> tuple[float | None, str]:
    """Score and severity of one metric entry; (None, ...) if unusable."""
    data = entry.get("cvssData") if isinstance(entry, dict) else None
    if not isinstance(data, dict):
        return None, "UNKNOWN"
    score = data.get("baseScore")
    if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 10:
        return None, "UNKNOWN"
    severity = (entry if legacy_v2 else data).get("baseSeverity")
    if isinstance(severity, str) and severity.upper() in _CVSS_SEVERITIES:
        return float(score), severity.upper()
    return float(score), _severity_from_score(score, legacy_v2)


def _best_metric(cve: dict) -> tuple[float, str, dict, bool] | None:
    """The preferred usable CVSS metric: (score, severity, cvssData, legacy_v2)."""
    metrics = cve.get("metrics")
    if not isinstance(metrics, dict):
        return None

    for key in _CVSS_METRIC_KEYS:
        entries = metrics.get(key)
        if not isinstance(entries, list):
            continue
        entries = sorted(entries, key=lambda e: not (isinstance(e, dict) and e.get("type") == "Primary"))
        legacy_v2 = key == "cvssMetricV2"
        for entry in entries:
            score, severity = _metric_score(entry, legacy_v2=legacy_v2)
            if score is not None:
                return score, severity, entry["cvssData"], legacy_v2

    return None


_UNSET = object()


def _extract_cvss(cve: dict, best=_UNSET) -> tuple[float | None, str]:
    """Extract the best available CVSS score and severity from a CVE entry."""
    if best is _UNSET:
        best = _best_metric(cve)
    return (best[0], best[1]) if best else (None, "UNKNOWN")


def _extract_attack_vector(cve: dict, best=_UNSET) -> str | None:
    """Attack vector of the scoring metric: NETWORK, ADJACENT[_NETWORK], LOCAL..."""
    if best is _UNSET:
        best = _best_metric(cve)
    if not best:
        return None
    vector = best[2].get("accessVector" if best[3] else "attackVector")
    return vector.upper() if isinstance(vector, str) else None


# ══════════════════════════════════════════════════════════════════
#  Display & notification
# ══════════════════════════════════════════════════════════════════

_SEVERITY_ICONS = {
    "CRITICAL": "[bold red]CRITICAL[/bold red]",
    "HIGH":     "[red]HIGH[/red]",
    "MEDIUM":   "[yellow]MEDIUM[/yellow]",
    "LOW":      "[green]LOW[/green]",
    "NONE":     "[dim]NONE[/dim]",
    "UNKNOWN":  "[dim]UNKNOWN[/dim]",
}

_CVE_IMPACT_MIN_WIDTH = 140

_SEVERITY_EMOJI = {
    "CRITICAL": "\U0001f534",
    "HIGH":     "\U0001f7e0",
    "MEDIUM":   "\U0001f7e1",
    "LOW":      "\U0001f7e2",
    "NONE":     "\u26aa",
    "UNKNOWN":  "\u26aa",
}


def display_cve_table(matches: list[dict], complete: bool = True) -> None:
    """Render a Rich table with CVE matches."""
    if not matches:
        if complete:
            rprint("[green][✓] No matching CVEs found in the queried publication window.[/green]")
        else:
            rprint("[yellow]CVE analysis incomplete: queries failed; absence of vulnerabilities is unknown.[/yellow]")
        return

    # The fixed columns alone need ~100 cells; below this width the Impact
    # column would be squeezed to a couple of characters and every row would
    # wrap into dozens of lines. Impact stays available in the dashboard
    # (/alerts) and in exported reports.
    show_impact = console.width >= _CVE_IMPACT_MIN_WIDTH

    table = Table(
        title="[bold red]CVE-Watcher — CVE matches[/bold red]",
        show_header=True,
        header_style="bold red",
    )
    table.add_column("CVE",       style="bold white", width=18)
    table.add_column("Match",     style="white",      no_wrap=True)
    table.add_column("Severity",  justify="center",   width=10)
    table.add_column("Score",     justify="center",   width=6)
    table.add_column("Service",   style="cyan",       width=22)
    table.add_column("IPs",       style="dim",        width=15)
    if show_impact:
        table.add_column("Impact", style="yellow")

    for m in matches:
        sev_display = _SEVERITY_ICONS.get(m["severity"], esc(m["severity"]))
        score_str = f"{m['score']:.1f}" if m["score"] is not None else "—"
        ips_str = ", ".join(m["ips"][:3])
        if len(m["ips"]) > 3:
            ips_str += f" +{len(m['ips']) - 3}"

        cells = [
            esc(m["cve_id"]),
            "Candidate" if m.get("match_type") == "candidate" else "CPE",
            sev_display,
            score_str,
            esc(m["service"]),
            esc(ips_str),
        ]
        if show_impact:
            cells.append(esc(m["impact"]))
        table.add_row(*cells)

    console.print("\n", table, "\n")
    if not show_impact:
        rprint("[dim][*] Impact details hidden on narrow terminals: see the dashboard "
               "(/alerts) or run `python main.py export`.[/dim]")


def display_alerts_history(alerts: list[dict]) -> None:
    """Show the CVE alerts stored in the database by earlier runs."""
    if not alerts:
        rprint("[dim][-] No stored CVE alerts.[/dim]")
        return

    table = Table(
        title="[bold cyan]CVE alerts history[/bold cyan]",
        show_header=True,
        header_style="bold magenta",
    )
    table.add_column("CVE",       style="bold white", width=18)
    table.add_column("Severity",  justify="center",   width=10)
    table.add_column("Service",   style="cyan",       width=20)
    table.add_column("IP",        style="dim",        width=15)
    table.add_column("Network",   style="white",      width=15)
    table.add_column("Date",      style="dim")

    for a in alerts:
        sev = _SEVERITY_ICONS.get(a["severity"], esc(a["severity"]))
        table.add_row(esc(a["cve_id"]), sev, esc(a["service"]), esc(a["ip"]),
                      esc(a["network"]), esc(a["created_at"]))

    console.print("\n", table, "\n")


def _build_telegram_report(matches: list[dict], network: str) -> str:
    """Build an HTML-mode Telegram message for new or changed CVE alerts."""
    lines = [
        "\U0001f6a8 <b>CVE-Watcher Alert</b>\n",
        f"\U0001f4e1 <b>Network:</b> <code>{escape_html(network)}</code>",
        f"\u26a0\ufe0f <b>New or changed CVE matches:</b> {len(matches)}\n",
    ]

    for m in matches[:5]:
        emoji = _SEVERITY_EMOJI.get(m["severity"], "\u26aa")
        score_str = f"{m['score']:.1f}" if m["score"] is not None else "?"
        kind = "candidate" if m.get("match_type") == "candidate" else "CPE match"
        lines.append(
            f"{emoji} <code>{escape_html(m['cve_id'])}</code> — "
            f"<b>{escape_html(m['severity'])}</b> ({score_str}) ({kind})\n"
            f"   {escape_html(m['service'])}\u2192 {escape_html(', '.join(m['ips'][:3]))}\n"
            f"   <i>{escape_html(m['impact'][:100])}</i>\n"
        )

    if len(matches) > 5:
        lines.append(f"\n<i>... and {len(matches) - 5} more. Check the Command Center.</i>")

    return "\n".join(lines)


# ══════════════════════════════════════════════════════════════════
#  Main entry point
# ══════════════════════════════════════════════════════════════════

class CVEWatchResult(list):
    """List-compatible matches with explicit query completion status."""

    def __init__(self):
        super().__init__()
        self.failed_queries: list[str] = []
        self.unversioned: list[str] = []

    @property
    def complete(self) -> bool:
        return not self.failed_queries


def run_cve_watcher(
    days_back: int | None = 120,
    show_history: bool = False,
    *,
    scan: dict | None = None,
) -> CVEWatchResult:
    """Main CVE-Watcher flow."""
    _check_days_back(days_back)
    init_db()
    prune_nvd_cache()
    all_matches = CVEWatchResult()

    window = ("CVEs of any publication date (full audit)" if days_back is None
              else f"CVEs from the last {days_back} days")
    rprint(
        Panel(
            "[bold red]CVE-Watcher[/bold red] — Vulnerability monitoring",
            subtitle=f"[dim]Searching {window}[/dim]",
            style="red",
        )
    )

    if scan is None:
        scan = get_latest_scan_with_services()
    if not scan:
        rprint("[yellow][-] No scans with detected services found. Run Sentinel first.[/yellow]")
        if show_history:
            display_alerts_history(get_cve_alerts())
        return all_matches

    network = scan["network"]
    scan_id = scan["id"]
    rprint(f"[*] Analysing scan from [bold white]{esc(network)}[/bold white] (ID: {scan_id})")

    keywords = build_search_keywords(scan["targets"])
    if not keywords:
        rprint("[yellow][-] No services with an identifiable product found.[/yellow]")
        if show_history:
            rprint("\n[bold cyan]--- Alert history ---[/bold cyan]")
            display_alerts_history(get_cve_alerts(network=network))
        return all_matches

    rprint(f"[*] {len(keywords)} unique service(s) detected:\n")
    for kw in keywords:
        rprint(f"    [cyan]\u2022[/cyan] {esc(kw['keyword'])} ({esc(kw['port'])}) — "
               f"{esc(', '.join(kw['ips']))}")
    rprint()

    for kw in keywords:
        if not kw["version"]:
            all_matches.unversioned.append(kw["keyword"])
            continue
        cpe_names = build_cpe_names(kw["product"], kw["version"])
        confirmed: list[dict] = []
        cpe_failed = False
        for cpe_name in cpe_names:
            rprint(f"[bold cyan][\u2026][/bold cyan] Querying NVD (CPE): [yellow]{esc(cpe_name)}[/yellow]")
            found = query_nvd(kw["keyword"], days_back=days_back, cpe_name=cpe_name)
            if found is None:
                cpe_failed = True
                break
            known = {c["cve_id"] for c in confirmed}
            confirmed += [c for c in found if c["cve_id"] not in known]
        if cpe_failed:
            all_matches.failed_queries.append(kw["keyword"])
            continue

        name = _description_name(kw["product"])
        # When CPE queries already covered all-time analysed CVEs, only recent
        # unanalysed disclosures can add candidates; bounding keywordSearch to
        # 120 days avoids paginating decades of history that get discarded.
        desc_days_back = 120 if (days_back is None and cpe_names) else days_back
        rprint(f"[bold cyan][\u2026][/bold cyan] Searching NVD descriptions: [yellow]{esc(name)}[/yellow]")
        described = query_nvd(name, days_back=desc_days_back)
        if described is None:
            all_matches.failed_queries.append(kw["keyword"])
            described = []
        candidates = _keyword_candidates(
            described, name, kw["version"], cpe_checked=bool(cpe_names),
            exclude={c["cve_id"] for c in confirmed},
        )

        for cve, match_type in [(c, "cpe") for c in confirmed] + [(c, "candidate") for c in candidates]:
            impact = generate_impact_summary(cve, {**kw, "match_type": match_type}, kw["ips"])
            all_matches.append({
                "cve_id":      cve["cve_id"],
                "severity":    cve["severity"],
                "score":       cve["score"],
                "service":     kw["keyword"],
                "ips":         kw["ips"],
                "impact":      impact,
                "description": cve["description"],
                "match_type":  match_type,
                "notify":      False,
            })

    if all_matches:
        with batch_transaction():
            for match in all_matches:
                for ip in match["ips"]:
                    if save_cve_alert(
                        cve_id=match["cve_id"],
                        severity=match["severity"],
                        score=match["score"],
                        service=match["service"],
                        ip=ip,
                        summary=match["description"][:500],
                        impact=match["impact"],
                        network=network,
                        scan_id=scan_id,
                        match_type=match["match_type"],
                    ):
                        match["notify"] = True
            if isinstance(scan_id, int):
                refresh_scan_host_risks(scan_id)

    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "NONE": 4, "UNKNOWN": 5}
    all_matches.sort(key=lambda m: (severity_order.get(m["severity"], 6), -(m["score"] or 0)))

    display_cve_table(all_matches, complete=all_matches.complete)
    if not all_matches.complete:
        rprint(f"[yellow]Incomplete analysis: {len(all_matches.failed_queries)} service query/queries failed.[/yellow]")
    if all_matches.unversioned:
        rprint(f"[yellow][-] Not checked, version not detected: "
               f"{esc(', '.join(all_matches.unversioned))}[/yellow]")

    to_notify = [m for m in all_matches if m["notify"]]
    if to_notify:
        critical_count = sum(1 for m in to_notify if m["severity"] in ("CRITICAL", "HIGH"))
        delivered = send_alert(
            title="CVE-Watcher Alert",
            local_msg=f"{len(to_notify)} new or changed CVE matches ({critical_count} critical/high) "
                      f"on {network}; {'complete' if all_matches.complete else 'incomplete'} analysis",
            telegram_msg=_build_telegram_report(to_notify, network),
        )
        if delivered is False:
            rprint("[yellow][-] Telegram delivery failed; these alerts will be "
                   "re-sent on the next run.[/yellow]")
        else:
            mark_cve_alerts_notified(
                (m["cve_id"], ip, m["service"], network) for m in to_notify for ip in m["ips"]
            )
    elif all_matches:
        rprint(f"[dim][-] No new or changed CVE alerts since the last notification "
               f"({len(all_matches)} already reported).[/dim]")

    if show_history:
        rprint("\n[bold cyan]--- Alert history ---[/bold cyan]")
        display_alerts_history(get_cve_alerts(network=network))

    return all_matches


__all__ = [
    "CVEWatchResult",
    "build_cpe_names",
    "build_search_keywords",
    "display_alerts_history",
    "display_cve_table",
    "generate_impact_summary",
    "parse_service_info",
    "prune_nvd_cache",
    "query_nvd",
    "run_cve_watcher",
]


if __name__ == "__main__":
    run_cve_watcher()
