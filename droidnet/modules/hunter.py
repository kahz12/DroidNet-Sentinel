"""
Exploit Lookup Module — cross-references scan results with Exploit-DB.

Takes the most recent scan with detected services from the history database
(the same scan CVE Watcher analyses) and looks each service up in Exploit-DB.

Sources, in order of preference:
    1. searchsploit — the local Exploit-DB (recommended, fully offline).
         Kali: sudo apt install exploitdb        (update with: searchsploit -u)
         Ubuntu, Debian and others have no package. Clone the repository
         into /opt/exploitdb, the path its bundled .searchsploit_rc points
         at, and link the script into PATH:
           sudo git clone --depth 1 https://gitlab.com/exploit-database/exploitdb.git /opt/exploitdb
           sudo ln -sf /opt/exploitdb/searchsploit /usr/local/bin/searchsploit
         Termux has no /opt: clone anywhere, then copy .searchsploit_rc to
         ~/.searchsploit_rc and change its path_array entries to the clone.
    2. Vulners — when VULNERS_API_KEY is set. Its API refuses keyless
       clients (they get a Cloudflare challenge, HTTP 403).
    3. The Exploit-DB catalogue — downloaded once and searched offline
       (see droidnet.modules.exploitdb). Also used when a Vulners lookup
       fails, so a wrong key or an outage still yields an answer.
"""

import json
import re
import shutil
import subprocess

import requests
from rich           import print as rprint
from rich.console   import Console
from rich.table     import Table

from droidnet import config
from droidnet.core.database import (
    batch_transaction,
    get_latest_scan_with_services,
    init_db,
    refresh_scan_host_risks,
    save_exploit_alert,
)
from droidnet.core.markup import esc
from droidnet.modules import exploitdb
from droidnet.modules.cpe_catalog import parse_service_info

console = Console()

def _searchsploit_path() -> str | None:
    """
    Locate the searchsploit binary. Probed lazily on each call so a long-lived
    daemon picks up an `apt install exploitdb` performed after start-up.
    """
    return shutil.which("searchsploit")

# Query cache to avoid N identical lookups when the same service appears on
# N hosts. Lives for the duration of the module run.
_EXPLOIT_CACHE: dict[str, list[dict]] = {}
_EXPLOIT_SOURCES: dict[str, str] = {}

_LUCENE_SPECIAL = re.compile(r'([+\-&|!(){}\[\]^"~*?:\\/])')
_LUCENE_BOOL_OP = re.compile(r"\b(?:AND|OR|NOT)\b")


def clean_service_name(raw_service: str) -> str | None:
    """
    Extract the software name from an nmap port line for use as a
    searchsploit query.

    Input : "80/tcp   open  http    Apache httpd 2.4.29 ((Ubuntu))"
    Output: "Apache httpd 2.4.29"

    Uses CVE Watcher's parser, so both modules read banners the same way
    (MariaDB's real version, no wildcard ranges in product names).
    Returns None for markers and port lines without a banner.
    """
    info = parse_service_info(raw_service)
    return info["raw"] if info else None


def _hunt_exploits_local(query: str) -> list[dict] | None:
    """Query the local searchsploit binary. Returns a list of exploit dicts."""
    cleaned = query.strip()
    if not cleaned or cleaned.startswith("-"):
        # Reject leading '-' so a crafted LAN banner cannot inject searchsploit flags.
        return []
    try:
        proc = subprocess.run(
            ["searchsploit", "--disable-colour", "-j", cleaned],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=30,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as exc:
        rprint(f"[red]Error querying local Exploit-DB: {esc(exc)}[/red]")
        return None

    if proc.returncode != 0 or not proc.stdout:
        return None

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        rprint(f"[yellow]searchsploit returned non-JSON output for '{esc(query)}': {esc(exc)}[/yellow]")
        return None

    results = data.get("RESULTS_EXPLOIT") if isinstance(data, dict) else None
    return results if isinstance(results, list) and all(isinstance(item, dict) for item in results) else None


_VULNERS_URL = "https://vulners.com/api/v3/search/lucene/"
# Persistent HTTP session so consecutive Vulners lookups share one TLS connection.
_ORIG_REQUESTS_POST = requests.post
_SESSION = requests.Session()


def _redact(text: str, secret: str) -> str:
    return text.replace(secret, "<redacted>") if secret else text


def _escape_lucene(query: str) -> str:
    """Escape Lucene syntax characters and boolean operators from untrusted banners."""
    escaped = _LUCENE_SPECIAL.sub(r"\\\1", query)
    return _LUCENE_BOOL_OP.sub(lambda m: m.group(0).lower(), escaped)


def _hunt_exploits_vulners(query: str, api_key: str) -> list[dict] | None:
    """
    Search Vulners' copy of Exploit-DB with an API key.

    The key travels in the X-Api-Key header and the query in a POST body, so
    neither can appear in a URL that an exception message would print; any
    error text is still scrubbed of the key before it is shown. Normalises
    hits to searchsploit's shape: [{"Title", "Path", "Date_Published"}].
    Returns None when the lookup fails, so the caller can try the catalogue.
    """
    def failed(reason) -> None:
        rprint(f"[yellow]Vulners lookup failed for '{esc(query)}': "
               f"{esc(_redact(str(reason), api_key))}[/yellow]")

    http_post = _SESSION.post if requests.post is _ORIG_REQUESTS_POST else requests.post
    safe_query = _escape_lucene(query)
    try:
        resp = http_post(
            _VULNERS_URL,
            json={"query": f"type:exploitdb AND ({safe_query})", "size": 10},
            headers={"X-Api-Key": api_key, "User-Agent": "DroidNet-Sentinel"},
            timeout=15,
        )
    except requests.RequestException as exc:
        return failed(exc)
    try:
        payload = resp.json()
    except ValueError:            # e.g. a Cloudflare challenge page
        return failed(f"HTTP {resp.status_code}")

    data = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(payload, dict) or payload.get("result") != "OK":
        # Vulners explains a refusal ("Unknown api key") in data.error.
        reason = data.get("error") if isinstance(data, dict) else None
        return failed(reason or f"HTTP {resp.status_code}")
    if not isinstance(data, dict) or not isinstance(data.get("search"), list):
        return failed("unexpected response")

    results: list[dict] = []
    for item in data["search"]:
        src = item.get("_source") if isinstance(item, dict) else None
        if not isinstance(src, dict):
            return failed("unexpected response")
        results.append({
            "Title":          src.get("title") or "Unknown",
            "Path":           src.get("href") or src.get("id") or "",
            "Date_Published": (src.get("published") or "")[:10],
        })
    return results


def hunt_exploits(query: str) -> list[dict] | None:
    """
    Run an exploit search for *query* and return results ordered
    by descending publication date (most recent first).

    Source order: searchsploit when installed; otherwise Vulners when
    VULNERS_API_KEY is set, then the offline Exploit-DB catalogue (also when
    Vulners fails). Memoises by query to avoid duplicate requests.
    """
    if query in _EXPLOIT_CACHE:
        return _EXPLOIT_CACHE[query]

    if _searchsploit_path():
        source_used = "searchsploit"
        results = _hunt_exploits_local(query)
    else:
        results = None
        source_used = "exploitdb"
        vulners_key = config.get_vulners_api_key()
        if vulners_key:
            results = _hunt_exploits_vulners(query, vulners_key)
            if results is not None:
                source_used = "vulners"
        if results is None:
            results = exploitdb.search(query)
            source_used = "exploitdb"

    if results is None:
        return None  # Transient failures must be retried, never cached.
    # Descending order by Date_Published; entries without a date go last.
    results.sort(key=lambda ex: ex.get("Date_Published") or "", reverse=True)

    _EXPLOIT_CACHE[query] = results
    _EXPLOIT_SOURCES[query] = source_used
    return results


_EDB_ID_RE = re.compile(r"(?:EDB-ID:|/exploits/|/)(\d{2,7})(?:\.[A-Za-z0-9]+)?$", re.IGNORECASE)


def _extract_edb_id(exploit: dict) -> str:
    """Derive a stable identifier for an Exploit-DB / Vulners hit."""
    for key in ("EDB-ID", "id"):
        raw = str(exploit.get(key) or "").strip()
        if raw:
            return raw
    path = str(exploit.get("Path") or "").strip()
    match = _EDB_ID_RE.search(path)
    if match:
        return f"EDB-{match.group(1)}"
    return path or str(exploit.get("Title") or "unknown")[:80]


def _active_source_label() -> str:
    if _searchsploit_path():
        return "searchsploit"
    if config.get_vulners_api_key():
        return "vulners"
    return "exploitdb"


def run_hunter(scan: dict | None = None) -> list[dict]:
    """
    Main Hunter entry point.

    Loads *scan* (or the newest scan with detected services from the history
    database), queries Exploit-DB for each service, persists every hit into
    ``exploit_alerts``, refreshes composite host risks, and renders tables.
    """
    _EXPLOIT_CACHE.clear()
    _EXPLOIT_SOURCES.clear()
    rprint("[bold red][☠][/bold red] Starting DroidNet Hunter module...")

    if not _searchsploit_path():
        source = ("the Vulners API (VULNERS_API_KEY)" if config.get_vulners_api_key() else
                  "the Exploit-DB catalogue (downloaded once, then searched offline)")
        rprint(f"[yellow][!] searchsploit not found in PATH; using {source}.[/yellow]")

    init_db()
    if scan is None:
        scan = get_latest_scan_with_services()
    if not scan:
        rprint("[yellow][-] No scans with detected services found. Run Sentinel first.[/yellow]")
        return []

    network = scan["network"]
    scan_id = scan.get("id")
    default_source = _active_source_label()

    rprint(f"[*] Analysing scan from [bold white]{esc(network)}[/bold white] "
           f"(ID: {scan_id}, {esc(scan.get('scan_time', ''))})")

    # Group unique services with the list of IPs running each one, so identical
    # banners across many hosts print one consolidated table while still
    # persisting one exploit_alerts row per affected host.
    by_query: dict[str, list[str]] = {}
    for ip, services in scan["targets"].items():
        queries = [q for q in dict.fromkeys(clean_service_name(raw) for raw in services)
                   if q and len(q) >= 4]
        for query in queries:
            ips = by_query.setdefault(query, [])
            if ip not in ips:
                ips.append(ip)

    persisted: list[dict] = []

    for query, ips in by_query.items():
        hosts_label = ", ".join(ips[:5])
        if len(ips) > 5:
            hosts_label += f" (+{len(ips) - 5} more)"
        rprint(
            f"\n[bold green][+][/bold green] Analysing: "
            f"[bold cyan]{esc(hosts_label)}[/bold cyan] — "
            f"[yellow]{esc(query)}[/yellow]"
        )
        exploits = hunt_exploits(query)

        if exploits:
            table = Table(show_header=True, header_style="bold red")
            table.add_column("Date",          style="cyan",  width=12)
            table.add_column("Exploit Title", style="white")
            table.add_column("Path / EDB-ID", style="dim",   justify="right")

            for ex in exploits[:5]:
                table.add_row(
                    esc(ex.get("Date_Published") or "—"),
                    esc(ex.get("Title") or "Unknown"),
                    esc(ex.get("Path") or ""),
                )

            console.print(table)

            if len(exploits) > 5:
                rprint(f"  [dim]... and {len(exploits) - 5} more exploits hidden.[/dim]")

            actual_source = _EXPLOIT_SOURCES.get(query, default_source)
            for ip in ips:
                for ex in exploits:
                    persisted.append({
                        "edb_id":         _extract_edb_id(ex),
                        "title":          str(ex.get("Title") or "Unknown"),
                        "path":           str(ex.get("Path") or ""),
                        "date_published": str(ex.get("Date_Published") or "") or None,
                        "service":        query,
                        "ip":             ip,
                        "network":        network,
                        "source":         actual_source,
                    })
        elif exploits is None:
            rprint("[yellow]Exploit lookup failed; result unknown.[/yellow]")
        else:
            rprint("  [dim][-] No verified public exploits.[/dim]")

    if persisted:
        with batch_transaction():
            for item in persisted:
                save_exploit_alert(
                    edb_id=item["edb_id"],
                    title=item["title"],
                    path=item["path"],
                    date_published=item["date_published"],
                    service=item["service"],
                    ip=item["ip"],
                    network=item["network"],
                    source=item["source"],
                    scan_id=scan_id,
                )
            if isinstance(scan_id, int):
                refresh_scan_host_risks(scan_id)

    return persisted


if __name__ == "__main__":
    run_hunter()
