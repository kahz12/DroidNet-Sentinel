"""
Unified full-audit orchestrator for DroidNet Sentinel.

Chains every defensive audit layer in a single command:
    1. 802.11 Wi-Fi posture reconnaissance (best-effort; skipped cleanly on wired hosts)
    2. Network discovery, device identification & port/service/NSE scan (Sentinel)
    3. CVE / CISA KEV correlation (CVE Watcher)
    4. Public exploit lookup & persistence (Hunter)
    5. Composite risk recalculation & HTML / Markdown / JSON report export
"""

from rich import print as rprint
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from droidnet.core.database import (
    get_all_scans,
    get_scan_diff,
    init_db,
    refresh_scan_host_risks,
)
from droidnet.core.logger import get_logger
from droidnet.core.markup import esc
from droidnet.core.risk import is_port_line
from droidnet.modules.cve_watcher import run_cve_watcher
from droidnet.modules.exporter import EXPORT_FORMATS, export_audit_report
from droidnet.modules.hunter import run_hunter
from droidnet.modules.sentinel import SCAN_PROFILES, parse_targets, run_sentinel
from droidnet.modules.wifi_recon import run_wifi_recon

log = get_logger(__name__)
console = Console()


def _scan_has_open_ports(scan: dict) -> bool:
    """True when at least one host in *scan* exposes an actual open port."""
    targets = scan.get("targets") or {}
    return any(is_port_line(entry) for ports in targets.values() for entry in ports)


def _display_audit_summary(summary: dict) -> None:
    """Render a compact executive summary panel after the full audit finishes."""
    files = summary.get("exported_files") or []
    files_line = "\n".join(f"  • {path}" for path in files) if files else "  • (none)"
    body = Text.assemble(
        ("Network: ", "bold white"), (f"{summary.get('network') or '—'}\n", "cyan"),
        ("Scan ID: ", "bold white"), (f"{summary.get('scan_id')}\n", "white"),
        ("Hosts discovered: ", "bold white"), (f"{summary['hosts']}\n", "white"),
        ("802.11 Wi-Fi APs: ", "bold white"), (f"{summary['wifi_aps']}\n", "white"),
        ("CVE matches: ", "bold white"), (f"{summary['cves']}\n", "yellow" if summary["cves"] else "green"),
        ("Public exploits: ", "bold white"), (f"{summary['exploits']}\n", "red" if summary["exploits"] else "green"),
        ("Exported reports:\n", "bold white"), (files_line, "cyan"),
    )
    console.print(
        Panel(
            body,
            title="[bold cyan]Full Audit Summary[/bold cyan]",
            border_style="cyan",
            padding=(1, 2),
        )
    )


def run_full_audit(
    *,
    profile: str = "standard",
    target: str | None = None,
    allow_public: bool = False,
    all_time_cve: bool = True,
    export_format: str = "both",
) -> dict:
    """Execute the end-to-end security audit pipeline and export reports."""
    if profile not in SCAN_PROFILES:
        raise ValueError(
            f"Unknown scan profile {profile!r}. Choose from: {', '.join(SCAN_PROFILES)}."
        )
    if export_format not in EXPORT_FORMATS:
        raise ValueError(
            f"Unsupported export format {export_format!r}. "
            f"Choose from: {', '.join(EXPORT_FORMATS)}."
        )
    if target is not None:
        # Validate target syntax & private-range guardrail before starting any probe.
        parse_targets(target, allow_public=allow_public)

    init_db()

    # 1. Best-effort 802.11 Wi-Fi posture recon
    rprint("\n[bold cyan][1/5] 802.11 Wi-Fi security posture...[/bold cyan]")
    wifi_aps: list[dict] = []
    try:
        wifi_aps = run_wifi_recon() or []
    except Exception as exc:
        log.warning("wifi recon skipped during full audit: %s", exc)
        rprint(f"[yellow][!] Wi-Fi recon skipped: {esc(exc)}[/yellow]")

    # 2. Network discovery & service scan
    before = get_all_scans(limit=1)
    prev_id = before[0]["id"] if before else 0

    rprint(f"\n[bold cyan][2/5] Network discovery & service scan (profile: {esc(profile)})...[/bold cyan]")
    returned_scan_id = run_sentinel(
        interactive=True,
        auto_cut=False,
        profile=profile,
        target=target,
        allow_public=allow_public,
    )

    if isinstance(returned_scan_id, int):
        scan = get_scan_diff(returned_scan_id) or None
    else:
        after = get_all_scans(limit=1)
        scan = after[0] if (after and after[0]["id"] > prev_id) else None
    if scan is None:
        rprint("[yellow][-] No new scan was saved; skipping CVE, Hunter and report export.[/yellow]")
        return {
            "scan_id":        None,
            "network":        None,
            "hosts":          0,
            "wifi_aps":       len(wifi_aps),
            "cves":           0,
            "exploits":       0,
            "exported_files": [],
        }

    has_services = _scan_has_open_ports(scan)

    # 3. CVE Watcher
    rprint("\n[bold cyan][3/5] Correlating services against NVD CVEs & CISA KEV...[/bold cyan]")
    cve_matches: list[dict] = []
    if has_services:
        cve_matches = run_cve_watcher(
            days_back=None if all_time_cve else 120,
            show_history=False,
            scan=scan,
        ) or []
    else:
        rprint("[dim][-] No open services detected; skipping CVE lookup.[/dim]")

    # 4. Hunter public exploit lookup
    rprint("\n[bold cyan][4/5] Searching public exploits (Hunter)...[/bold cyan]")
    exploits: list[dict] = []
    if has_services:
        exploits = run_hunter(scan=scan) or []
    else:
        rprint("[dim][-] No open services detected; skipping Hunter.[/dim]")

    # 5. Recompute composite host risks & export audit reports
    refresh_scan_host_risks(scan["id"])
    rprint(f"\n[bold cyan][5/5] Exporting audit report ({esc(export_format)})...[/bold cyan]")
    exported_files = export_audit_report(fmt=export_format, scan_id=scan["id"])

    summary = {
        "scan_id":        scan["id"],
        "network":        scan["network"],
        "hosts":          len(scan.get("targets") or {}),
        "wifi_aps":       len(wifi_aps),
        "cves":           len(cve_matches),
        "exploits":       len(exploits),
        "exported_files": exported_files,
    }
    _display_audit_summary(summary)
    return summary
