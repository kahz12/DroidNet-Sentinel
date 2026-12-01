"""
CLI for DroidNet Sentinel.

Subcommands (preferred):
    python main.py audit [--profile PROFILE] [--target TARGET] [--format FMT]
    python main.py wifi [--iface IFACE]
    python main.py scan [--auto-cut] [--profile PROFILE] [--target TARGET]
    python main.py daemon [--auto-cut] [--profile PROFILE]
    python main.py hunt
    python main.py dashboard [--expose]
    python main.py reports
    python main.py export [--format FMT] [--scan-id ID]
    python main.py guard-log [--limit N]
    python main.py cve [--all-time]
    python main.py spoof <VICTIM_IP> <GATEWAY_IP> [--iface IFACE]
    python main.py deauth <TARGET_MAC|broadcast> <BSSID> --iface IFACE
                          [--channel N] [--count N]
    python main.py db purge [--days N]

Legacy flags (still accepted, deprecation notice printed):
    python main.py --scan | --daemon | --hunt | --dashboard | --reports
                   --cve-watch | --spoof ... | --deauth ...

Global flags:
    -v / --verbose   DEBUG-level logging on stdout.
    -q / --quiet     ERROR-level only on stdout.
"""

import argparse

from rich import print as rprint

from droidnet.core.logger import configure as _log_configure
from droidnet.platform.utils import check_root, get_default_iface

# Default retention window for the `db purge` subcommand.
_DEFAULT_RETENTION_DAYS = 90


# ══════════════════════════════════════════════════════════════════
#  Parser construction
# ══════════════════════════════════════════════════════════════════

def _add_global(parser: argparse.ArgumentParser) -> None:
    """Verbosity flags shared at the top level."""
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="DEBUG-level logging on stdout.")
    parser.add_argument("-q", "--quiet", action="store_true",
                        help="Errors only on stdout (full logs still written to logs/).")


def _add_legacy_flags(parser: argparse.ArgumentParser) -> None:
    """Old flat flags kept for backward compatibility."""
    parser.add_argument("--scan",      action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--daemon",    action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--hunt",      action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--dashboard", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--reports",   action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--cve-watch", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--auto-cut",  action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--expose",    action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--spoof",  nargs="+", metavar=("VICTIM_IP", "GATEWAY_IP"),
                        help=argparse.SUPPRESS)
    parser.add_argument("--deauth", nargs=3,   metavar=("TARGET_MAC", "BSSID", "IFACE"),
                        help=argparse.SUPPRESS)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog        = "droidnet",
        description = "DroidNet Sentinel — Network Security Toolkit",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    _add_global(parser)
    _add_legacy_flags(parser)

    sub = parser.add_subparsers(dest="cmd", metavar="<command>")

    p_scan = sub.add_parser("scan",   help="One-shot network scan")
    p_scan.add_argument("--auto-cut", action="store_true",
                        help="Run an ARP cut on hosts marked as untrusted.")
    p_scan.add_argument("--profile", choices=("quick", "standard", "deep"), default=None,
                        help="Scan depth: quick (top 100 + IoT), standard (top 1000 + NSE),\n"
                             "or deep (+ 1-1024 + curated UDP as root + NSE).")
    p_scan.add_argument("--target", default=None,
                        help="Target IP, comma-separated IPs, or CIDR (private ranges by default).")
    p_scan.add_argument("--allow-public", action="store_true",
                        help="Allow scanning non-private IPv4 addresses with --target.")

    p_daemon = sub.add_parser("daemon", help="Daemon mode (continuous scanning)")
    p_daemon.add_argument("--auto-cut", action="store_true",
                          help="Run an ARP cut on hosts marked as untrusted.")
    p_daemon.add_argument("--profile", choices=("quick", "standard", "deep"), default=None,
                          help="Scan depth: quick, standard or deep.")

    sub.add_parser("hunt", help="Look up exploits for the latest scan")

    p_dash = sub.add_parser("dashboard", help="Start the web dashboard (Flask)")
    p_dash.add_argument("--expose", action="store_true",
                        help="Bind 0.0.0.0 (LAN) instead of 127.0.0.1.")

    sub.add_parser("reports", help="List saved reports")

    p_guardlog = sub.add_parser("guard-log", help="Show the ARP-cut audit journal")
    p_guardlog.add_argument("--limit", type=int, default=50,
                            help="How many recent events to show (default 50).")

    p_cve = sub.add_parser("cve", aliases=["cve-watch"], help="Monitor CVEs")
    p_cve.add_argument("--all-time", action="store_true",
                       help="Full audit: match the detected versions against CVEs of any\n"
                            "publication date, not only those from the last 120 days.")

    p_wifi = sub.add_parser("wifi", help="Audit 802.11 Wi-Fi security posture")
    p_wifi.add_argument("--iface", default=None,
                        help="Wireless interface (default: active route interface).")

    p_audit = sub.add_parser("audit", help="Full audit (Wi-Fi + scan + CVE + Hunter + export)")
    p_audit.add_argument("--profile", choices=("quick", "standard", "deep"), default="standard",
                         help="Scan depth (default: standard).")
    p_audit.add_argument("--target", default=None,
                         help="Target IP, comma-separated IPs, or CIDR (private ranges by default).")
    p_audit.add_argument("--allow-public", action="store_true",
                         help="Allow scanning non-private IPv4 addresses with --target.")
    p_audit.add_argument("--recent-cve", action="store_true",
                         help="Only match CVEs from the last 120 days (default: all-time).")
    p_audit.add_argument("--format", choices=("both", "html", "md", "json", "all"),
                         default="both",
                         help="Report format to export (default: both = HTML + Markdown).")

    p_export = sub.add_parser("export", help="Export an audit report (HTML/Markdown/JSON)")
    p_export.add_argument("--format", choices=("both", "html", "md", "json", "all"),
                          default="both",
                          help="Output format (default: both = HTML + Markdown).")
    p_export.add_argument("--scan-id", type=int, default=None,
                          help="Scan ID to export (default: latest scan).")

    p_spoof = sub.add_parser("spoof", help="ARP-spoof a single IP")
    p_spoof.add_argument("victim",  metavar="VICTIM_IP")
    p_spoof.add_argument("gateway", metavar="GATEWAY_IP")
    p_spoof.add_argument("--iface", default=None,
                         help="Interface (default: active route interface).")

    p_deauth = sub.add_parser("deauth", help="802.11 deauthentication")
    p_deauth.add_argument("target",  metavar="TARGET_MAC",
                          help="Victim MAC or 'broadcast'.")
    p_deauth.add_argument("bssid",   metavar="BSSID")
    p_deauth.add_argument("--iface", required=True, help="Monitor-mode interface.")
    p_deauth.add_argument("--channel", type=int, default=None,
                          help="Lock to a fixed 802.11 channel (default: hop 1/6/11).")
    p_deauth.add_argument("--count",   type=int, default=0,
                          help="Frames to send (0 = unlimited).")

    p_db = sub.add_parser("db", help="Database maintenance")
    sub_db = p_db.add_subparsers(dest="db_cmd", metavar="<action>")
    p_purge = sub_db.add_parser("purge", help="Delete old scans.")
    p_purge.add_argument("--days", type=int, default=_DEFAULT_RETENTION_DAYS,
                         help=f"Retention in days (default {_DEFAULT_RETENTION_DAYS}).")

    return parser


def parse_args() -> argparse.Namespace:
    parser = _build_parser()
    args = parser.parse_args()
    _log_configure(verbose=args.verbose, quiet=args.quiet)
    return args


# ══════════════════════════════════════════════════════════════════
#  Dispatch
# ══════════════════════════════════════════════════════════════════

def _run_scan(
    auto_cut: bool,
    profile: str | None = None,
    target: str | None = None,
    allow_public: bool = False,
) -> None:
    from droidnet.core.markup import esc
    from droidnet.modules.sentinel import run_sentinel

    kwargs: dict = {"interactive": True, "auto_cut": auto_cut}
    if profile:
        kwargs["profile"] = profile
    if target:
        kwargs["target"] = target
    if allow_public:
        kwargs["allow_public"] = True
    try:
        run_sentinel(**kwargs)
    except ValueError as exc:
        rprint(f"[red][✗] {esc(exc)}[/red]")


def _run_daemon(auto_cut: bool, profile: str | None = None) -> None:
    from droidnet.modules.sentinel import run_sentinel

    kwargs: dict = {"interactive": False, "auto_cut": auto_cut}
    if profile:
        kwargs["profile"] = profile
    run_sentinel(**kwargs)


def _run_hunt() -> None:
    from droidnet.modules.hunter import run_hunter
    run_hunter()


def _run_dashboard(expose: bool) -> None:
    from droidnet.web.dashboard import app, _print_startup_banner
    host = "0.0.0.0" if expose else "127.0.0.1"
    _print_startup_banner(host=host)
    app.run(host=host, port=5000, debug=False, use_reloader=False)


def _run_reports() -> None:
    from droidnet.cli.menu import list_reports
    list_reports()


def _run_guard_log(limit: int) -> None:
    from droidnet.cli.menu import show_guard_log
    show_guard_log(limit)


def _run_cve(all_time: bool = False) -> None:
    from droidnet.modules.cve_watcher import run_cve_watcher
    run_cve_watcher(days_back=None if all_time else 120, show_history=True)


def _run_wifi(iface: str | None = None) -> None:
    from droidnet.modules.wifi_recon import run_wifi_recon
    run_wifi_recon(iface=iface)


def _run_audit(
    profile: str = "standard",
    target: str | None = None,
    allow_public: bool = False,
    recent_cve: bool = False,
    fmt: str = "both",
) -> None:
    from droidnet.core.markup import esc
    from droidnet.modules.auditor import run_full_audit
    try:
        run_full_audit(
            profile=profile,
            target=target,
            allow_public=allow_public,
            all_time_cve=not recent_cve,
            export_format=fmt,
        )
    except ValueError as exc:
        rprint(f"[red][✗] {esc(exc)}[/red]")


def _run_export(fmt: str = "both", scan_id: int | None = None) -> None:
    from droidnet.core.markup import esc
    from droidnet.modules.exporter import export_audit_report
    try:
        export_audit_report(fmt=fmt, scan_id=scan_id)
    except ValueError as exc:
        rprint(f"[red][✗] {esc(exc)}[/red]")


def _run_spoof(victim: str, gateway: str, iface: str | None) -> bool:
    if not check_root():
        rprint("[red][✗] Root privileges required.[/red]")
        return True
    from droidnet.modules.spoofer import poison
    poison(victim, gateway, iface or get_default_iface())
    return True


def _run_deauth(target: str, bssid: str, iface: str,
                channel: int | None, count: int) -> bool:
    if not check_root():
        rprint("[red][✗] Root privileges required.[/red]")
        return True
    from droidnet.core.markup import esc
    from droidnet.modules.deauther import deauth_target, BROADCAST
    mac = BROADCAST if target.lower() == "broadcast" else target
    try:
        deauth_target(mac, bssid, iface, count=count, channel=channel)
    except ValueError as exc:
        rprint(f"[red][✗] {esc(exc)}[/red]")
    return True


def _run_db_purge(days: int) -> None:
    from droidnet.core.database import init_db, purge_old_scans
    from droidnet.modules.cve_watcher import prune_nvd_cache
    init_db()
    pruned_cache = prune_nvd_cache()
    if days <= 0:
        rprint("[yellow][-] Retention disabled (days <= 0); no scans purged.[/yellow]")
    else:
        deleted = purge_old_scans(days)
        rprint(f"[green][+][/green] Purged {deleted} scans older than {days} days.")
    if pruned_cache:
        rprint(f"[dim][*] Removed {pruned_cache} stale NVD cache file(s).[/dim]")


def _legacy_warn(flag: str, replacement: str) -> None:
    rprint(f"[yellow][!][/yellow] {flag} is deprecated; use: [cyan]{replacement}[/cyan]")


def handle_args(args: argparse.Namespace) -> bool:
    """
    Dispatch the action that matches the subcommand or legacy flags.

    Returns True if anything was handled (caller should not start the menu).
    """
    # ── Subcommand path (preferred) ──────────────────────────────
    cmd = getattr(args, "cmd", None)
    if cmd == "scan":
        _run_scan(args.auto_cut, profile=args.profile,
                  target=args.target, allow_public=args.allow_public)
        return True
    if cmd == "daemon":
        _run_daemon(args.auto_cut, profile=args.profile)
        return True
    if cmd == "hunt":
        _run_hunt()
        return True
    if cmd == "dashboard":
        _run_dashboard(args.expose)
        return True
    if cmd == "reports":
        _run_reports()
        return True
    if cmd == "guard-log":
        _run_guard_log(args.limit)
        return True
    if cmd in ("cve", "cve-watch"):
        _run_cve(args.all_time)
        return True
    if cmd == "wifi":
        _run_wifi(args.iface)
        return True
    if cmd == "audit":
        _run_audit(
            profile=args.profile,
            target=args.target,
            allow_public=args.allow_public,
            recent_cve=args.recent_cve,
            fmt=args.format,
        )
        return True
    if cmd == "export":
        _run_export(fmt=args.format, scan_id=args.scan_id)
        return True
    if cmd == "spoof":
        return _run_spoof(args.victim, args.gateway, args.iface)
    if cmd == "deauth":
        return _run_deauth(args.target, args.bssid, args.iface,
                           args.channel, args.count)
    if cmd == "db":
        if getattr(args, "db_cmd", None) == "purge":
            _run_db_purge(args.days)
        else:
            rprint("[yellow]Usage: droidnet db purge [--days N][/yellow]")
        return True

    # ── Legacy flag path (back-compat) ───────────────────────────
    if args.scan:
        _legacy_warn("--scan", "droidnet scan [--auto-cut]")
        _run_scan(args.auto_cut)
        return True
    if args.daemon:
        _legacy_warn("--daemon", "droidnet daemon [--auto-cut]")
        _run_daemon(args.auto_cut)
        return True
    if args.hunt:
        _legacy_warn("--hunt", "droidnet hunt")
        _run_hunt()
        return True
    if args.dashboard:
        _legacy_warn("--dashboard", "droidnet dashboard [--expose]")
        _run_dashboard(args.expose)
        return True
    if args.reports:
        _legacy_warn("--reports", "droidnet reports")
        _run_reports()
        return True
    if args.cve_watch:
        _legacy_warn("--cve-watch", "droidnet cve")
        _run_cve()
        return True
    if args.spoof:
        _legacy_warn("--spoof",
                     "droidnet spoof <VICTIM> <GATEWAY> [--iface IFACE]")
        if len(args.spoof) < 2:
            rprint("[red][✗] --spoof needs at least <VICTIM_IP> <GATEWAY_IP>.[/red]")
            return True
        iface = args.spoof[2] if len(args.spoof) > 2 else None
        return _run_spoof(args.spoof[0], args.spoof[1], iface)
    if args.deauth:
        _legacy_warn("--deauth",
                     "droidnet deauth <MAC|broadcast> <BSSID> --iface IFACE")
        return _run_deauth(args.deauth[0], args.deauth[1], args.deauth[2],
                           channel=None, count=0)

    return False
