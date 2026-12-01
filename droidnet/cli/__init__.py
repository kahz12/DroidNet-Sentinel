"""DroidNet Sentinel CLI package."""

from rich import print as rprint

from droidnet.cli.args import parse_args, handle_args
from droidnet.cli.menu import print_banner, interactive_menu


# Lightweight read-only / maintenance commands that do not need the host
# environment & network-interface capability probe at startup.
_SKIP_PROBE_CMDS = frozenset({"reports", "guard-log", "export", "db"})


def main() -> None:
    """Entry point for both `python main.py` and the installed `droidnet` CLI."""
    # Parse before the banner: -h/--help and usage errors make argparse print
    # and exit here, so the banner and environment probe never land in front
    # of the help text. A normal run falls through and shows the banner.
    args = parse_args()
    cmd = getattr(args, "cmd", None)
    skip_probe = cmd in _SKIP_PROBE_CMDS or (cmd is None and getattr(args, "reports", False))
    print_banner(probe=not skip_probe)
    try:
        if not handle_args(args):
            interactive_menu()
    except KeyboardInterrupt:
        # Ctrl+C and, via core.guard, SIGTERM/SIGHUP all land here once the
        # scanner's own `finally` blocks have restored any ARP tables. Exit
        # quietly with status 0 so a service manager sees a clean stop rather
        # than a traceback.
        rprint("\n[dim]DroidNet Sentinel stopped.[/dim]")


__all__ = ["parse_args", "handle_args", "print_banner", "interactive_menu", "main"]
