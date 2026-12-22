"""
System capabilities analyser.

Evaluates the host environment to determine which modules and tools
are available. Works on both Android (Termux) and Linux PC.
"""

import importlib.util

from rich.console import Console

from droidnet import config
from droidnet.platform.utils import (
    is_termux,
    get_platform_name,
    check_root,
    get_available_tools,
    get_default_iface,
    has_command,
)

console = Console()


def _scapy_available() -> bool:
    """Return True if the scapy package is installed (fast spec check, no import)."""
    return importlib.util.find_spec("scapy") is not None


def evaluate_system() -> dict:
    """
    Probe what this host offers the modules: platform, privileges, the
    active network interface and which external tools are installed.

    Returns:
        dict with keys:
            platform_name        – "Android (Termux)" or "Linux"
            is_termux            – bool
            is_root              – bool
            raw_sockets_enabled  – bool (requires root)
            monitor_mode_capable – bool (requires root + iw)
            scapy_available      – bool (optional Python package for Deauther / Spoofer fallback)
            default_iface        – str
            tools                – dict[str, bool]
    """
    is_root = check_root()

    return {
        "platform_name":        get_platform_name(),
        "is_termux":            is_termux(),
        "is_root":              is_root,
        "raw_sockets_enabled":  is_root,
        "monitor_mode_capable": is_root and has_command("iw"),
        "scapy_available":      _scapy_available(),
        "default_iface":        get_default_iface(),
        "tools":                get_available_tools(),
    }


def display_capabilities(env_state: dict) -> None:
    """
    Render the system state to the terminal using Rich.

    Args:
        env_state: dict returned by evaluate_system().
    """
    console.print("\n[bold cyan][*] Probing operating environment...[/bold cyan]")
    console.print(f"  [+] Platform   : [bold green]{env_state['platform_name']}[/bold green]")
    console.print(f"  [+] Interface  : [cyan]{env_state['default_iface']}[/cyan]")

    if env_state["is_root"]:
        console.print("  [+] Privilege  : [bold red]ROOT[/bold red]")
    else:
        console.print("  [+] Privilege  : [bold yellow]Standard user (limited)[/bold yellow]")

    console.print("\n[bold white]  Modules:[/bold white]")

    # Each module reports one of three states:
    #   "ok"       — fully available, no note.
    #   "degraded" — runs in a reduced mode; the note says which.
    #   "missing"  — cannot run; the note says what it needs.
    # Hunter and Spoofer have degraded modes: Hunter falls back to Vulners or
    # the offline Exploit-DB catalogue when searchsploit is absent, and Spoofer
    # falls back to Scapy when arpspoof (dsniff) is absent.
    has = env_state["tools"].get
    has_nmap     = has("nmap", False)
    has_arpspoof = has("arpspoof", False)
    has_iw       = has("iw", False)
    has_wifi_tool = has_iw or has("nmcli", False) or has("termux-wifi-scaninfo", False)
    has_scapy    = bool(env_state.get("scapy_available", False))

    hunter = "ok" if has("searchsploit", False) else "degraded"
    hunter_note = ("no searchsploit: Vulners API" if config.get_vulners_api_key() else
                   "no searchsploit: Exploit-DB catalogue, downloaded on first use")

    def requires(*needs: tuple[str, bool]) -> str:
        """Name only the requirements still unmet, so an installed tool is not asked for."""
        return "Requires " + " + ".join(label for label, met in needs if not met)

    if env_state["raw_sockets_enabled"] and has_arpspoof:
        spoofer_state, spoofer_note = "ok", ""
    elif env_state["raw_sockets_enabled"] and has_scapy:
        spoofer_state, spoofer_note = "degraded", "no arpspoof: Scapy fallback"
    else:
        spoofer_state = "missing"
        spoofer_note = requires(
            ("root", env_state["raw_sockets_enabled"]),
            ("arpspoof (or scapy)", has_arpspoof or has_scapy),
        )

    deauther_ok = env_state["monitor_mode_capable"] and has_scapy
    deauther_note = requires(
        ("root", env_state["is_root"]),
        ("iw", has_iw),
        ("scapy", has_scapy),
        # Monitor mode stays listed when deauther is unavailable: the probe
        # cannot verify chipset support until monitor mode is activated.
        ("monitor mode", env_state["monitor_mode_capable"]),
    )

    modules = [
        ("Sentinel (Network scan)",
         "ok" if has_nmap else "missing",
         "" if has_nmap else "Requires nmap"),
        ("Wi-Fi Recon (802.11 audit)",
         "ok" if has_wifi_tool else "missing",
         "" if has_wifi_tool else "Requires iw or nmcli"),
        ("Hunter (Exploit lookup)",    hunter,   hunter_note),
        ("CVE Watcher (NVD lookup)",   "ok",     ""),
        ("Dashboard (Command Center)", "ok",     ""),
        ("Spoofer (ARP MitM)",         spoofer_state, spoofer_note),
        ("Deauther (802.11 DoS)",
         "ok" if deauther_ok else "missing",
         deauther_note),
    ]

    marks = {"ok": "[green]+[/green]", "degraded": "[yellow]~[/yellow]", "missing": "[red]x[/red]"}
    for name, state, note in modules:
        suffix = f" [dim]({note})[/dim]" if state != "ok" else ""
        console.print(f"    {marks[state]} {name}{suffix}")

    console.print("\n[bold white]  Tools:[/bold white]")
    tools = env_state["tools"]
    # A missing tool whose job an installed one already does is not a gap.
    # nmcli and iw both read the Wi-Fi network name; iw also enables monitor
    # mode for the Deauther, so only nmcli can be covered this way.
    covered_by = {"nmcli": "iw"}
    for tool, available in tools.items():
        alternative = covered_by.get(tool)
        if available:
            console.print(f"    [green]+[/green] {tool}")
        elif alternative and tools.get(alternative):
            console.print(f"    [yellow]~[/yellow] {tool} [dim](not needed: {alternative} in use)[/dim]")
        else:
            console.print(f"    [red]x[/red] [dim]{tool}[/dim]")


if __name__ == "__main__":
    display_capabilities(evaluate_system())
