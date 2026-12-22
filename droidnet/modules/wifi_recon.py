"""
802.11 Wi-Fi Reconnaissance & Security Posture Module.

Audits the wireless layer without requiring monitor mode:
    - Encryption suite: OPEN, WEP, WPA, WPA2, WPA2/WPA3, WPA3, OWE, 802.1X
    - Pairwise cipher hygiene (flags deprecated TKIP)
    - PMF / 802.11w (Management Frame Protection): tells whether 802.11 deauth
      frames will be honoured or dropped by the AP
    - WPS state (enabled vs locked vs disabled)
    - Evil Twin / downgrade detection (same SSID advertised by multiple BSSIDs
      with weaker encryption)

Sources:
    - Android (Termux): ``termux-wifi-scaninfo`` (+ ``termux-wifi-connectioninfo``)
    - Linux: ``iw dev <iface> scan`` (root) or ``iw dev <iface> scan dump``
      (works without root from the kernel's cfg80211 cache), with fallback to
      ``nmcli -t ... dev wifi list``.
"""

import json
import os
import re
import subprocess
from datetime import datetime, timezone

from rich import print as rprint
from rich.console import Console
from rich.table import Table
from rich.text import Text

from droidnet.core.database import init_db, save_wifi_audit
from droidnet.core.logger import get_logger
from droidnet.core.markup import esc
from droidnet.platform.utils import (
    _split_nmcli_fields,
    _unescape_iw_ssid,
    check_root,
    get_default_iface,
    has_command,
    is_termux,
    resolve_command,
)

log = get_logger(__name__)
console = Console(emoji=False)

# Minimum terminal width to show the free-form Notes column without crushing
# BSSID / Channel / Risk into truncated slivers.
_WIFI_NOTES_MIN_WIDTH = 125

_BSS_HEADER = re.compile(
    r"^BSS\s+([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\b(.*)$"
)
_FREQ_RE     = re.compile(r"^\s*freq:\s*([0-9.]+)")
_SIGNAL_RE   = re.compile(r"^\s*signal:\s*(-?[0-9.]+)\s*dBm")
_CAP_RE      = re.compile(r"^\s*capability:\s*(.*)$")
_SSID_RE     = re.compile(r"^\s*SSID:\s*(.*)$")
_DS_CHAN_RE  = re.compile(r"^\s*DS Parameter set:\s*channel\s+(\d+)")
_PRI_CHAN_RE = re.compile(r"^\s*\*\s*primary channel:\s*(\d+)")
_HEX_CAP_RE  = re.compile(r"\(0x([0-9A-Fa-f]+)\)")
_CIPHER_RE   = re.compile(r"(?<![A-Z0-9-])(?:CCMP-256|GCMP-256|GCMP|CCMP|TKIP|WEP)(?![A-Z0-9-])")
_WPS_CAP_RE  = re.compile(r"\[WPS(?:\]|-)")

# Security strength rank used to detect downgrade / Evil Twin candidates.
_SECURITY_RANK = {
    "OPEN":      0,
    "WEP":       1,
    "WPA":       2,
    "WPA2":      3,
    "802.1X":    4,
    "OWE":       4,
    "WPA2/WPA3": 4,
    "WPA3":      5,
}

_RISK_STYLES = {
    "CRITICAL": "[bold red]CRITICAL[/bold red]",
    "MEDIUM":   "[bold yellow]MEDIUM[/bold yellow]",
    "LOW":      "[bold blue]LOW[/bold blue]",
    "MINIMAL":  "[bold green]MINIMAL[/bold green]",
}


def format_signal(signal: float | int | None) -> str:
    """Format AP signal strength: negative values as dBm, positive values (nmcli) as %."""
    if signal is None:
        return "—"
    value = float(signal)
    if value > 0:
        return f"{value:.0f}%"
    return f"{value:.0f} dBm"


def _safe_float(value) -> float | None:
    if value is None:
        return None
    try:
        return float(value)
    except (ValueError, TypeError):
        return None


def freq_to_channel(freq_mhz: float | int | None) -> int | None:
    """Convert an IEEE 802.11 centre frequency in MHz to its channel number."""
    parsed = _safe_float(freq_mhz)
    if parsed is None:
        return None
    f = round(parsed)
    if 2412 <= f <= 2472 and (f - 2407) % 5 == 0:
        return (f - 2407) // 5
    if f == 2484:
        return 14
    if 5000 < f <= 5900 and (f - 5000) % 5 == 0:
        return (f - 5000) // 5
    if 5955 <= f <= 7115 and (f - 5950) % 5 == 0:
        return (f - 5950) // 5
    return None


def _parse_iw_bss(bssid: str, header_tail: str, lines: list[str]) -> dict:
    """Parse one BSS block emitted by ``iw dev <iface> scan [dump]``."""
    associated = "associated" in header_tail.lower()
    ssid = ""
    freq: float | None = None
    channel: int | None = None
    signal: float | None = None
    has_privacy = False
    has_rsn = False
    has_wpa = False
    ciphers: list[str] = []
    auth_suites: set[str] = set()
    pmf = "disabled"
    wps = "disabled"

    section: str | None = None

    for raw in lines:
        stripped = raw.strip()
        if not stripped:
            continue

        # Detect top-level IE sections (single leading tab in iw output).
        if raw.startswith("\t") and not raw.startswith("\t\t") and not stripped.startswith("*"):
            if stripped.startswith("RSN:"):
                section = "rsn"
                has_rsn = True
            elif stripped.startswith("WPA:"):
                section = "wpa"
                has_wpa = True
            elif stripped.startswith("WPS:"):
                section = "wps"
                if wps == "disabled":
                    wps = "enabled"
            else:
                section = None

        if m := _SSID_RE.match(raw):
            ssid = _unescape_iw_ssid(m.group(1))
        elif m := _FREQ_RE.match(raw):
            parsed_freq = _safe_float(m.group(1))
            if parsed_freq is not None:
                freq = parsed_freq
        elif m := _SIGNAL_RE.match(raw):
            parsed_signal = _safe_float(m.group(1))
            if parsed_signal is not None:
                signal = parsed_signal
        elif m := _CAP_RE.match(raw):
            has_privacy = "Privacy" in m.group(1)
        elif (m := _DS_CHAN_RE.match(raw)) or (channel is None and (m := _PRI_CHAN_RE.match(raw))):
            channel = int(m.group(1))

        if section in ("rsn", "wpa"):
            low = stripped.lower()
            if "pairwise ciphers:" in low:
                tail = stripped.split(":", 1)[1].upper()
                for name in _CIPHER_RE.findall(tail):
                    if name not in ciphers:
                        ciphers.append(name)
            elif "authentication suites:" in low:
                tail = stripped.split(":", 1)[1].upper()
                if "SAE" in tail:
                    auth_suites.add("SAE")
                if "PSK" in tail:
                    auth_suites.add("PSK")
                if "802.1X" in tail or "EAP" in tail:
                    auth_suites.add("802.1X")
                if "OWE" in tail:
                    auth_suites.add("OWE")
            elif section == "rsn" and "capabilities:" in low:
                if "mfp-required" in low:
                    pmf = "required"
                elif "mfp-capable" in low and pmf != "required":
                    pmf = "optional"
                elif m := _HEX_CAP_RE.search(stripped):
                    bits = int(m.group(1), 16)
                    if bits & 0x0040:
                        pmf = "required"
                    elif bits & 0x0080 and pmf != "required":
                        pmf = "optional"
        elif (
            section == "wps"
            and "ap setup locked:" in stripped.lower()
            and "0x01" in stripped.lower()
        ):
            wps = "locked"

    if channel is None:
        channel = freq_to_channel(freq)

    if has_rsn:
        if "SAE" in auth_suites and "PSK" in auth_suites:
            security = "WPA2/WPA3"
        elif "SAE" in auth_suites:
            security = "WPA3"
        elif "OWE" in auth_suites:
            security = "OWE"
        elif "802.1X" in auth_suites:
            security = "802.1X"
        else:
            security = "WPA2"
    elif has_wpa:
        security = "WPA"
    elif has_privacy:
        security = "WEP"
    else:
        security = "OPEN"

    return {
        "bssid":      bssid.upper(),
        "ssid":       ssid,
        "channel":    channel,
        "freq":       freq,
        "signal":     signal,
        "security":   security,
        "ciphers":    ciphers,
        "pmf":        pmf,
        "wps":        wps,
        "associated": associated,
    }


def parse_iw_scan(stdout: str) -> list[dict]:
    """Parse ``iw dev <iface> scan`` / ``scan dump`` output into AP dicts."""
    aps: list[dict] = []
    current_bssid: str | None = None
    current_tail = ""
    buf: list[str] = []

    for line in stdout.splitlines():
        match = _BSS_HEADER.match(line)
        if match:
            if current_bssid is not None:
                aps.append(_parse_iw_bss(current_bssid, current_tail, buf))
            current_bssid = match.group(1)
            current_tail = match.group(2)
            buf = []
        elif current_bssid is not None:
            buf.append(line)

    if current_bssid is not None:
        aps.append(_parse_iw_bss(current_bssid, current_tail, buf))
    return aps


def parse_nmcli_wifi(stdout: str) -> list[dict]:
    """Parse ``nmcli -t -f IN-USE,BSSID,SSID,CHAN,SIGNAL,SECURITY,WPA-FLAGS,RSN-FLAGS dev wifi list``."""
    aps: list[dict] = []
    for line in stdout.splitlines():
        if not line.strip():
            continue
        parts = _split_nmcli_fields(line)
        if len(parts) < 6:
            continue
        in_use, bssid, ssid, raw_chan, raw_sig, raw_sec = parts[:6]
        flags = " ".join(parts[6:8]).upper()
        if not bssid:
            continue
        try:
            channel = int(raw_chan)
        except ValueError:
            channel = None
        try:
            # nmcli reports 0..100%; store negative dBm estimate only if signed,
            # otherwise keep the numeric value.
            signal = float(raw_sig)
        except ValueError:
            signal = None

        sec_up = raw_sec.upper()
        if "WPA3" in sec_up and "WPA2" in sec_up:
            security = "WPA2/WPA3"
        elif "WPA3" in sec_up or "SAE" in sec_up:
            security = "WPA3"
        elif "802.1X" in sec_up:
            security = "802.1X"
        elif "WPA2" in sec_up:
            security = "WPA2"
        elif "WPA1" in sec_up or "WPA" in sec_up:
            security = "WPA"
        elif "WEP" in sec_up:
            security = "WEP"
        else:
            security = "OPEN"

        ciphers = [c for c in ("CCMP", "TKIP") if c in flags]
        pmf = "required" if security == "WPA3" else "disabled"
        aps.append({
            "bssid":      bssid.upper(),
            "ssid":       ssid,
            "channel":    channel,
            "freq":       None,
            "signal":     signal,
            "security":   security,
            "ciphers":    ciphers,
            "pmf":        pmf,
            "wps":        "disabled",
            "associated": in_use.strip() == "*",
        })
    return aps


def parse_termux_scan(stdout: str, associated_bssid: str | None = None) -> list[dict]:
    """Parse ``termux-wifi-scaninfo`` JSON output into AP dicts."""
    try:
        entries = json.loads(stdout)
    except ValueError:
        return []
    if not isinstance(entries, list):
        return []

    assoc_up = associated_bssid.upper() if associated_bssid else None
    aps: list[dict] = []
    for item in entries:
        if not isinstance(item, dict) or not item.get("bssid"):
            continue
        bssid = str(item["bssid"]).upper()
        caps = str(item.get("capabilities") or "").upper()
        freq = _safe_float(item.get("frequency_mhz"))
        ciphers = [c for c in ("CCMP", "TKIP") if c in caps]
        if "SAE" in caps and "PSK" in caps:
            security = "WPA2/WPA3"
        elif "SAE" in caps:
            security = "WPA3"
        elif "OWE" in caps:
            security = "OWE"
        elif "EAP" in caps:
            security = "802.1X"
        elif "WPA2" in caps or "RSN" in caps:
            security = "WPA2"
        elif "WPA" in caps:
            security = "WPA"
        elif "WEP" in caps:
            security = "WEP"
        else:
            security = "OPEN"

        pmf = "required" if ("MFPR" in caps or security == "WPA3") else (
            "optional" if "MFPC" in caps else "disabled"
        )
        wps = "enabled" if _WPS_CAP_RE.search(caps) else "disabled"
        aps.append({
            "bssid":      bssid,
            "ssid":       str(item.get("ssid") or ""),
            "channel":    freq_to_channel(freq),
            "freq":       freq,
            "signal":     _safe_float(item.get("rssi")),
            "security":   security,
            "ciphers":    ciphers,
            "pmf":        pmf,
            "wps":        wps,
            "associated": assoc_up is not None and bssid == assoc_up,
        })
    return aps


def assess_ap_posture(ap: dict, all_aps: list[dict]) -> dict:
    """Attach security posture (``risk``, ``deauth_vulnerable``, ``issues``) to *ap*."""
    issues: list[str] = []
    security = ap.get("security") or "OPEN"
    ciphers = ap.get("ciphers") or []
    pmf = ap.get("pmf") or "disabled"
    wps = ap.get("wps") or "disabled"

    deauth_vulnerable = pmf != "required" and security not in ("WPA3", "OWE")

    risk = "MINIMAL"
    if security in ("OPEN", "WEP"):
        risk = "CRITICAL"
        issues.append(f"Weak/absent encryption ({security})")
    elif security == "WPA":
        risk = "MEDIUM"
        issues.append("Deprecated WPA1 protocol")

    if "TKIP" in ciphers:
        if risk != "CRITICAL":
            risk = "MEDIUM"
        issues.append("Deprecated TKIP cipher enabled")

    if wps == "enabled":
        if risk != "CRITICAL":
            risk = "MEDIUM"
        issues.append("WPS enabled (unlocked)")
    elif wps == "locked":
        issues.append("WPS present (locked)")

    if deauth_vulnerable and security not in ("OPEN", "WEP"):
        if risk == "MINIMAL":
            risk = "LOW"
        if pmf == "optional":
            issues.append("PMF (802.11w) optional — deauth still possible on legacy clients")
        else:
            issues.append("PMF (802.11w) disabled — vulnerable to 802.11 deauth")

    # Evil Twin / security downgrade check across BSSIDs sharing the same SSID.
    ssid = ap.get("ssid") or ""
    if ssid:
        peers = [other for other in all_aps if other.get("ssid") == ssid and other.get("bssid") != ap.get("bssid")]
        if peers:
            best_peer_rank = max(_SECURITY_RANK.get(p.get("security", "OPEN"), 0) for p in peers)
            my_rank = _SECURITY_RANK.get(security, 0)
            if my_rank < best_peer_rank:
                risk = "CRITICAL"
                issues.append(
                    f"Evil Twin suspect: downgraded security ({security}) vs sibling BSSID"
                )

    return {
        **ap,
        "deauth_vulnerable": deauth_vulnerable,
        "risk":              risk,
        "issues":            issues,
    }


def scan_wifi_networks(iface: str | None = None) -> list[dict]:
    """Read nearby/associated 802.11 APs and assess each AP's security posture."""
    aps: list[dict] = []

    if is_termux():
        if has_command("termux-wifi-scaninfo"):
            assoc_bssid = None
            if has_command("termux-wifi-connectioninfo"):
                try:
                    cproc = subprocess.run(
                        ["termux-wifi-connectioninfo"],
                        capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=10,
                    )
                    assoc_bssid = json.loads(cproc.stdout or "{}").get("bssid")
                except Exception:
                    pass
            try:
                proc = subprocess.run(
                    ["termux-wifi-scaninfo"],
                    capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=15,
                )
                if proc.returncode == 0:
                    aps = parse_termux_scan(proc.stdout or "", associated_bssid=assoc_bssid)
            except Exception as exc:
                log.warning("termux-wifi-scaninfo failed: %s", exc)
    else:
        target_iface = iface or get_default_iface()
        iw = resolve_command("iw")
        if iw:
            commands = (
                [[iw, "dev", target_iface, "scan"], [iw, "dev", target_iface, "scan", "dump"]]
                if check_root()
                else [[iw, "dev", target_iface, "scan", "dump"]]
            )
            for cmd in commands:
                try:
                    proc = subprocess.run(
                        cmd, capture_output=True, text=True,
                        stdin=subprocess.DEVNULL, timeout=15,
                    )
                    if proc.returncode == 0 and proc.stdout:
                        aps = parse_iw_scan(proc.stdout)
                        if aps:
                            break
                except Exception as exc:
                    log.debug("iw wifi recon command %s failed: %s", cmd, exc)

        if not aps and has_command("nmcli"):
            try:
                nm_cmd = [
                    "nmcli", "-t", "-f",
                    "IN-USE,BSSID,SSID,CHAN,SIGNAL,SECURITY,WPA-FLAGS,RSN-FLAGS",
                    "dev", "wifi", "list",
                ]
                if iface:
                    nm_cmd.extend(["ifname", iface])
                proc = subprocess.run(
                    nm_cmd,
                    capture_output=True, text=True, stdin=subprocess.DEVNULL,
                    timeout=15, env={**os.environ, "LC_ALL": "C"},
                )
                if proc.returncode == 0 and proc.stdout:
                    aps = parse_nmcli_wifi(proc.stdout)
            except Exception as exc:
                log.debug("nmcli wifi recon failed: %s", exc)

    # Pre-index peers by SSID so Evil Twin checks run in O(N) instead of O(N^2).
    by_ssid: dict[str, list[dict]] = {}
    for ap in aps:
        s = ap.get("ssid") or ""
        if s:
            by_ssid.setdefault(s, []).append(ap)
    assessed = [assess_ap_posture(ap, by_ssid.get(ap.get("ssid") or "", [])) for ap in aps]
    assessed.sort(key=lambda a: (not a["associated"], -(a["signal"] if a["signal"] is not None else -999)))
    return assessed


def get_associated_ap_hint(iface: str | None = None) -> dict | None:
    """Return the currently associated AP posture dict (BSSID, channel, PMF), or None."""
    try:
        aps = scan_wifi_networks(iface=iface)
    except Exception:
        return None
    for ap in aps:
        if ap.get("associated"):
            return ap
    return None


def display_wifi_table(aps: list[dict]) -> None:
    """Render 802.11 reconnaissance findings as a Rich table."""
    if not aps:
        rprint("[yellow][-] No 802.11 access points reported (wired interface, or iw/nmcli unavailable).[/yellow]")
        return

    show_notes = console.width >= _WIFI_NOTES_MIN_WIDTH

    table = Table(
        title="[bold cyan]802.11 Wi-Fi Security Posture[/bold cyan]",
        show_header=True,
        header_style="bold magenta",
    )
    table.add_column("SSID",     style="white", overflow="fold")
    table.add_column("BSSID",    style="dim",   no_wrap=True)
    table.add_column("Ch",       justify="right", no_wrap=True)
    table.add_column("Signal",   justify="right", no_wrap=True)
    table.add_column("Security", style="cyan",  no_wrap=True)
    table.add_column("PMF",      no_wrap=True)
    table.add_column("WPS",      no_wrap=True)
    table.add_column("Deauth?",  justify="center", no_wrap=True)
    table.add_column("Risk",     justify="center", no_wrap=True)
    if show_notes:
        table.add_column("Notes", style="yellow")

    for ap in aps:
        ssid_raw = ap["ssid"] or "<hidden>"
        # Use Text objects for untrusted / MAC fields so Rich never interprets
        # markup tags or :AB: / :CD: emoji shortcodes inside BSSIDs or SSIDs.
        ssid_cell = (
            Text.assemble(("* ", "bold green"), (ssid_raw, "white"))
            if ap["associated"]
            else Text(ssid_raw)
        )
        ch_cell = str(ap["channel"]) if ap["channel"] is not None else "—"
        sig_cell = format_signal(ap["signal"])
        deauth_cell = "[red]Yes[/red]" if ap["deauth_vulnerable"] else "[green]No[/green]"
        risk_cell = _RISK_STYLES.get(ap["risk"], esc(ap["risk"]))
        notes = "; ".join(ap["issues"]) if ap["issues"] else "Hardened"
        row = [
            ssid_cell,
            Text(ap["bssid"]),
            ch_cell,
            sig_cell,
            Text(ap["security"]),
            Text(ap["pmf"]),
            Text(ap["wps"]),
            deauth_cell,
            risk_cell,
        ]
        if show_notes:
            row.append(Text(notes))
        table.add_row(*row)

    console.print("\n", table, "\n")
    if not show_notes:
        rprint("[dim][*] Wi-Fi issue notes hidden on narrow terminals: "
               "run `python main.py export` for full details.[/dim]")


def run_wifi_recon(iface: str | None = None) -> list[dict]:
    """Run 802.11 security reconnaissance, persist snapshot and display table."""
    init_db()
    aps = scan_wifi_networks(iface=iface)
    if aps:
        batch_id = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        save_wifi_audit(aps, batch_id)
        assoc = next((ap.get("ssid") for ap in aps if ap.get("associated")), None)
        safe_assoc = re.sub(r"[\r\n]+", " ", str(assoc)).strip() if assoc else "-"
        log.info(
            "wifi recon finished iface=%s aps=%d batch=%s associated=%s",
            iface or "auto", len(aps), batch_id, safe_assoc,
        )
    else:
        log.info("wifi recon finished iface=%s aps=0", iface or "auto")
    display_wifi_table(aps)
    return aps
