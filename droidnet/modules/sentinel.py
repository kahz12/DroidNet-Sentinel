"""
Core Scanner Module — network discovery, port scanning and ARP response.

Flow per cycle:
    get_wifi_info → ping_sweep → identify_devices → deep_scan
                 → add_dhcp_fingerprints → evaluate_risk → save_report
                 → display_table → cut_unknowns → send_alert

A passive DHCP listener (core.dhcp) runs alongside for the whole session.
"""

import functools
import json
import ipaddress
import re
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path

from rich           import print as rprint
from rich.console   import Console
from rich.table     import Table

from droidnet.config       import (
    CHECK_INTERVAL,
    RESCAN_HOURS,
    REPORTS_DIR,
    load_user_config,
)
from droidnet.core.database  import (
    get_scan_diff,
    init_db,
    purge_old_scans,
    record_guard_event,
    refresh_scan_host_risks,
    save_scan,
)
from droidnet.core.devices   import is_locally_administered, mdns_probe, reverse_lookup
from droidnet.core.dhcp      import DhcpListener, os_hint
from droidnet.core.guard     import terminating_signals
from droidnet.core.logger    import get_logger
from droidnet.core.markup    import esc
from droidnet.core.risk      import classify_risk, is_scan_error
from droidnet.core.notifier  import send_alert, escape_html
from droidnet.core.upnp      import cast_probe, ssdp_probe
from droidnet.platform.utils import (
    check_root,
    get_default_iface,
    get_default_gateway,
    get_local_subnet,
    get_wifi_info,
    resolve_command,
    wake_lock,
)

log = get_logger(__name__)

console = Console()


# ══════════════════════════════════════════════════════════════════
#  Risk evaluation
# ══════════════════════════════════════════════════════════════════
# Single source of truth for the port→risk mapping lives in core.risk
# (classify_risk). Here we only decorate it with Rich markup for the TUI.

_RISK_MARKUP = {
    "UNKNOWN":  "[bold yellow]UNKNOWN[/bold yellow]",
    "MINIMAL":  "[bold green]MINIMAL[/bold green]",
    "LOW":      "[bold blue]LOW[/bold blue]",   # blue — matches README + dashboard
    "MEDIUM":   "[bold yellow]MEDIUM[/bold yellow]",
    "CRITICAL": "[bold red]CRITICAL[/bold red]",
}


def evaluate_risk(ports: list[str]) -> str:
    """Return the Rich-markup version of classify_risk(ports)."""
    label = classify_risk(ports)
    return _RISK_MARKUP.get(label, esc(label))


# ══════════════════════════════════════════════════════════════════
#  Display
# ══════════════════════════════════════════════════════════════════

def _device_cell(meta: dict) -> str:
    """Device column: the model the device reported, else nmap's OUI vendor,
    else a note for a randomized MAC; then, on a second line, the operating
    system its DHCP requests revealed, when known.

    The vendor beats the note when nmap knows the prefix: a few locally
    administered prefixes are real (QEMU's 52:54:00). A randomized MAC is
    the default on modern phones, so the note is informational and never
    affects risk. The DHCP line is what still describes such a phone:
    "Randomized MAC" over "Android 14".
    """
    label = meta.get("model") or meta.get("vendor")
    if label:
        cell = esc(label)
    elif is_locally_administered(meta.get("mac")):
        cell = "[italic]Randomized MAC[/italic]"
    else:
        cell = ""
    system = meta.get("os")
    if system and (not label or system.lower() not in label.lower()):
        cell = f"{cell}\n{esc(system)}" if cell else esc(system)
    return cell or "—"


def display_results_table(
    ssid: str,
    scan_data: dict,
    metadata: dict[str, dict] | None = None,
) -> None:
    """
    Render a Rich table with scan results.

    Args:
        ssid      : Network name shown in the title.
        scan_data : {ip: [port_entries]} from deep_scan.
        metadata  : Optional {ip: {hostname, mac, vendor, model}} from
                    ping_sweep and identify_devices, to enrich the table.
    """
    metadata = metadata or {}

    table = Table(
        title        = f"[bold cyan]Sentinel audit: {esc(ssid)}[/bold cyan]",
        show_header  = True,
        header_style = "bold magenta",
    )
    table.add_column("Target (IP)",       style="dim",   width=15)
    table.add_column("Hostname",          style="white", width=18, overflow="fold")
    table.add_column("Device",            style="dim",   width=18, overflow="fold")
    table.add_column("Risk",              justify="center")
    table.add_column("Ports/Versions",    style="green")
    table.add_column("Services",          style="yellow")

    for ip, results in scan_data.items():
        meta     = metadata.get(ip, {})
        # Hostname (DHCP / mDNS), model, vendor and banners are set by the
        # devices themselves; table cells are parsed as markup, so escape them.
        ip_cell  = esc(ip)
        hostname = esc(meta.get("hostname") or "—")
        device   = _device_cell(meta)
        risk     = evaluate_risk(results)

        if not results or results == ["Shield intact"]:
            table.add_row(
                ip_cell, hostname, device, risk,
                "[blue]Closed[/blue]", "Protected device",
            )
        elif any(is_scan_error(entry) for entry in results):
            table.add_row(
                ip_cell, hostname, device, "[white]???[/white]",
                "[red]Failed[/red]", "Scan error",
            )
        else:
            parsed = [p.split() for p in results if isinstance(p, str) and p.strip()]
            ports    = "\n".join(tokens[0] for tokens in parsed)
            services = "\n".join(" ".join(tokens[2:]) for tokens in parsed)
            table.add_row(ip_cell, hostname, device, risk, esc(ports), esc(services))

    console.print("\n", table, "\n")


# ══════════════════════════════════════════════════════════════════
#  Discovery
# ══════════════════════════════════════════════════════════════════

def _parse_nmap_sn(output: str) -> dict[str, dict]:
    """Parse completed discovery XML; malformed/incomplete results raise."""
    root = ET.fromstring(output)
    finished = root.find("runstats/finished")
    if finished is None or finished.get("exit") != "success":
        raise ValueError("Incomplete Nmap discovery")
    hosts: dict[str, dict] = {}
    for host in root.findall("host"):
        status = host.find("status")
        address = host.find("address[@addrtype='ipv4']")
        if status is None or status.get("state") != "up" or address is None:
            continue
        ip = str(ipaddress.IPv4Address(address.get("addr")))
        name = host.find("hostnames/hostname")
        mac = host.find("address[@addrtype='mac']")
        hosts[ip] = {"hostname": name.get("name") if name is not None else None,
                     "mac": mac.get("addr") if mac is not None else None,
                     "vendor": mac.get("vendor") if mac is not None else None}
    return hosts


def _run_nmap_sn(args: list[str]) -> tuple[int, str]:
    """Run an nmap discovery command. Returns (returncode, stdout)."""
    try:
        proc = subprocess.run(
            args, capture_output=True, text=True, timeout=180,
            stdin=subprocess.DEVNULL,
        )
        if proc.returncode != 0:
            log.warning("nmap discovery failed exit=%d stderr=%s",
                        proc.returncode, (proc.stderr or "").strip())
        return proc.returncode, proc.stdout
    except subprocess.TimeoutExpired:
        rprint("[yellow][-] ping_sweep timed out (180 s). Slow or very crowded network.[/yellow]")
        log.warning("nmap discovery timed out (180s)")
        return 124, ""
    except Exception as exc:
        log.warning("nmap discovery failed: %s", exc)
        return 1, ""


def ping_sweep(
    ip_address: str,
    excluded: list[str],
    subnet: str | None = None,
) -> dict[str, dict] | None:
    """
    Host discovery on the local subnet of *ip_address*.

    Detects the real interface CIDR via ``get_local_subnet`` (falling back to
    ``/24`` when unavailable or wider than ``/22``) unless *subnet* is given.

    Primary:  nmap -sn (default probes — ICMP+ARP under root, TCP otherwise).
    Fallback: nmap -PE -PA80 -PS22,80,443 -sn  (more explicit probes
              when the network filters ICMP or ARP isn't visible without root).

    Args:
        ip_address : Local IP of this device (e.g. 192.168.1.100).
        excluded   : IPs to skip (at minimum: our own IP).
        subnet     : Optional explicit CIDR to sweep instead of auto-detecting.

    Returns:
        {ip: {"hostname": ..., "mac": ..., "vendor": ...}}
    """
    target_subnet = subnet or get_local_subnet(ip_address)
    exclude_arg = ["--exclude", ",".join(excluded)] if excluded else []

    completed_empty = False
    for probes in ([], ["-PE", "-PA80", "-PS22,80,443"]):
        rc, out = _run_nmap_sn(["nmap", "-sn", "-oX", "-", *probes, target_subnet, *exclude_arg])
        if rc != 0:
            continue
        try:
            hosts = _parse_nmap_sn(out)
        except (ET.ParseError, ValueError, TypeError):
            continue
        if hosts:
            return hosts
        completed_empty = True
    # An empty successful primary remains valid even if the optional fallback
    # is unavailable. None means neither command completed a usable scan.
    return {} if completed_empty else None


def _probe_result(future, source: str) -> dict:
    """A probe's result, or {} if it was skipped or failed: names and models
    are extras, so a failing probe never costs the scan."""
    if future is None:
        return {}
    try:
        return future.result() or {}
    except Exception:
        log.exception("device identification failed source=%s", source)
        return {}


def identify_devices(metadata: dict[str, dict], my_ip: str) -> None:
    """Add names and models to *metadata* in place, from what devices say.

    Four sources run in parallel, each with a deadline of a few seconds:
      - the router's reverse DNS, which on most home routers returns the
        name each device sent over DHCP (nmap asks the system resolver,
        which on Termux is a public server that knows no LAN names);
      - mDNS asked of each host: its .local name, a model, the name its
        owner gave it;
      - UPnP descriptions found with one SSDP search: maker and model;
      - the description Google Cast devices serve on port 8008, for the
        Chromecasts and Google TVs that answer neither mDNS nor SSDP.

    A hostname nmap found is kept; otherwise the router's, then the mDNS
    host name, then the owner's name for the device (mDNS, then UPnP, then
    Cast). The model is taken in that same source order. None of it needs
    root, and a source that fails or is not there adds nothing.
    """
    ips = list(metadata)
    if not ips:
        return
    missing = [ip for ip in ips if not metadata[ip].get("hostname")]
    gateway = get_default_gateway(my_ip) if missing else None
    with ThreadPoolExecutor(max_workers=4) as pool:
        router = pool.submit(reverse_lookup, missing, gateway) if gateway else None
        mdns   = pool.submit(mdns_probe, ips)
        ssdp   = pool.submit(ssdp_probe, my_ip, ips)
        cast   = pool.submit(cast_probe, ips)
        router_names = _probe_result(router, "router-dns")
        mdns_hints   = _probe_result(mdns, "mdns")
        upnp_hints   = _probe_result(ssdp, "ssdp")
        cast_hints   = _probe_result(cast, "cast")

    for ip, meta in metadata.items():
        # Most specific first: mDNS names the exact model ("Google Nest
        # Mini"); a UPnP or Cast description often names only the product line.
        sources = (mdns_hints.get(ip, {}), upnp_hints.get(ip, {}), cast_hints.get(ip, {}))
        meta["model"] = next((s["model"] for s in sources if s.get("model")), None)
        if not meta.get("hostname"):
            meta["hostname"] = (router_names.get(ip) or sources[0].get("hostname")
                                or next((s["name"] for s in sources if s.get("name")), None))
    log.info("device identification hosts=%d router_names=%d mdns=%d upnp=%d cast=%d",
             len(ips), len(router_names), len(mdns_hints), len(upnp_hints), len(cast_hints))


def add_dhcp_fingerprints(metadata: dict[str, dict], listener: DhcpListener | None) -> None:
    """Add what passive DHCP listening learnt about each host, in place.

    meta["os"] gets the operating-system hint from the host's latest DHCP
    request (see core.dhcp.os_hint), and the hostname it announced (option
    12) fills the Hostname column when no other source named the host.
    """
    if listener is None or not listener.running:
        return
    matched = 0
    for ip, meta in metadata.items():
        request = listener.lookup(meta.get("mac"), ip)
        if request is None:
            continue
        matched += 1
        # Only record an OS when the fingerprint actually yields one. Writing
        # meta["os"] = None for an unknown hint leaves a key present-but-None,
        # which a consumer that tests `"os" in meta` would misread as "known".
        os_guess = os_hint(request)
        if os_guess:
            meta["os"] = os_guess
        if not meta.get("hostname") and request.hostname:
            meta["hostname"] = request.hostname
    log.info("dhcp fingerprints clients=%d matched=%d", len(listener.clients()), matched)


_DEEP_SCAN_WORKERS = 16

# Each host is scanned in two nmap passes with separate budgets. Port
# discovery over the top 100 TCP ports takes a second or two on a LAN host.
# Version detection is the slow part: services that never answer nmap's
# probes make every probe wait out its timeout — a home router's two HTTP
# ports took 124 s — so it gets a much larger budget of its own.
_PORT_SCAN_TIMEOUT    = 120
_VERSION_SCAN_TIMEOUT = 300

# Port states that mean "nothing answers here": closed ports reply with a
# reset, filtered ones are dropped by a firewall. Either way the port exposes
# no service to this network.
_UNEXPOSED_STATES = {"closed", "filtered"}

SCAN_PROFILES = ("quick", "standard", "deep")

# High-value IoT, router, database and pentest TCP ports that Nmap's -F
# (top 100) — and several of which even top 1000 — omit.
_CURATED_IOT_TCP_PORTS = (
    554,    # RTSP cameras / media
    1883,   # MQTT
    2375,   # Docker API (unauthenticated)
    5555,   # Android Debug Bridge (ADB over TCP)
    5683,   # CoAP
    5985,   # WinRM HTTP
    5986,   # WinRM HTTPS
    6379,   # Redis
    8008,   # HTTP alt / Google Cast
    8009,   # AJP / Castv2
    8080,   # HTTP proxy / admin
    8443,   # HTTPS alt
    8883,   # MQTT over TLS
    9100,   # Raw printer JetDirect
    9200,   # Elasticsearch HTTP
    27017,  # MongoDB
)

# High-value UDP services scanned in the "deep" profile when running as root.
_CURATED_UDP_PORTS = (53, 69, 123, 161, 500, 1900, 5353, 5683)

# Safe, non-brute-force NSE scripts run on open ports in "standard" and "deep".
_SAFE_NSE_SCRIPTS = (
    "http-title,ssl-cert,ftp-anon,smb2-security-mode,"
    "smb-os-discovery,mqtt-subscribe,redis-info,snmp-info"
)
_SAFE_NSE_SCRIPT_SET = frozenset(_SAFE_NSE_SCRIPTS.split(","))

# Minimum CIDR prefix accepted for explicit --target ranges (1,024 hosts max).
_MIN_TARGET_PREFIX = 22


def parse_targets(raw: str, *, allow_public: bool = False) -> tuple[list[str], list[str]]:
    """Parse a comma-separated list of IPv4 addresses or CIDRs for --target.

    Rejects public (non-RFC1918 / non-private) targets unless *allow_public* is
    True, and rejects CIDRs wider than /22 so a typo cannot sweep tens of
    thousands of addresses.

    Returns ``(explicit_ips, cidr_subnets)`` with duplicates removed in order.
    """
    tokens = [part.strip() for part in (raw or "").split(",") if part.strip()]
    if not tokens:
        raise ValueError("Target list is empty.")

    explicit_ips: list[str] = []
    cidr_subnets: list[str] = []
    seen: set[str] = set()
    for token in tokens:
        try:
            net = ipaddress.IPv4Network(token, strict=False)
        except ValueError as exc:
            raise ValueError(f"Invalid IPv4 target '{token}': {exc}") from exc
        if not allow_public and not net.is_private:
            raise ValueError(
                f"Target '{token}' is a public address; pass --allow-public to confirm."
            )
        if net.prefixlen == 32:
            ip_str = str(net.network_address)
            if ip_str not in seen:
                seen.add(ip_str)
                explicit_ips.append(ip_str)
        else:
            if net.prefixlen < _MIN_TARGET_PREFIX:
                raise ValueError(
                    f"Target CIDR '{net}' is wider than /{_MIN_TARGET_PREFIX} "
                    f"(max {1 << (32 - _MIN_TARGET_PREFIX)} addresses)."
                )
            cidr_str = str(net)
            if cidr_str not in seen:
                seen.add(cidr_str)
                cidr_subnets.append(cidr_str)
    return explicit_ips, cidr_subnets


def _is_excluded_ip(ip: str, excluded: list[str]) -> bool:
    """True when *ip* matches any IP or CIDR entry in *excluded*."""
    if not excluded:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ip in excluded
    for entry in excluded:
        try:
            if addr in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            if ip == entry:
                return True
    return False


def _discover_targets(
    explicit_ips: list[str],
    cidr_subnets: list[str],
    excluded: list[str],
) -> dict[str, dict] | None:
    """Discover hosts across explicit --target IPs and/or CIDRs.

    Explicit /32 targets are kept even if discovery probes fail to see them
    (e.g. host firewall drops ICMP/ARP), so deep_scan still probes their ports.
    Excluded IPs (including our own address) are never re-added.
    """
    discovered: dict[str, dict] = {}
    any_ok = False
    exclude_arg = ["--exclude", ",".join(excluded)] if excluded else []

    for cidr in cidr_subnets:
        found = ping_sweep(cidr.split("/", 1)[0], excluded, subnet=cidr)
        if found is not None:
            any_ok = True
            discovered.update(found)

    eligible_explicit = [ip for ip in explicit_ips if not _is_excluded_ip(ip, excluded)]
    if eligible_explicit:
        rc, out = _run_nmap_sn(["nmap", "-sn", "-oX", "-", *eligible_explicit, *exclude_arg])
        if rc == 0:
            try:
                discovered.update(_parse_nmap_sn(out))
                any_ok = True
            except (ET.ParseError, ValueError, TypeError):
                pass
        for ip in eligible_explicit:
            if ip not in discovered:
                discovered[ip] = {"hostname": None, "mac": None, "vendor": None}
        any_ok = True
    elif explicit_ips and not cidr_subnets:
        # Every explicit target was excluded — discovery succeeded with no hosts.
        any_ok = True

    return discovered if any_ok else None


def _compress_ports(ports) -> str:
    """Turn sorted integer ports into compact nmap -p notation (e.g. '21-23,53,80')."""
    ordered = sorted({int(p) for p in ports if 1 <= int(p) <= 65535})
    if not ordered:
        return ""
    ranges: list[str] = []
    start = prev = ordered[0]
    for p in ordered[1:]:
        if p == prev + 1:
            prev = p
        else:
            ranges.append(f"{start}-{prev}" if start != prev else str(start))
            start = prev = p
    ranges.append(f"{start}-{prev}" if start != prev else str(start))
    return ",".join(ranges)


@functools.cache
def _nmap_top_tcp_ports(count: int) -> tuple[int, ...]:
    """Return Nmap's *count* most frequent TCP ports from nmap-services.

    Falls back to a deterministic well-known range (1-1024) when nmap-services
    is not readable on disk.
    """
    candidates = [Path("/usr/share/nmap/nmap-services")]
    nmap_bin = resolve_command("nmap")
    if nmap_bin:
        candidates.insert(0, Path(nmap_bin).resolve().parent.parent / "share" / "nmap" / "nmap-services")

    freqs: list[tuple[float, int]] = []
    for path in candidates:
        try:
            with path.open(encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split()
                    if len(parts) >= 3 and parts[1].endswith("/tcp"):
                        try:
                            port_num = int(parts[1].split("/", 1)[0])
                            freq = float(parts[2])
                        except ValueError:
                            continue
                        freqs.append((freq, port_num))
            if freqs:
                break
        except OSError:
            continue

    if not freqs:
        return tuple(range(1, min(count, 1024) + 1))

    freqs.sort(key=lambda item: (-item[0], item[1]))
    return tuple(port for _, port in freqs[:count])


def _port_scan_args(profile: str | None, is_root: bool) -> list[str]:
    """Build pass-1 nmap arguments for *profile* (None keeps legacy '-F -T4')."""
    if profile is None:
        return ["-F", "-T4"]
    if profile == "quick":
        ports = _compress_ports((*_nmap_top_tcp_ports(100), *_CURATED_IOT_TCP_PORTS))
        return ["-T4", "-p", ports]
    if profile == "standard":
        ports = _compress_ports((*_nmap_top_tcp_ports(1000), *_CURATED_IOT_TCP_PORTS))
        return ["-T4", "-p", ports]
    if profile == "deep":
        tcp_spec = _compress_ports((*range(1, 1025), *_nmap_top_tcp_ports(1000), *_CURATED_IOT_TCP_PORTS))
        if is_root:
            udp_spec = _compress_ports(_CURATED_UDP_PORTS)
            return ["-sS", "-sU", "-T4", "-p", f"T:{tcp_spec},U:{udp_spec}"]
        return ["-T4", "-p", tcp_spec]
    raise ValueError(f"Unknown scan profile: {profile!r}")


def _summarize_nse_script(script_id: str, output: str) -> str | None:
    """Distil an NSE <script> output into a short single-line summary, or None."""
    if not script_id or not output or script_id not in _SAFE_NSE_SCRIPT_SET:
        return None
    lines = [" ".join(ln.split()) for ln in output.splitlines() if ln.strip()]
    if not lines:
        return None

    text = " ".join(lines)
    if script_id == "http-title":
        low = text.lower()
        if "site doesn't have a title" in low or low.startswith("did not follow redirect"):
            return None
        summary = lines[0]
    elif script_id == "ssl-cert":
        match = re.search(r"commonName=([^\s/,]+)", text)
        summary = f"CN={match.group(1)}" if match else lines[0]
    elif script_id == "ftp-anon":
        if "anonymous ftp login allowed" not in text.lower():
            return None
        summary = "Anonymous FTP login allowed"
    elif script_id == "smb2-security-mode":
        if "not required" in text.lower():
            summary = "signing not required"
        else:
            summary = lines[-1]
    elif script_id == "mqtt-subscribe":
        low = text.lower()
        # Only report anonymous access when mqtt-subscribe actually received
        # published topics/messages — never on auth refusals ("not authorized").
        if "publish message" not in low and "topic:" not in low:
            return None
        summary = "Anonymous MQTT subscribe allowed"
    else:
        summary = lines[0]

    # Replace brackets so "[nse: ...]" stays unambiguous and safe.
    summary = summary.replace("[", "(").replace("]", ")")[:60].strip()
    return f"{script_id}: {summary}" if summary else None


def _nmap_host(ip: str, nmap_args: list[str], timeout: int):
    """Run nmap against *ip* with XML output.

    Returns the <host> element, or an "Error: ..." marker string when nmap
    fails, the run is incomplete or the host is down. Timeouts and malformed
    XML propagate to the caller, which knows what a failure costs.
    """
    proc = subprocess.run(
        ["nmap", *nmap_args, "-oX", "-", ip],
        capture_output=True, text=True, timeout=timeout,
        stdin=subprocess.DEVNULL,
    )
    if proc.returncode != 0:
        log.warning("nmap failed ip=%s exit=%d stderr=%s", ip, proc.returncode, proc.stderr.strip())
        return "Error: nmap failed"
    root = ET.fromstring(proc.stdout)
    finished = root.find("runstats/finished")
    if finished is None or finished.get("exit") != "success":
        return "Error: incomplete scan"
    host = root.find("host")
    if host is None or host.find("status") is None or host.find("status").get("state") != "up":
        return "Error: host unreachable"
    return host


def _parse_ports(host) -> tuple[dict[str, str], list[str | None]]:
    """Open ports as {"80/tcp": "80/tcp open http nginx 1.18.0"} plus every state seen.

    Any curated NSE <script> outputs attached to an open port are appended as
    ``[nse: id: summary; ...]`` so they survive persistence and display without
    breaking CVE/Hunter banner parsing.
    """
    open_ports: dict[str, str] = {}
    states = [extra.get("state") for extra in host.findall("ports/extraports")]
    for port in host.findall("ports/port"):
        state = port.find("state")
        state_name = state.get("state") if state is not None else None
        states.append(state_name)
        if state_name != "open":
            continue
        key = f"{int(port.get('portid'))}/{port.get('protocol')}"
        service = port.find("service")
        attrs = service.attrib if service is not None else {}
        banner = " ".join(attrs.get(k, "") for k in ("product", "version")).strip()
        if attrs.get("extrainfo"):
            banner += f" ({attrs['extrainfo']})"
        nse_notes = []
        for script in port.findall("script"):
            note = _summarize_nse_script(script.get("id", ""), script.get("output", ""))
            if note:
                nse_notes.append(note)
        entry = f"{key} open {attrs.get('name', 'unknown')} {banner}".strip()
        if nse_notes:
            entry = f"{entry} [nse: {'; '.join(nse_notes)}]"
        open_ports[key] = entry
    return open_ports, states


def _with_versions(
    ip: str,
    open_ports: dict[str, str],
    *,
    use_nse: bool = False,
    no_ping: bool = False,
) -> list[str]:
    """Add product/version strings (and optional safe NSE summaries) to *open_ports*."""
    tcp_ports = [key.split("/")[0] for key in open_ports if key.endswith("/tcp")]
    udp_ports = [key.split("/")[0] for key in open_ports if key.endswith("/udp")]

    if udp_ports and tcp_ports:
        nmap_args = ["-sS", "-sU", "-sV", "-T4", "-p",
                     f"T:{','.join(tcp_ports)},U:{','.join(udp_ports)}"]
    elif udp_ports:
        nmap_args = ["-sU", "-sV", "-T4", "-p", ",".join(udp_ports)]
    else:
        nmap_args = ["-sV", "-T4", "-p", ",".join(tcp_ports)]

    if use_nse:
        nmap_args.append(f"--script={_SAFE_NSE_SCRIPTS}")
    if no_ping:
        nmap_args.append("-Pn")

    try:
        host = _nmap_host(ip, nmap_args, _VERSION_SCAN_TIMEOUT)
        if isinstance(host, str):
            raise RuntimeError(host)
        versioned, _ = _parse_ports(host)
    except Exception as exc:
        log.warning("version detection failed ip=%s (%s); keeping the port list",
                    ip, type(exc).__name__ if isinstance(exc, subprocess.TimeoutExpired) else exc)
        return list(open_ports.values())
    return [versioned.get(key, line) for key, line in open_ports.items()]


def _scan_one(
    ip: str,
    profile: str | None = None,
    no_ping: bool = False,
) -> tuple[str, list[str]]:
    """Scan one host: ports first, then versions (and optional safe NSE) on open ports.

    *no_ping* adds ``-Pn``: skip nmap's host discovery for a host already known
    to be alive. Power-saving IoT devices (smart speakers, TVs) often ignore
    discovery probes and would otherwise be reported as unreachable.
    """
    use_nse = profile in ("standard", "deep")
    try:
        pass1_args = _port_scan_args(profile, check_root())
        if no_ping:
            pass1_args = [*pass1_args, "-Pn"]
        host = _nmap_host(ip, pass1_args, _PORT_SCAN_TIMEOUT)
        if isinstance(host, str):
            return ip, [host]
        open_ports, states = _parse_ports(host)
        if open_ports:
            return ip, _with_versions(ip, open_ports, use_nse=use_nse, no_ping=no_ping)
        if states and all(state in _UNEXPOSED_STATES for state in states):
            return ip, ["Shield intact"]
        return ip, ["Error: inconclusive port states"]
    except subprocess.TimeoutExpired:
        return ip, ["Error: timeout"]
    except Exception as exc:
        log.warning("host scan failed ip=%s: %s", ip, exc)
        return ip, ["Error"]


_DEFAULT_SCAN_ONE = _scan_one


def _scan_into(
    pool: ThreadPoolExecutor,
    ips: list[str],
    results: dict,
    profile: str | None = None,
    no_ping: frozenset[str] = frozenset(),
) -> None:
    """Scan *ips* on *pool*, storing each host's lines in *results* as it finishes."""
    def submit(ip: str):
        if ip in no_ping and (profile is not None or _scan_one is _DEFAULT_SCAN_ONE):
            return pool.submit(_scan_one, ip, profile, True)
        # Pass only (ip,) when profile is None so 1-argument _scan_one callables remain compatible.
        if profile is None:
            return pool.submit(_scan_one, ip)
        return pool.submit(_scan_one, ip, profile)

    futures = [submit(ip) for ip in ips]
    for fut in as_completed(futures):
        ip, lines = fut.result()
        results[ip] = lines


def deep_scan(live_ips: list[str], profile: str | None = None) -> dict:
    """
    Port and version scan on each live IP, in parallel.

    Args:
        live_ips : Host IPv4 addresses to scan.
        profile  : ``None`` (legacy ``-F -T4``), ``"quick"``, ``"standard"``
                   or ``"deep"``.

    Returns:
        {ip: [open port lines]}, {ip: ["Shield intact"]} for closed hosts,
        or {ip: [error marker]} for hosts that failed both attempts.
    """
    if not live_ips:
        return {}

    workers = min(_DEEP_SCAN_WORKERS, len(live_ips))
    results: dict = {}
    pool = ThreadPoolExecutor(max_workers=workers)
    try:
        _scan_into(pool, live_ips, results, profile=profile)

        retry = [ip for ip, lines in results.items() if lines and is_scan_error(lines[0])]
        if retry:
            log.info("rescanning hosts that could not be assessed: %s", ", ".join(retry))
            rprint(f"[dim][*] Rescanning {len(retry)} host(s) that could not be assessed...[/dim]")
            # Hosts reported unreachable were already seen alive by discovery
            # (or named explicitly with --target): retry them without nmap's
            # host-discovery step, which sleeping IoT devices often ignore.
            unreachable = frozenset(ip for ip in retry
                                    if results[ip][0] == "Error: host unreachable")
            _scan_into(pool, retry, results, profile=profile, no_ping=unreachable)
    finally:
        pool.shutdown(wait=True, cancel_futures=True)
    return results


# ══════════════════════════════════════════════════════════════════
#  Active response
# ══════════════════════════════════════════════════════════════════

class _CutEvent(threading.Event):
    """Stop event for an ARP-cut worker thread.

    poison() calls stop_event.wait(interval) once it has verified its backend
    (arpspoof or Scapy), resolved the victim/gateway MACs and sent the first
    forged frames. Deferring the 'cut' journal entry until that first wait()
    ensures an early abort (missing tool, unreachable MAC, bad interface) is
    never recorded as an active cut or a subsequent restore.
    """

    def __init__(self, on_active) -> None:
        super().__init__()
        self.active = False
        self.ready = threading.Event()
        self._on_active = on_active

    def wait(self, timeout=None) -> bool:
        if not self.active and not self.is_set():
            self.active = True
            self._on_active()
            self.ready.set()
        return super().wait(timeout)


class AutoCutSession:
    """Own response jobs; reconcile targets and restore them before returning.

    Every job started and stopped is written to the guard journal (set
    `network` so the record names the Wi-Fi it happened on), so there is an
    audit trail of who was cut and when, independent of whether the process
    exits cleanly.
    """

    # Marker for "not currently refusing", distinct from any SSID (None
    # included). Used to dedupe the auto-cut refusal so a daemon left with an
    # empty allowlist does not append an identical "refused" row every cycle.
    _UNSET = object()

    def __init__(self):
        self.jobs: dict[tuple[str, str, str], tuple[_CutEvent, threading.Thread]] = {}
        self.network: str | None = None
        self._refused_network = AutoCutSession._UNSET

    _JOIN_TIMEOUT = 10.0

    def update(self, targets: set[tuple[str, str, str]]) -> None:
        for key in list(self.jobs):
            stop, thread = self.jobs[key]
            alive = thread.is_alive()
            if key not in targets or not alive:
                stop.set()
                thread.join(timeout=self._JOIN_TIMEOUT)
                if thread.is_alive():
                    log.warning("ARP worker did not exit within %.1fs for %s",
                                self._JOIN_TIMEOUT, key[0])
                del self.jobs[key]
                # Only a live thread that actually started poisoning sends
                # corrective ARP on its way out (poison() restores in its
                # finally). A thread that already died on its own or never
                # started poisoning never restored its victim, so journalling a
                # "restore" for it would be a false entry in the security trail.
                if alive and stop.active:
                    record_guard_event("restore", ip=key[0], network=self.network)
        for key in targets - self.jobs.keys():
            stop = _CutEvent(
                lambda ip=key[0], net=self.network: record_guard_event(
                    "cut", ip=ip, network=net, reason="not in trusted_ips"
                )
            )
            thread = threading.Thread(target=self._run, args=(key, stop))
            self.jobs[key] = stop, thread
            try:
                thread.start()
            except BaseException:
                del self.jobs[key]
                raise
            stop.ready.wait(timeout=0.5)
            if not thread.is_alive() and not stop.active:
                thread.join(timeout=self._JOIN_TIMEOUT)
                del self.jobs[key]

    @staticmethod
    def _run(key, stop):
        from droidnet.modules.spoofer import poison
        try:
            poison(*key, stop_event=stop)
        except Exception:
            log.exception("ARP response failed for %s", key[0])
        finally:
            stop.ready.set()

    def wait(self):
        while any(thread.is_alive() for _, thread in self.jobs.values()):
            time.sleep(0.2)

    def close(self):
        # Only threads still alive that actually started poisoning will send
        # corrective ARP when stopped; ones that already died or aborted early
        # never restored their victim, so they must not be journalled as
        # restored (same reasoning as update()).
        alive_jobs = [(key[0], stop) for key, (stop, thread) in self.jobs.items() if thread.is_alive()]
        for stop, _ in self.jobs.values():
            stop.set()
        for key, (_, thread) in self.jobs.items():
            thread.join(timeout=self._JOIN_TIMEOUT)
            if thread.is_alive():
                log.warning("ARP worker did not exit within %.1fs during close for %s",
                            self._JOIN_TIMEOUT, key[0])
        self.jobs.clear()
        for ip, stop in alive_jobs:
            if stop.active:
                record_guard_event("restore", ip=ip, network=self.network)


def cut_unknowns(targets: list[str], my_ip: str, config: dict,
                 jobs: AutoCutSession | None = None, network: str | None = None) -> None:
    """
    Launch ARP spoofing threads against every IP not in trusted_ips.

    The local host and the default gateway are always protected, even when
    absent from trusted_ips — cutting them would ARP-poison the operator and
    knock every device on the LAN off the internet. The gateway is detected
    from the routing table (not hard-assumed to be .1).
    Jobs are owned by the scan session and stopped when it exits.

    The target set is re-derived from the current scan on every call, never
    replayed from a saved list, so a device that changed IP is still matched
    by "not in trusted_ips" and a trusted device that took an old IP is not
    cut by mistake.

    An empty trusted_ips means "nothing is trusted", which under auto-cut
    would knock every real device off the network — almost always a
    misconfiguration rather than an intent. In that case the cut is refused
    (logged to the guard journal) and the scanner keeps monitoring, so the
    operator notices without the network going down. The guardian becomes
    active as soon as trusted_ips is set, which the loop re-reads each cycle.

    Args:
        targets : Active IPs found by ping_sweep.
        my_ip   : Local IP of this device.
        config  : Loaded user config dict (needs "trusted_ips" key).
        network : SSID, recorded with each cut in the guard journal.
    """
    if jobs is None:
        owned = AutoCutSession()
        try:
            cut_unknowns(targets, my_ip, config, owned, network)
            owned.wait()
        finally:
            owned.close()
        return

    jobs.network = network

    if not config.get("trusted_ips"):
        if jobs.jobs:
            jobs.update(set())
        rprint("[yellow][-] auto-cut needs a non-empty trusted_ips allowlist; "
               "refusing to cut every device. Monitoring only.[/yellow]")
        log.warning("auto-cut refused: trusted_ips is empty (network=%s)", network)
        # Record the refusal once per refusing streak (and again when the SSID
        # changes), not on every scan cycle of a long-running guardian.
        if jobs._refused_network != network:
            record_guard_event("refused", network=network, reason="trusted_ips empty")
            jobs._refused_network = network
        return

    # Trust is configured again: clear the refusal state so that a later
    # removal of trusted_ips is journalled afresh instead of deduped away.
    jobs._refused_network = AutoCutSession._UNSET

    gateway = get_default_gateway(my_ip)
    if not gateway:
        jobs.update(set())
        rprint("[yellow][-] Could not determine the gateway. Skipping ARP cut.[/yellow]")
        return

    # Always protect the local host and gateway, independent of trusted_ips.
    try:
        self_net = ipaddress.ip_network(my_ip, strict=False)
        gw_net = ipaddress.ip_network(gateway, strict=False)
    except ValueError:
        jobs.update(set())
        log.warning("auto-cut skipped: invalid local/gateway IP my_ip=%r gateway=%r", my_ip, gateway)
        rprint("[yellow][-] Invalid local or gateway address. Skipping ARP cut.[/yellow]")
        return
    protected = [self_net, gw_net]
    for value in config.get("trusted_ips", []):
        try:
            protected.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            log.warning("ignoring invalid trusted_ips entry %r", value)

    unknown = []
    for ip in targets:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if not any(addr in net for net in protected):
            unknown.append(ip)

    if not unknown:
        jobs.update(set())
        rprint("[dim][-] No unknown hosts. Network is clean.[/dim]")
        return

    iface = get_default_iface()
    jobs.update({(ip, gateway, iface) for ip in unknown})


# ══════════════════════════════════════════════════════════════════
#  Persistence
# ══════════════════════════════════════════════════════════════════

def _sanitize_ssid(ssid: str) -> str:
    """Strip everything except word chars and hyphens to prevent path traversal."""
    return re.sub(r'[^\w\-]', '_', ssid) or "unknown"


def save_report(
    ssid: str,
    scan_data: dict,
    metadata: dict[str, dict] | None = None,
    *,
    ts: str | None = None,
) -> Path:
    """
    Save *scan_data* (and optional device *metadata*) to reports/<SSID>_<timestamp>.json.

    Returns:
        Path to the created file.
    """
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    ts        = ts or datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_ssid = _sanitize_ssid(ssid)
    filename  = REPORTS_DIR / f"{safe_ssid}_{ts}.json"

    # Final guard: ensure resolved path is inside REPORTS_DIR.
    if filename.resolve().parent != REPORTS_DIR.resolve():
        raise ValueError(f"Report path escapes REPORTS_DIR: {filename}")

    payload: dict = {"network": ssid, "time": ts, "targets": scan_data}
    if metadata:
        host_meta = {
            ip: {k: v for k, v in meta.items() if v}
            for ip, meta in metadata.items()
            if ip in scan_data and isinstance(meta, dict) and any(meta.values())
        }
        if host_meta:
            payload["metadata"] = host_meta

    with filename.open("w") as fh:
        json.dump(payload, fh, indent=4)

    return filename


_DEFAULT_SAVE_REPORT = save_report


# ══════════════════════════════════════════════════════════════════
#  Main scan loop
# ══════════════════════════════════════════════════════════════════

def _host_tag(ip: str, metadata: dict[str, dict] | None) -> str:
    """Plain label for *ip*, appending hostname or model when known."""
    meta = (metadata or {}).get(ip) or {}
    label = meta.get("hostname") or meta.get("model") or meta.get("vendor")
    if label:
        return f"{ip} ({str(label)[:32]})"
    return ip


def _format_ip_list(ips: list[str], metadata: dict[str, dict] | None, limit: int = 5) -> str:
    shown = [escape_html(_host_tag(ip, metadata)) for ip in ips[:limit]]
    text = ", ".join(shown)
    if len(ips) > limit:
        text += f" (+{len(ips) - limit} more)"
    return text


def _build_sentinel_report(
    ssid: str,
    live_count: int,
    diff: dict | None = None,
) -> str:
    """Telegram (HTML mode) summary of one scan, enriched with diff details when available."""
    lines = [
        "🛡️ <b>DroidNet Sentinel Report</b>\n",
        f"📡 <b>Network:</b> <code>{escape_html(ssid)}</code>",
        f"🎯 <b>Live targets:</b> {live_count}",
    ]
    if diff:
        meta         = diff.get("metadata") or {}
        new_ips      = diff.get("new_ips") or []
        gone_ips     = diff.get("gone_ips") or []
        port_changes = diff.get("port_changes") or {}
        critical_ips = sorted(
            ip for ip, risk in (diff.get("risks") or {}).items() if risk == "CRITICAL"
        )
        if critical_ips:
            lines.append(
                f"🚨 <b>Critical ({len(critical_ips)}):</b> "
                f"{_format_ip_list(critical_ips, meta)}"
            )
        if new_ips:
            lines.append(
                f"🆕 <b>New hosts ({len(new_ips)}):</b> "
                f"{_format_ip_list(new_ips, meta)}"
            )
        if gone_ips:
            lines.append(
                f"👋 <b>Gone hosts ({len(gone_ips)}):</b> "
                f"{_format_ip_list(gone_ips, meta)}"
            )
        if port_changes:
            changed = []
            for ip, delta in list(port_changes.items())[:5]:
                added = len(delta.get("added") or [])
                removed = len(delta.get("removed") or [])
                changed.append(f"{escape_html(ip)} (+{added}/-{removed})")
            if len(port_changes) > 5:
                changed.append(f"+{len(port_changes) - 5} more")
            lines.append(f"🔀 <b>Port changes:</b> {', '.join(changed)}")
    lines.append("⚠️ <b>Check the Command Center for details.</b>")
    return "\n".join(lines)


def _build_local_summary(ssid: str, live_count: int, diff: dict | None) -> str:
    """Short plain-text summary for OS notifications."""
    base = f"{live_count} hosts analysed on {ssid}"
    if not diff:
        return base
    parts = []
    if diff.get("new_ips"):
        parts.append(f"+{len(diff['new_ips'])} new")
    if diff.get("gone_ips"):
        parts.append(f"-{len(diff['gone_ips'])} gone")
    if diff.get("port_changes"):
        parts.append(f"{len(diff['port_changes'])} port change(s)")
    crit = sum(1 for r in (diff.get("risks") or {}).values() if r == "CRITICAL")
    if crit:
        parts.append(f"{crit} CRITICAL")
    return f"{base} ({', '.join(parts)})" if parts else base


def _should_alert_scan(interactive: bool, diff: dict | None) -> bool:
    """In interactive scans always alert; in daemon mode alert on first scan,
    any diff (new/gone hosts or port changes) or CRITICAL hosts."""
    if interactive or not diff or not diff.get("has_previous"):
        return True
    has_changes = bool(
        diff.get("new_ips") or diff.get("gone_ips") or diff.get("port_changes")
    )
    has_critical = any(r == "CRITICAL" for r in (diff.get("risks") or {}).values())
    return has_changes or has_critical


def run_sentinel(
    interactive: bool = True,
    auto_cut: bool = False,
    *,
    profile: str = "quick",
    target: str | None = None,
    allow_public: bool = False,
) -> int | None:
    """Run scans and ensure all automatic responses stop on exit.

    Args:
        interactive  : True for one-shot scan, False for daemon mode.
        auto_cut     : Opt-in automatic ARP cutting on untrusted hosts.
        profile      : Scan depth ("quick", "standard", or "deep").
        target       : Optional explicit IP/list/CIDR to audit instead of the
                       full local subnet.
        allow_public : Allow non-RFC1918 addresses in *target*.

    Returns:
        The last persisted scan ID, or None if no scan was saved.
    """
    if profile not in SCAN_PROFILES:
        raise ValueError(f"Unknown scan profile '{profile}'. Expected one of: {', '.join(SCAN_PROFILES)}")
    parsed_target = parse_targets(target, allow_public=allow_public) if target else None

    jobs = AutoCutSession()
    dhcp = DhcpListener()
    dhcp.start()
    if auto_cut:
        init_db()
        record_guard_event("guard_start", reason="interactive" if interactive else "daemon")
    try:
        with terminating_signals(), wake_lock():
            if profile == "quick" and target is None:
                return _run_sentinel_loop(interactive, auto_cut, jobs, dhcp)
            return _run_sentinel_loop(
                interactive, auto_cut, jobs, dhcp,
                profile=profile, target=target, parsed_target=parsed_target,
            )
    finally:
        dhcp.stop()
        jobs.close()
        if auto_cut:
            record_guard_event("guard_stop")


_ORIG_DATETIME = datetime
_PURGE_INTERVAL_SEC = 24 * 3600


def _timer_now() -> float:
    """Monotonic clock in seconds for daemon intervals, immune to NTP wall-clock jumps.

    Falls back to ``datetime.now().timestamp()`` whenever ``sentinel.datetime``
    has been replaced by a custom clock implementation.
    """
    if datetime is _ORIG_DATETIME:
        return time.monotonic()
    return datetime.now().timestamp()


def _run_sentinel_loop(
    interactive: bool,
    auto_cut: bool,
    jobs: AutoCutSession,
    dhcp: DhcpListener | None = None,
    *,
    profile: str = "quick",
    target: str | None = None,
    parsed_target: tuple[list[str], list[str]] | None = None,
) -> int | None:
    """Main Sentinel loop (one-shot when interactive=True, continuous daemon otherwise)."""
    init_db()

    last_ssid                    = None
    last_scan_at: float | None   = None
    last_purge_at: float | None  = None  # daily DB retention sweep
    last_scan_id: int | None     = None
    rescan_interval_sec          = RESCAN_HOURS * 3600

    rprint("[bold yellow][!][/bold yellow] DroidNet Sentinel ready.")

    while True:
        info   = get_wifi_info()
        config = load_user_config()
        valid_ip = bool(info and info.get("ip") and info.get("ip") != "0.0.0.0")
        if not info or info.get("ssid") != last_ssid or not valid_ip:
            jobs.update(set())
        elif jobs.jobs:
            cut_unknowns([key[0] for key in jobs.jobs], info["ip"], config, jobs,
                         network=info.get("ssid"))

        retention_days = int(config.get("db_retention_days", 90))
        now_for_purge  = _timer_now()
        if retention_days > 0 and (
            last_purge_at is None or (now_for_purge - last_purge_at) > _PURGE_INTERVAL_SEC
        ):
            try:
                deleted = purge_old_scans(retention_days)
                if deleted:
                    log.info("db purge deleted=%d retention_days=%d",
                             deleted, retention_days)
            except Exception as exc:
                log.warning("db purge failed: %s", exc)
            last_purge_at = now_for_purge

        if info and valid_ip:
            current_ssid = info.get("ssid", "Unknown network")
            my_ip        = info.get("ip")
            now_timer    = _timer_now()

            should_scan = (
                interactive
                or current_ssid != last_ssid
                or last_scan_at is None
                or (now_timer - last_scan_at) > rescan_interval_sec
            )

            if should_scan:
                scan_network = f"{current_ssid} [target: {target}]" if target else current_ssid
                rprint(
                    f"\n[bold green][*][/bold green] Scanning network: "
                    f"[bold white]{esc(scan_network)}[/bold white] "
                    f"[dim](profile: {esc(profile)})[/dim]"
                )
                if profile == "deep" and not check_root():
                    rprint("[dim][*] Deep profile without root: skipping UDP scan (TCP + NSE only).[/dim]")
                log.info("scan started network=%s my_ip=%s auto_cut=%s profile=%s",
                         scan_network, my_ip, auto_cut, profile)

                excluded = list(config.get("excluded_ips", []))
                if my_ip not in excluded:
                    excluded.append(my_ip)

                if parsed_target is not None:
                    metadata = _discover_targets(parsed_target[0], parsed_target[1], excluded)
                else:
                    metadata = ping_sweep(my_ip, excluded)

                if metadata is None:
                    log.warning("discovery failed network=%s; retry next cycle", scan_network)
                    jobs.update(set())
                    if interactive:
                        break
                    time.sleep(CHECK_INTERVAL)
                    continue
                identify_devices(metadata, my_ip)
                live_ips = list(metadata.keys())
                results = deep_scan(live_ips, profile=profile)
                add_dhcp_fingerprints(metadata, dhcp)
                ts = datetime.now().strftime("%Y%m%d_%H%M%S")
                if save_report is _DEFAULT_SAVE_REPORT:
                    save_report(scan_network, results, metadata, ts=ts)
                else:
                    save_report(scan_network, results, metadata)
                scan_id = save_scan(scan_network, ts, results, metadata)
                if isinstance(scan_id, int):
                    last_scan_id = scan_id
                    refresh_scan_host_risks(scan_id)
                display_results_table(scan_network, results, metadata)
                log.info("scan finished network=%s hosts=%d", scan_network, len(live_ips))
                if auto_cut:
                    cut_unknowns(live_ips, my_ip, config, jobs, network=scan_network)
                if not live_ips:
                    rprint("[yellow][-] No hosts detected on the network.[/yellow]")
                    log.warning("scan empty network=%s (no hosts detected)", scan_network)

                diff = get_scan_diff(scan_id) if isinstance(scan_id, int) else {}
                if _should_alert_scan(interactive, diff):
                    send_alert(
                        title       = "Sentinel Alert",
                        local_msg   = _build_local_summary(scan_network, len(live_ips), diff),
                        telegram_msg= _build_sentinel_report(scan_network, len(live_ips), diff),
                    )
                else:
                    log.info("scan unchanged network=%s; skipping redundant alert", scan_network)

                last_ssid, last_scan_at = current_ssid, _timer_now()
        elif interactive:
            rprint("[yellow][-] No active network connection or local IP detected.[/yellow]")

        if interactive:
            if auto_cut:
                rprint("[dim]Press Ctrl+C to stop active responses and restore ARP.[/dim]")
                jobs.wait()
            break

        time.sleep(CHECK_INTERVAL)

    return last_scan_id


if __name__ == "__main__":
    import sys
    run_sentinel(
        interactive="--daemon" not in sys.argv,
        auto_cut="--auto-cut" in sys.argv,
    )
