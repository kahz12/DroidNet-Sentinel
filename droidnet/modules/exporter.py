"""
Audit report exporter for DroidNet Sentinel.

Collects the latest (or requested) scan together with its stored CVE alerts,
Hunter public exploits, 802.11 Wi-Fi posture snapshot and scan-to-scan diff,
and writes self-contained HTML, GitHub-Flavoured Markdown, or JSON reports
under ``reports/``.
"""

import html
import ipaddress
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from rich import print as rprint

from droidnet import __version__
from droidnet.config import REPORTS_DIR
from droidnet.core.database import (
    get_all_scans_with_diffs,
    get_latest_wifi_audit,
    get_scan_diff,
    get_wifi_audit_batch,
    init_db,
    list_cve_alerts,
    list_exploit_alerts,
)
from droidnet.core.markup import esc
from droidnet.core.risk import is_port_line, is_scan_error
from droidnet.modules.cpe_catalog import service_matches_ports
from droidnet.modules.sentinel import _sanitize_ssid
from droidnet.modules.wifi_recon import format_signal

EXPORT_FORMATS = ("both", "html", "md", "json", "all")

_CSS_PATH = Path(__file__).resolve().parent.parent / "web" / "static" / "style.css"
_TARGET_SUFFIX_RE = re.compile(r"\s+\[target:\s+.*\]$")
_TRUSTED_EXPLOIT_URL_RE = re.compile(
    r"^https://(?:www\.exploit-db\.com/exploits/\d+|vulners\.com/\S+)$"
)

_HOST_RISK_ORDER = ("CRITICAL", "MEDIUM", "LOW", "MINIMAL", "UNKNOWN")
_CVE_SEV_ORDER   = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN")

_EXTRA_REPORT_CSS = """
/* ── Standalone report additions ─────────────────────────────── */
.report-wrap { max-width: 1180px; margin: 0 auto; padding: 28px 24px 64px; }
.report-hero {
    display: flex; flex-wrap: wrap; justify-content: space-between;
    align-items: flex-end; gap: 16px;
    padding-bottom: 18px; margin-bottom: 22px;
    border-bottom: 1px solid var(--border);
}
.report-hero h1 { font-size: 1.65rem; font-weight: 700; }
.report-meta {
    display: flex; flex-wrap: wrap; gap: 10px;
    color: var(--text-mut); font-size: 0.84rem;
}
.report-meta span {
    background: var(--bg-card); border: 1px solid var(--border);
    border-radius: 999px; padding: 3px 11px;
}
.report-section { margin-top: 28px; }
.report-section h2 {
    font-size: 1.12rem; font-weight: 700; margin-bottom: 12px;
    color: var(--text);
}
.rec-list { display: flex; flex-direction: column; gap: 10px; }
.rec-item {
    background: var(--bg-card); border: 1px solid var(--border);
    border-left: 3px solid var(--accent);
    border-radius: var(--radius-sm); padding: 11px 14px;
}
.rec-item.p0 { border-left-color: var(--danger); }
.rec-item.p1 { border-left-color: var(--warn); }
.rec-item.p2 { border-left-color: var(--info); }
.rec-head { display: flex; align-items: center; gap: 8px; font-weight: 600; }
.rec-detail { color: var(--text-mut); font-size: 0.88rem; margin-top: 4px; }
.host-grid { display: flex; flex-direction: column; gap: 10px; }
.port-item { display: block; margin-top: 2px; word-break: break-word; }
.muted-note { color: var(--text-mut); font-size: 0.9rem; padding: 12px 14px; }
.report-foot {
    margin-top: 38px; padding-top: 14px;
    border-top: 1px solid var(--border-mut);
    color: var(--text-dim); font-size: 0.78rem; text-align: center;
}
@media print {
    body { background: #fff !important; color: #111 !important; }
    .card, .stat, .table-wrap, .rec-item, .host {
        box-shadow: none !important; break-inside: avoid;
    }
}
"""


def _e(value: object) -> str:
    """HTML-escape any dynamic value (including quotes)."""
    return html.escape(str(value), quote=True)


def _md_cell(value: object) -> str:
    """Escape a value so it stays safely inside a single Markdown table cell or inline span."""
    text = str(value if value is not None else "")
    text = text.replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
    text = text.replace("|", "\\|").replace("`", "\\`")
    text = text.replace("<", "&lt;").replace(">", "&gt;").strip()
    return text or "—"


def _host_identity_text(meta: dict) -> str:
    """Format a host's device metadata into a compact human-readable string."""
    if not meta:
        return "—"
    parts: list[str] = []
    if meta.get("hostname"):
        parts.append(str(meta["hostname"]))
    device = meta.get("model") or meta.get("vendor")
    if device:
        parts.append(str(device))
    if meta.get("os"):
        parts.append(f"OS: {meta['os']}")
    if meta.get("mac"):
        parts.append(f"MAC: {meta['mac']}")
    return " · ".join(parts) if parts else "—"


def _build_recommendations(
    risk_counts: dict[str, int],
    cves: list[dict],
    exploits: list[dict],
    wifi: list[dict],
) -> list[dict]:
    """Generate prioritized remediation items from collected audit evidence."""
    recs: list[dict] = []

    kev_cves = [c for c in cves if "CISA KEV" in (c.get("impact") or "")]
    if kev_cves:
        ids = ", ".join(dict.fromkeys(c["cve_id"] for c in kev_cves[:5]))
        ips = ", ".join(dict.fromkeys(c["ip"] for c in kev_cves[:5]))
        recs.append({
            "priority": "P0",
            "title": "Patch actively exploited vulnerabilities (CISA KEV)",
            "detail": (
                f"{len(kev_cves)} CISA KEV alert(s) matched ({ids}) on {ips}. "
                "Update or isolate the affected services immediately."
            ),
        })

    if exploits:
        ips = ", ".join(dict.fromkeys(ex["ip"] for ex in exploits[:5]))
        recs.append({
            "priority": "P0",
            "title": "Remediate services with public exploits",
            "detail": (
                f"{len(exploits)} public exploit match(es) recorded by Hunter on {ips}. "
                "Verify version exposure, patch, or firewall the affected ports."
            ),
        })

    critical_wifi = [
        ap for ap in wifi
        if ap.get("security") in ("OPEN", "WEP")
        or any("Evil Twin" in issue for issue in (ap.get("issues") or []))
    ]
    if critical_wifi:
        ssids = ", ".join(dict.fromkeys((ap.get("ssid") or "<hidden>") for ap in critical_wifi[:4]))
        recs.append({
            "priority": "P0",
            "title": "Resolve critical 802.11 wireless exposure",
            "detail": (
                f"Detected open/WEP encryption or potential Evil Twin downgrade on: {ssids}. "
                "Verify rogue BSSIDs and enforce WPA2-AES or WPA3."
            ),
        })

    if risk_counts.get("CRITICAL", 0) > 0:
        recs.append({
            "priority": "P1",
            "title": "Isolate or harden CRITICAL-risk hosts",
            "detail": (
                f"{risk_counts['CRITICAL']} host(s) rated CRITICAL. Disable or restrict "
                "high-impact exposed services (FTP, Telnet, SMB, RDP, anonymous access, "
                "unauthenticated Docker/ADB) and address critical findings."
            ),
        })

    severe_cves = [c for c in cves if c.get("severity") in ("CRITICAL", "HIGH")]
    if severe_cves:
        recs.append({
            "priority": "P1",
            "title": "Apply updates for CRITICAL/HIGH CVEs",
            "detail": (
                f"{len(severe_cves)} CRITICAL/HIGH CVE alert(s) matched. Prioritise "
                "CPE-confirmed matches on routers, gateways and internet-facing services."
            ),
        })

    weak_wifi_hygiene = [
        ap for ap in wifi
        if ap.get("security") == "WPA"
        or "TKIP" in str(ap.get("ciphers") or "").upper()
        or ap.get("wps") == "enabled"
    ]
    if weak_wifi_hygiene:
        recs.append({
            "priority": "P1",
            "title": "Disable WPS and deprecated WPA1/TKIP ciphers",
            "detail": (
                f"{len(weak_wifi_hygiene)} access point(s) advertise WPS unlocked, "
                "WPA1, or TKIP. Switch to WPA2-PSK (AES/CCMP only) or WPA3-SAE and disable WPS."
            ),
        })

    deauth_aps = [ap for ap in wifi if ap.get("deauth_vulnerable")]
    if deauth_aps:
        recs.append({
            "priority": "P2",
            "title": "Enable PMF (802.11w) / WPA3 against deauth attacks",
            "detail": (
                f"{len(deauth_aps)} access point(s) do not require Protected Management Frames "
                "(802.11w), leaving clients exposed to forged deauthentication frames."
            ),
        })

    if risk_counts.get("MEDIUM", 0) > 0:
        recs.append({
            "priority": "P2",
            "title": "Audit LAN-exposed MEDIUM-risk services",
            "detail": (
                f"{risk_counts['MEDIUM']} host(s) expose LAN management or IoT services "
                "(HTTP, DNS, UPnP/SSDP, MQTT, SNMP, databases). Confirm strong authentication "
                "and disable unused UPnP/admin interfaces."
            ),
        })

    if risk_counts.get("UNKNOWN", 0) > 0:
        recs.append({
            "priority": "P2",
            "title": "Re-scan inconclusive (UNKNOWN) hosts",
            "detail": (
                f"{risk_counts['UNKNOWN']} host(s) failed or timed out during port assessment. "
                "Run a targeted scan (`python main.py scan --target <IP>`) to confirm posture."
            ),
        })

    if not recs:
        recs.append({
            "priority": "P2",
            "title": "Maintain baseline monitoring",
            "detail": (
                "No high-risk exposures were found in this snapshot. Keep device firmware "
                "current and run periodic baseline diffs (`python main.py daemon`)."
            ),
        })

    return recs


def _mac_octets(bssid: str | None) -> tuple[int, ...] | None:
    """Parse a colon-separated MAC/BSSID into 6 byte values, or None."""
    if not bssid:
        return None
    parts = bssid.strip().split(":")
    if len(parts) != 6:
        return None
    try:
        return tuple(int(p, 16) for p in parts)
    except ValueError:
        return None


def _same_radio_group(bssid_a: str | None, bssid_b: str | None) -> bool:
    """True when two BSSIDs belong to the same physical multi-radio AP block.

    Routers typically derive 2.4 GHz, 5 GHz, guest and hidden VAP BSSIDs from
    one 16-address block sharing bytes 1..4 and the upper nibble of byte 5,
    optionally toggling the locally-administered bit (0x02) on byte 0.
    """
    a = _mac_octets(bssid_a)
    b = _mac_octets(bssid_b)
    if a is None or b is None:
        return False
    return (
        (a[0] & 0xFC) == (b[0] & 0xFC)
        and a[1:5] == b[1:5]
        and (a[5] >> 4) == (b[5] >> 4)
    )


def _expand_router_radios(matched_aps: list[dict], target_ssid: str) -> list[dict]:
    """Include sibling radios of the same physical AP from the same audit batch."""
    if not matched_aps:
        return []
    batch_id = matched_aps[0].get("audit_batch")
    if not batch_id:
        return matched_aps

    batch = get_wifi_audit_batch(batch_id)
    if not batch:
        return matched_aps

    seed_bssids = [ap["bssid"] for ap in matched_aps if ap.get("bssid")]
    expanded = [
        ap for ap in batch
        if ap.get("ssid") == target_ssid
        or any(_same_radio_group(ap.get("bssid"), seed) for seed in seed_bssids)
    ]
    return expanded or matched_aps


def collect_audit_bundle(scan_id: int | None = None) -> dict | None:
    """Assemble scan, diff, CVE alerts, Hunter exploits, Wi-Fi audit and summary."""
    init_db()

    if scan_id is not None:
        scan = get_scan_diff(scan_id)
        if not scan:
            return None
    else:
        scans = get_all_scans_with_diffs(limit=1)
        if not scans:
            return None
        scan = scans[0]

    network = scan["network"]
    scan_targets = scan.get("targets") or {}
    cves = [
        c for c in list_cve_alerts(network=network)
        if c.get("ip") in scan_targets
        and service_matches_ports(c.get("service") or "", scan_targets[c["ip"]])
    ]
    exploits = [
        e for e in list_exploit_alerts(network=network)
        if e.get("ip") in scan_targets
        and service_matches_ports(e.get("service") or "", scan_targets[e["ip"]])
    ]

    wifi_ssid = network
    wifi = get_latest_wifi_audit(ssid=network)
    if not wifi:
        base_net = _TARGET_SUFFIX_RE.sub("", network).strip()
        if base_net and base_net != network:
            wifi_ssid = base_net
            wifi = get_latest_wifi_audit(ssid=base_net)
    wifi = _expand_router_radios(wifi, wifi_ssid)

    risks = scan.get("risks") or {}
    risk_counts = {level: 0 for level in _HOST_RISK_ORDER}
    for ip in scan.get("targets") or {}:
        level = risks.get(ip, "UNKNOWN")
        risk_counts[level] = risk_counts.get(level, 0) + 1

    cve_by_sev = {sev: 0 for sev in _CVE_SEV_ORDER}
    kev_count = 0
    for cve in cves:
        sev = cve.get("severity") or "UNKNOWN"
        cve_by_sev[sev] = cve_by_sev.get(sev, 0) + 1
        if "CISA KEV" in (cve.get("impact") or ""):
            kev_count += 1

    wifi_issue_count = sum(len(ap.get("issues") or []) for ap in wifi)

    summary = {
        "total_hosts":      len(scan.get("targets") or {}),
        "risk_counts":      risk_counts,
        "total_cves":       len(cves),
        "cve_by_severity":  cve_by_sev,
        "kev_count":        kev_count,
        "exploit_count":    len(exploits),
        "wifi_aps":         len(wifi),
        "wifi_issues":      wifi_issue_count,
    }
    recommendations = _build_recommendations(risk_counts, cves, exploits, wifi)

    return {
        "generated_at":    datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "version":         __version__,
        "scan":            scan,
        "cves":            cves,
        "exploits":        exploits,
        "wifi":            wifi,
        "summary":         summary,
        "recommendations": recommendations,
    }


def _ip_sort_key(ip: str) -> tuple[int, int, str]:
    """Numeric IPv4/IPv6 sort key with lexicographic fallback."""
    try:
        addr = ipaddress.ip_address(ip)
        return (0, addr.version, f"{int(addr):039d}")
    except ValueError:
        return (1, 0, ip)


def _sorted_hosts(scan: dict) -> list[tuple[str, str, dict, list[str]]]:
    """Return [(ip, risk, meta, ports), ...] sorted by risk severity then IP."""
    order = {level: idx for idx, level in enumerate(_HOST_RISK_ORDER)}
    targets = scan.get("targets") or {}
    risks = scan.get("risks") or {}
    metadata = scan.get("metadata") or {}
    items = [
        (ip, risks.get(ip, "UNKNOWN"), metadata.get(ip) or {}, ports)
        for ip, ports in targets.items()
    ]
    items.sort(key=lambda item: (order.get(item[1], 99), _ip_sort_key(item[0])))
    return items


def render_markdown_report(bundle: dict) -> str:
    """Render *bundle* as a structured GitHub-Flavoured Markdown audit report."""
    scan = bundle["scan"]
    summary = bundle["summary"]
    risk_counts = summary["risk_counts"]
    cve_by_sev = summary["cve_by_severity"]

    lines: list[str] = [
        "# DroidNet Sentinel — Security Audit Report",
        "",
        f"- **Network:** `{_md_cell(scan['network'])}`",
        f"- **Scan ID:** `{scan['id']}`",
        f"- **Scan Time:** `{_md_cell(scan.get('scan_time', ''))}`",
        f"- **Generated:** `{_md_cell(bundle['generated_at'])}`",
        f"- **Toolkit:** `DroidNet Sentinel v{_md_cell(bundle['version'])}`",
        "",
        "## Executive Summary",
        "",
        "| Metric | Value |",
        "|--------|-------|",
        f"| Total Hosts | {summary['total_hosts']} |",
        f"| Host Risks | CRITICAL: {risk_counts.get('CRITICAL', 0)} · "
        f"MEDIUM: {risk_counts.get('MEDIUM', 0)} · LOW: {risk_counts.get('LOW', 0)} · "
        f"MINIMAL: {risk_counts.get('MINIMAL', 0)} · UNKNOWN: {risk_counts.get('UNKNOWN', 0)} |",
        f"| CVE Alerts | {summary['total_cves']} (CRITICAL: {cve_by_sev.get('CRITICAL', 0)}, "
        f"HIGH: {cve_by_sev.get('HIGH', 0)}, MEDIUM: {cve_by_sev.get('MEDIUM', 0)}, "
        f"CISA KEV: {summary['kev_count']}) |",
        f"| Public Exploits (Hunter) | {summary['exploit_count']} |",
        f"| 802.11 Wi-Fi APs Audited | {summary['wifi_aps']} ({summary['wifi_issues']} issue(s)) |",
        "",
        "## Prioritized Remediation",
        "",
    ]

    for rec in bundle["recommendations"]:
        lines.append(
            f"- **[{_md_cell(rec['priority'])}] {_md_cell(rec['title'])}:** "
            f"{_md_cell(rec['detail'])}"
        )

    lines.extend(["", "## 802.11 Wi-Fi Security Posture", ""])
    if bundle["wifi"]:
        lines.extend([
            "| SSID | BSSID | Ch | Signal | Security | PMF (802.11w) | WPS | Deauth? | Risk | Notes |",
            "|------|-------|---:|-------:|----------|---------------|-----|---------|------|-------|",
        ])
        for ap in bundle["wifi"]:
            ssid_label = ("* " if ap.get("associated") else "") + (ap.get("ssid") or "<hidden>")
            ch = str(ap["channel"]) if ap.get("channel") is not None else "—"
            sig = format_signal(ap.get("signal"))
            deauth = "Yes" if ap.get("deauth_vulnerable") else "No"
            notes = "; ".join(ap.get("issues") or []) or "Hardened"
            lines.append(
                f"| {_md_cell(ssid_label)} | `{_md_cell(ap.get('bssid'))}` | {ch} | {sig} | "
                f"{_md_cell(ap.get('security'))} | {_md_cell(ap.get('pmf'))} | "
                f"{_md_cell(ap.get('wps'))} | {deauth} | **{_md_cell(ap.get('risk'))}** | "
                f"{_md_cell(notes)} |"
            )
    else:
        lines.append("_No 802.11 Wi-Fi posture snapshot recorded for this network._")

    lines.extend(["", "## Discovered Hosts & Services", ""])
    hosts = _sorted_hosts(scan)
    if hosts:
        lines.extend([
            "| IP | Risk | Identity | Services / NSE Findings |",
            "|----|------|----------|-------------------------|",
        ])
        for ip, risk, meta, ports in hosts:
            identity = _host_identity_text(meta)
            svc_text = "; ".join(ports) if ports else "—"
            lines.append(
                f"| `{_md_cell(ip)}` | **{_md_cell(risk)}** | {_md_cell(identity)} | "
                f"{_md_cell(svc_text)} |"
            )
    else:
        lines.append("_No hosts discovered in this scan._")

    lines.extend(["", "## Vulnerability Findings (CVE / CISA KEV)", ""])
    if bundle["cves"]:
        lines.extend([
            "| CVE | Severity | CVSS | Match | Host | Service | Impact |",
            "|-----|----------|-----:|-------|------|---------|--------|",
        ])
        for cve in bundle["cves"]:
            score = f"{cve['score']:.1f}" if cve.get("score") is not None else "—"
            mtype = "Candidate" if cve.get("match_type") == "candidate" else "CPE"
            lines.append(
                f"| `{_md_cell(cve.get('cve_id'))}` | **{_md_cell(cve.get('severity'))}** | "
                f"{score} | {mtype} | `{_md_cell(cve.get('ip'))}` | "
                f"{_md_cell(cve.get('service'))} | {_md_cell(cve.get('impact') or cve.get('summary'))} |"
            )
    else:
        lines.append("_No CVE alerts recorded for this network._")

    lines.extend(["", "## Public Exploits (Hunter)", ""])
    if bundle["exploits"]:
        lines.extend([
            "| EDB-ID | Date | Host | Service | Source | Title | Reference |",
            "|--------|------|------|---------|--------|-------|-----------|",
        ])
        for ex in bundle["exploits"]:
            lines.append(
                f"| `{_md_cell(ex.get('edb_id'))}` | {_md_cell(ex.get('date_published'))} | "
                f"`{_md_cell(ex.get('ip'))}` | {_md_cell(ex.get('service'))} | "
                f"{_md_cell(ex.get('source'))} | {_md_cell(ex.get('title'))} | "
                f"`{_md_cell(ex.get('path'))}` |"
            )
    else:
        lines.append("_No public exploit alerts recorded for this network._")

    lines.extend(["", "## Changes vs Previous Scan", ""])
    new_ips = scan.get("new_ips") or []
    gone_ips = scan.get("gone_ips") or []
    port_changes = scan.get("port_changes") or {}
    if not new_ips and not gone_ips and not port_changes:
        lines.append("_No host or port changes vs previous scan (or baseline scan)._")
    else:
        if new_ips:
            lines.append(f"- **New hosts ({len(new_ips)}):** " + ", ".join(f"`{_md_cell(ip)}`" for ip in new_ips))
        if gone_ips:
            lines.append(f"- **Disappeared hosts ({len(gone_ips)}):** " + ", ".join(f"`{_md_cell(ip)}`" for ip in gone_ips))
        for ip, diff in sorted(port_changes.items()):
            added = diff.get("added") or []
            removed = diff.get("removed") or []
            chunks = []
            if added:
                chunks.append("added: " + ", ".join(_md_cell(p) for p in added))
            if removed:
                chunks.append("removed: " + ", ".join(_md_cell(p) for p in removed))
            lines.append(f"- **Port changes on `{_md_cell(ip)}`:** " + "; ".join(chunks))

    lines.append("")
    return "\n".join(lines)


def _risk_css_class(level: str) -> str:
    """Map risk/severity string to a known CSS badge class."""
    allowed = {"critical", "high", "medium", "low", "minimal", "unknown"}
    low = str(level or "unknown").lower()
    return f"r-{low}" if low in allowed else "r-unknown"


def _load_embedded_css() -> str:
    """Load dashboard stylesheet and neutralise any closing style sequence."""
    base_css = _CSS_PATH.read_text(encoding="utf-8") if _CSS_PATH.exists() else ""
    return (base_css + "\n" + _EXTRA_REPORT_CSS).replace("</style", "<\\/style")


def render_html_report(bundle: dict) -> str:
    """Render *bundle* as a 100% self-contained single-file HTML5 audit report."""
    scan = bundle["scan"]
    summary = bundle["summary"]
    risk_counts = summary["risk_counts"]
    cve_by_sev = summary["cve_by_severity"]
    css = _load_embedded_css()

    # Recommendations
    rec_items: list[str] = []
    for rec in bundle["recommendations"]:
        prio = rec.get("priority", "P2")
        p_cls = prio.lower() if prio in ("P0", "P1", "P2") else "p2"
        badge_cls = "r-critical" if prio == "P0" else ("r-medium" if prio == "P1" else "r-low")
        rec_items.append(
            f'<div class="rec-item {p_cls}">'
            f'<div class="rec-head"><span class="badge {badge_cls}">{_e(prio)}</span>'
            f'<span>{_e(rec["title"])}</span></div>'
            f'<div class="rec-detail">{_e(rec["detail"])}</div>'
            f'</div>'
        )
    recs_html = '<div class="rec-list">' + "".join(rec_items) + "</div>"

    # Wi-Fi 802.11 section
    if bundle["wifi"]:
        wifi_rows = []
        for ap in bundle["wifi"]:
            ssid_raw = ap.get("ssid") or "<hidden>"
            ssid_cell = (f"<strong>* {_e(ssid_raw)}</strong>"
                         if ap.get("associated") else _e(ssid_raw))
            ch = _e(ap["channel"]) if ap.get("channel") is not None else "—"
            sig = format_signal(ap.get("signal"))
            deauth = '<span class="pill r-critical">Yes</span>' if ap.get("deauth_vulnerable") else '<span class="pill r-minimal">No</span>'
            notes = "; ".join(ap.get("issues") or []) or "Hardened"
            wifi_rows.append(
                f'<tr class="main">'
                f'<td>{ssid_cell}</td>'
                f'<td class="mono">{_e(ap.get("bssid") or "")}</td>'
                f'<td class="num">{ch}</td>'
                f'<td class="num">{_e(sig)}</td>'
                f'<td>{_e(ap.get("security") or "")}</td>'
                f'<td>{_e(ap.get("pmf") or "")}</td>'
                f'<td>{_e(ap.get("wps") or "")}</td>'
                f'<td>{deauth}</td>'
                f'<td><span class="pill {_risk_css_class(ap.get("risk", "UNKNOWN"))}">{_e(ap.get("risk") or "UNKNOWN")}</span></td>'
                f'<td>{_e(notes)}</td>'
                f'</tr>'
            )
        wifi_html = (
            '<div class="table-wrap"><table class="alerts"><thead><tr>'
            '<th>SSID</th><th>BSSID</th><th class="num">Ch</th><th class="num">Signal</th>'
            '<th>Security</th><th>PMF</th><th>WPS</th><th>Deauth?</th><th>Risk</th><th>Notes</th>'
            '</tr></thead><tbody>' + "".join(wifi_rows) + '</tbody></table></div>'
        )
    else:
        wifi_html = '<div class="card muted-note">No 802.11 Wi-Fi posture snapshot recorded for this network.</div>'

    # Hosts section
    hosts = _sorted_hosts(scan)
    new_set = set(scan.get("new_ips") or [])
    if hosts:
        host_cards = []
        for ip, risk, meta, ports in hosts:
            host_cls = "host"
            if risk == "CRITICAL":
                host_cls += " vuln"
            elif risk == "UNKNOWN":
                host_cls += " unknown"
            elif ip in new_set:
                host_cls += " new"

            meta_bits = []
            if meta.get("hostname"):
                meta_bits.append(f'<span class="hname">{_e(meta["hostname"])}</span>')
            device = meta.get("model") or meta.get("vendor")
            if device:
                meta_bits.append(f'<span class="hdevice">{_e(device)}</span>')
            if meta.get("os"):
                meta_bits.append(f'<span class="hos">{_e(meta["os"])}</span>')
            if meta.get("mac"):
                meta_bits.append(f'<span class="hmac">{_e(meta["mac"])}</span>')
            meta_html = f'<div class="host-meta">{"".join(meta_bits)}</div>' if meta_bits else ""

            port_lines = []
            for entry in ports:
                if is_scan_error(entry):
                    p_cls = "unknown-line"
                elif is_port_line(entry):
                    p_cls = "bad-line" if risk == "CRITICAL" else "port-item"
                else:
                    p_cls = "ok-line"
                port_lines.append(f'<span class="{p_cls} port-item">{_e(entry)}</span>')
            ports_html = f'<div class="ports">{"".join(port_lines)}</div>' if port_lines else ""
            new_badge = '<span class="badge badge-new">NEW</span>' if ip in new_set else ""

            host_cards.append(
                f'<div class="{host_cls}">'
                f'<div class="host-head">'
                f'<span class="ip">{_e(ip)}</span>'
                f'<span class="risk {_risk_css_class(risk)}">{_e(risk)}</span>'
                f'{new_badge}'
                f'</div>{meta_html}{ports_html}</div>'
            )
        hosts_html = '<div class="host-grid">' + "".join(host_cards) + "</div>"
    else:
        hosts_html = '<div class="card muted-note">No hosts discovered in this scan.</div>'

    # CVEs section
    if bundle["cves"]:
        cve_rows = []
        for cve in bundle["cves"]:
            sev = cve.get("severity") or "UNKNOWN"
            score = f"{cve['score']:.1f}" if cve.get("score") is not None else "—"
            is_cand = cve.get("match_type") == "candidate"
            tag_html = '<span class="tag candidate">Candidate</span>' if is_cand else '<span class="tag">CPE</span>'
            impact = cve.get("impact") or cve.get("summary") or ""
            cve_rows.append(
                f'<tr class="main">'
                f'<td class="mono">{_e(cve.get("cve_id") or "")}</td>'
                f'<td><span class="pill {_risk_css_class(sev)}">{_e(sev)}</span></td>'
                f'<td class="num">{_e(score)}</td>'
                f'<td>{tag_html}</td>'
                f'<td class="mono">{_e(cve.get("ip") or "")}</td>'
                f'<td>{_e(cve.get("service") or "")}</td>'
                f'<td>{_e(impact)}</td>'
                f'</tr>'
            )
        cves_html = (
            '<div class="table-wrap"><table class="alerts"><thead><tr>'
            '<th>CVE</th><th>Severity</th><th class="num">CVSS</th><th>Match</th>'
            '<th>Host</th><th>Service</th><th>Impact</th>'
            '</tr></thead><tbody>' + "".join(cve_rows) + '</tbody></table></div>'
        )
    else:
        cves_html = '<div class="card muted-note">No CVE alerts recorded for this network.</div>'

    # Exploits section
    if bundle["exploits"]:
        exp_rows = []
        for ex in bundle["exploits"]:
            raw_path = str(ex.get("path") or "")
            if _TRUSTED_EXPLOIT_URL_RE.match(raw_path):
                ref_html = (
                    f'<a href="{_e(raw_path)}" target="_blank" '
                    f'rel="noopener noreferrer">{_e(raw_path)}</a>'
                )
            else:
                ref_html = f'<span class="mono">{_e(raw_path or "—")}</span>'
            exp_rows.append(
                f'<tr class="main">'
                f'<td class="mono">{_e(ex.get("edb_id") or "")}</td>'
                f'<td class="mono">{_e(ex.get("date_published") or "—")}</td>'
                f'<td class="mono">{_e(ex.get("ip") or "")}</td>'
                f'<td>{_e(ex.get("service") or "")}</td>'
                f'<td><span class="tag">{_e(ex.get("source") or "")}</span></td>'
                f'<td>{_e(ex.get("title") or "")}</td>'
                f'<td>{ref_html}</td>'
                f'</tr>'
            )
        exploits_html = (
            '<div class="table-wrap"><table class="alerts"><thead><tr>'
            '<th>EDB-ID</th><th>Date</th><th>Host</th><th>Service</th>'
            '<th>Source</th><th>Title</th><th>Reference</th>'
            '</tr></thead><tbody>' + "".join(exp_rows) + '</tbody></table></div>'
        )
    else:
        exploits_html = '<div class="card muted-note">No public exploit alerts recorded for this network.</div>'

    # Diff section
    new_ips = scan.get("new_ips") or []
    gone_ips = scan.get("gone_ips") or []
    port_changes = scan.get("port_changes") or {}
    if not new_ips and not gone_ips and not port_changes:
        diff_html = '<div class="card muted-note">No host or port changes vs previous scan (or baseline scan).</div>'
    else:
        diff_parts = []
        if new_ips:
            diff_parts.append(
                '<div class="diff-box"><div class="diff-label">New hosts</div>'
                + "".join(f'<span class="added">+ {_e(ip)}</span>' for ip in new_ips)
                + "</div>"
            )
        if gone_ips:
            diff_parts.append(
                '<div class="diff-box"><div class="diff-label">Disappeared hosts</div>'
                + "".join(f'<span class="removed">- {_e(ip)}</span>' for ip in gone_ips)
                + "</div>"
            )
        for ip, diff in sorted(port_changes.items()):
            lines_html = "".join(
                f'<span class="added">+ {_e(p)}</span>' for p in (diff.get("added") or [])
            ) + "".join(
                f'<span class="removed">- {_e(p)}</span>' for p in (diff.get("removed") or [])
            )
            diff_parts.append(
                f'<div class="diff-box"><div class="diff-label">Port changes · {_e(ip)}</div>'
                f'{lines_html}</div>'
            )
        diff_html = "".join(diff_parts)

    crit_stat_cls = "bad" if risk_counts.get("CRITICAL", 0) else "ok"
    cve_stat_cls = "bad" if (cve_by_sev.get("CRITICAL", 0) or summary["kev_count"]) else (
        "high" if cve_by_sev.get("HIGH", 0) else "ok"
    )
    exp_stat_cls = "bad" if summary["exploit_count"] else "ok"
    wifi_stat_cls = "warn" if summary["wifi_issues"] else "ok"

    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>DroidNet Sentinel Audit — {_e(scan['network'])}</title>\n"
        f"<style>\n{css}\n</style>\n"
        "</head>\n"
        "<body>\n"
        '<main class="report-wrap">\n'
        '  <header class="report-hero">\n'
        "    <div>\n"
        '      <div class="brand"><span class="logo">DS</span>'
        f'<span class="name">DroidNet Sentinel</span><span class="ver">v{_e(bundle["version"])}</span></div>\n'
        f'      <h1 style="margin-top:8px">Security Audit Report — {_e(scan["network"])}</h1>\n'
        "    </div>\n"
        '    <div class="report-meta">\n'
        f'      <span>Scan #{_e(scan["id"])}</span>\n'
        f'      <span>Captured: {_e(scan.get("scan_time") or "")}</span>\n'
        f'      <span>Generated: {_e(bundle["generated_at"])}</span>\n'
        "    </div>\n"
        "  </header>\n"
        '  <section class="summary">\n'
        f'    <div class="stat info"><div class="label">Hosts Scanned</div>'
        f'<div class="value">{summary["total_hosts"]}</div>'
        f'<div class="sub">M:{risk_counts.get("MEDIUM", 0)} · L:{risk_counts.get("LOW", 0)} · '
        f'Min:{risk_counts.get("MINIMAL", 0)} · ?: {risk_counts.get("UNKNOWN", 0)}</div></div>\n'
        f'    <div class="stat {crit_stat_cls}"><div class="label">Critical Hosts</div>'
        f'<div class="value">{risk_counts.get("CRITICAL", 0)}</div>'
        f'<div class="sub">Composite risk rating</div></div>\n'
        f'    <div class="stat {cve_stat_cls}"><div class="label">CVE Alerts</div>'
        f'<div class="value">{summary["total_cves"]}</div>'
        f'<div class="sub">Crit:{cve_by_sev.get("CRITICAL", 0)} · High:{cve_by_sev.get("HIGH", 0)} · '
        f'KEV:{summary["kev_count"]}</div></div>\n'
        f'    <div class="stat {exp_stat_cls}"><div class="label">Public Exploits</div>'
        f'<div class="value">{summary["exploit_count"]}</div>'
        f'<div class="sub">Hunter / Exploit-DB</div></div>\n'
        f'    <div class="stat {wifi_stat_cls}"><div class="label">802.11 Wi-Fi APs</div>'
        f'<div class="value">{summary["wifi_aps"]}</div>'
        f'<div class="sub">{summary["wifi_issues"]} posture issue(s)</div></div>\n'
        "  </section>\n"
        '  <section class="report-section"><h2>Prioritized Remediation</h2>'
        f"{recs_html}</section>\n"
        '  <section class="report-section"><h2>802.11 Wi-Fi Security Posture</h2>'
        f"{wifi_html}</section>\n"
        '  <section class="report-section"><h2>Discovered Hosts &amp; Services</h2>'
        f"{hosts_html}</section>\n"
        '  <section class="report-section"><h2>Vulnerability Findings (CVE / CISA KEV)</h2>'
        f"{cves_html}</section>\n"
        '  <section class="report-section"><h2>Public Exploits (Hunter)</h2>'
        f"{exploits_html}</section>\n"
        '  <section class="report-section"><h2>Changes vs Previous Scan</h2>'
        f"{diff_html}</section>\n"
        f'  <footer class="report-foot">Generated offline by DroidNet Sentinel v{_e(bundle["version"])} '
        f'· Authorised security auditing only</footer>\n'
        "</main>\n"
        "</body>\n"
        "</html>\n"
    )


def export_audit_report(
    fmt: str = "both",
    output_dir: Path | None = None,
    scan_id: int | None = None,
) -> list[Path]:
    """Export the collected audit bundle in the requested format(s)."""
    if fmt not in EXPORT_FORMATS:
        raise ValueError(
            f"Unsupported export format {fmt!r}. Choose from: {', '.join(EXPORT_FORMATS)}."
        )

    bundle = collect_audit_bundle(scan_id=scan_id)
    if bundle is None:
        rprint("[yellow][-] No matching scan found in the database. Run a scan first.[/yellow]")
        return []

    target_dir = Path(output_dir) if output_dir is not None else REPORTS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)

    safe_net = _sanitize_ssid(bundle["scan"]["network"])
    raw_ts = bundle["scan"].get("scan_time") or datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_ts = _sanitize_ssid(raw_ts)
    stem = f"audit_{safe_net}_{safe_ts}"

    if fmt == "both":
        exts = ("html", "md")
    elif fmt == "all":
        exts = ("html", "md", "json")
    else:
        exts = (fmt,)

    written: list[Path] = []
    resolved_dir = target_dir.resolve()
    for ext in exts:
        out_path = target_dir / f"{stem}.{ext}"
        if out_path.resolve().parent != resolved_dir:
            raise ValueError(f"Export path escapes output directory: {out_path}")

        if ext == "html":
            content = render_html_report(bundle)
        elif ext == "md":
            content = render_markdown_report(bundle)
        else:
            content = json.dumps(bundle, indent=2, ensure_ascii=False)

        out_path.write_text(content, encoding="utf-8")
        rprint(f"[green][+][/green] Exported {ext.upper()} report: [cyan]{esc(out_path)}[/cyan]")
        written.append(out_path)

    return written
