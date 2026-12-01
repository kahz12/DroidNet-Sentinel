"""
Single source of truth for host risk classification.

A host's base risk is derived from its open ports plus high-confidence service
or NSE misconfiguration signals:

    CRITICAL → FTP/Telnet/SMB/NetBIOS/RDP, or confirmed critical exposure
               (ADB over TCP, unauthenticated Docker API, anonymous FTP/MQTT)
    MEDIUM   → HTTP/DNS/SSDP/NFS/MQTT/CoAP, sensitive UDP (SNMP/TFTP/SSDP/CoAP)
               or exposed DB/management ports (Redis/MongoDB/Elasticsearch/WinRM)
    LOW      → has open ports but none of the above
    MINIMAL  → no open ports (closed host)
    UNKNOWN  → failed or inconclusive scan

Composite risk (``elevate_risk``) promotes a host's stored risk when CVE
Watcher or Hunter records confirmed CRITICAL/HIGH/KEV CVEs or public exploits.
"""

import re

# Frozensets so callers cannot mutate the canonical sets by accident.
_CRITICAL: frozenset[str] = frozenset({
    "21/tcp",   # FTP
    "23/tcp",   # Telnet
    "445/tcp",  # SMB over TCP
    "139/tcp",  # NetBIOS Session Service
    "3389/tcp", # RDP
})

_MEDIUM: frozenset[str] = frozenset({
    "80/tcp",   # HTTP
    "8080/tcp", # HTTP alt
    "53/tcp",   # DNS over TCP
    "1900/tcp", # SSDP
    "2049/tcp", # NFS
    "1883/tcp", # MQTT (often unauthenticated)
    "8883/tcp", # MQTT over TLS
    "5683/tcp", # CoAP
})

# Additional sensitive UDP / database / remote-admin ports elevated to MEDIUM
# (kept outside _MEDIUM so the canonical CLI port legend stays concise).
_ELEVATED_MEDIUM_PORTS: frozenset[str] = frozenset({
    "69/udp",     # TFTP
    "161/udp",    # SNMP
    "1900/udp",   # SSDP over UDP
    "5683/udp",   # CoAP over UDP
    "5985/tcp",   # WinRM HTTP
    "5986/tcp",   # WinRM HTTPS
    "6379/tcp",   # Redis
    "9200/tcp",   # Elasticsearch
    "27017/tcp",  # MongoDB
})

_CLOSED_MARKER = "Shield intact"

_PORT_LINE = re.compile(r"\d+/(?:tcp|udp)\s+open\b")

# Confirmed critical exposure cues inside open port lines / NSE summaries.
_CRITICAL_EXPOSURE_RE = re.compile(
    r"\bandroid debug bridge\b"
    r"|\bopen\s+adb\b"
    r"|\b2375/tcp\s+open\s+docker\b"
    r"|\[nse:[^\]]*ftp-anon:\s*anonymous ftp login allowed"
    r"|\[nse:[^\]]*mqtt-subscribe:\s*anonymous mqtt subscribe allowed",
    re.IGNORECASE,
)

_RISK_ORDER = {
    "MINIMAL":  0,
    "LOW":      1,
    "MEDIUM":   2,
    "CRITICAL": 3,
}


def is_port_line(entry) -> bool:
    """True for an open-port line such as "80/tcp open http nginx 1.18.0"."""
    return isinstance(entry, str) and bool(_PORT_LINE.match(entry))


def is_scan_error(entry) -> bool:
    """True for the markers of a host that could not be assessed."""
    return isinstance(entry, str) and (entry == "Error" or entry.startswith("Error:"))


def classify_risk(ports: list[str]) -> str:
    """
    Plain-text risk label for a host based on its open ports and NSE cues.

    Possible return values: MINIMAL / LOW / MEDIUM / CRITICAL / UNKNOWN.
    """
    if not ports or ports == [_CLOSED_MARKER]:
        return "MINIMAL"
    if any(is_scan_error(entry) for entry in ports):
        return "UNKNOWN"

    level = "LOW"
    for entry in ports:
        tokens = entry.split(None, 1)
        head = tokens[0] if tokens else ""
        if head in _CRITICAL or _CRITICAL_EXPOSURE_RE.search(entry):
            return "CRITICAL"
        if head in _MEDIUM or head in _ELEVATED_MEDIUM_PORTS:
            level = "MEDIUM"
    return level


def elevate_risk(
    base_risk: str,
    *,
    worst_cve: str | None = None,
    has_kev: bool = False,
    exploit_count: int = 0,
) -> str:
    """Promote *base_risk* when confirmed CVEs, CISA KEV or public exploits exist.

    Never lowers a host's existing risk tier.
    """
    target: str | None = None
    if has_kev or worst_cve == "CRITICAL" or exploit_count > 0:
        target = "CRITICAL"
    elif worst_cve in ("HIGH", "MEDIUM"):
        target = "MEDIUM"

    if target is None:
        return base_risk
    if base_risk not in _RISK_ORDER:
        return target
    return target if _RISK_ORDER[target] > _RISK_ORDER[base_risk] else base_risk


__all__ = ["classify_risk", "elevate_risk", "is_port_line", "is_scan_error"]
