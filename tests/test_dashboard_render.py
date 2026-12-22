"""Rendering tests for the dashboard host cards, focused on UNKNOWN hosts."""
import os
import re

import pytest

pytest.importorskip("flask")

from droidnet.core import database as db

os.environ.setdefault("SENTINEL_PASS", "test-import-only")
from droidnet.web import dashboard as dash

UNKNOWN_IP = "192.0.2.10"
MINIMAL_IP = "192.0.2.20"
CRITICAL_IP = "192.0.2.30"


@pytest.fixture
def html(monkeypatch, tmp_path):
    """Render the dashboard for a scan with one UNKNOWN, MINIMAL and CRITICAL host."""
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "history.db")
    db.init_db()
    targets = {
        UNKNOWN_IP: ["Error: timeout", "Error: host unreachable"],
        MINIMAL_IP: [],
        CRITICAL_IP: ["23/tcp open telnet"],
    }
    # Two identical scans so the newest has no "new" hosts — the "new"
    # accent would otherwise mask the risk-based border.
    db.save_scan("test", "a", targets)
    db.save_scan("test", "b", targets)

    client = dash.app.test_client()
    with client.session_transaction() as sess:
        sess["authenticated"] = True
    resp = client.get("/")
    assert resp.status_code == 200
    return resp.get_data(as_text=True)


def _host_classes(html: str, ip: str) -> set[str]:
    m = re.search(
        r'<div class="(host[^"]*)">\s*<div class="host-head">\s*'
        r'<span class="ip">' + re.escape(ip) + r"</span>",
        html,
    )
    assert m, f"host card for {ip} not rendered"
    return set(m.group(1).split())


def _risk_badge_classes(html: str, ip: str) -> set[str]:
    m = re.search(
        r'<span class="ip">' + re.escape(ip) + r'</span>.*?<span class="(risk[^"]*)"',
        html,
        re.S,
    )
    assert m, f"risk badge for {ip} not rendered"
    return set(m.group(1).split())


def test_unknown_host_is_not_styled_as_healthy(html):
    # Bare "host" falls back to the green --ok border; UNKNOWN must not.
    assert _host_classes(html, UNKNOWN_IP) == {"host", "unknown"}
    assert _host_classes(html, MINIMAL_IP) == {"host"}
    assert _host_classes(html, CRITICAL_IP) == {"host", "vuln"}


def _stylesheet(client, page_html: str) -> str:
    """Fetch the linked stylesheet from *page_html* via Flask's test client."""
    m = re.search(r'<link rel="stylesheet" href="([^"]+)"', page_html)
    assert m, "page does not link a stylesheet"
    resp = client.get(m.group(1))
    assert resp.status_code == 200
    return resp.get_data(as_text=True)


def test_unknown_host_has_own_border_style(html):
    css = _stylesheet(dash.app.test_client(), html)
    assert re.search(r"\.host\.unknown\s*\{[^}]*border-left", css)


def test_unknown_badge_is_distinct_from_medium(html):
    assert "r-unknown" in _risk_badge_classes(html, UNKNOWN_IP)
    assert "r-medium" not in _risk_badge_classes(html, UNKNOWN_IP)


def test_unknown_port_lines_render_as_block_lines(html):
    assert '<span class="unknown-line">? Error: timeout</span>' in html
    assert '<span class="unknown-line">? Error: host unreachable</span>' in html
    css = _stylesheet(dash.app.test_client(), html)
    assert re.search(r"\.ports \.unknown-line\s*\{[^}]*display:\s*block", css)


@pytest.mark.parametrize("path", ["/", "/help", "/alerts", "/wifi", "/guard-log"])
def test_every_risk_class_used_is_styled(path):
    # Every page links /static/style.css; every r-* class rendered in HTML
    # must have a colour rule defined in that stylesheet.
    for i, severity in enumerate(("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")):
        db.save_cve_alert(cve_id=f"CVE-2026-{i:04}", severity=severity, score=None,
                          service="svc 1.0", ip=f"192.0.2.{i + 1}", summary="s",
                          impact=None, network="lab")
    db.save_scan("lab", "20261109_120000", {"192.0.2.1": ["80/tcp open http"]})
    db.save_wifi_audit([{
        "ssid": "lab", "bssid": "AA:BB:CC:DD:EE:FF", "channel": 6, "signal": -55.0,
        "security": "WPA2", "ciphers": ["CCMP"], "pmf": "disabled", "wps": "enabled",
        "associated": True, "deauth_vulnerable": True, "risk": "MEDIUM",
        "issues": ["WPS enabled (unlocked)"],
    }], "20261109_120000")
    db.record_guard_event("cut", ip="192.0.2.99", network="lab", reason="not in trusted_ips")
    client = dash.app.test_client()
    with client.session_transaction() as sess:
        sess["authenticated"] = True
    resp = client.get(path)
    assert resp.status_code == 200
    page = resp.get_data(as_text=True)
    css = _stylesheet(client, page)
    for cls in ("r-critical", "r-high", "r-medium", "r-low", "r-minimal", "r-unknown"):
        if re.search(r'class="[^"]*\b' + cls + r'\b', page):
            assert re.search(r"(?m)^\s*\." + cls + r"\s*\{[^}]*color:", css), \
                f"{path} uses .{cls} but stylesheet defines no colour for it"


def test_legend_explains_unknown(html):
    legend = re.search(r'<div class="legend">(.*?)</div>', html, re.S)
    assert legend, "legend not rendered"
    assert 'class="dot r-unknown"' in legend.group(1)
    assert "Unknown" in legend.group(1)


def test_host_card_renders_and_escapes_device_metadata(monkeypatch, tmp_path):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "meta_render.db")
    db.init_db()
    targets = {
        "192.0.2.10": ["80/tcp open http"],
        "192.0.2.11": ["Shield intact"],
    }
    metadata = {
        "192.0.2.10": {
            "hostname": "<script>alert(1)</script>",
            "mac": "02:AA:BB:CC:DD:EE",
            "os": "Android 14",
        },
        "192.0.2.11": {
            "hostname": "speaker.lan",
            "model": "Google Nest Mini",
            "mac": "AA:BB:CC:DD:EE:FF",
        },
    }
    db.save_scan("home", "20261129_120000", targets, metadata)

    client = dash.app.test_client()
    with client.session_transaction() as sess:
        sess["authenticated"] = True
    page = client.get("/").get_data(as_text=True)

    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "Randomized MAC" in page
    assert "Android 14" in page
    assert "speaker.lan" in page
    assert "Google Nest Mini" in page
    assert "AA:BB:CC:DD:EE:FF" in page

    api = client.get("/api/reports").json
    assert api[0]["metadata"]["192.0.2.11"]["model"] == "Google Nest Mini"


def test_low_and_medium_hosts_use_distinct_non_critical_classes(monkeypatch, tmp_path):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "tiers.db")
    db.init_db()
    targets = {
        "192.0.2.1": ["22/tcp open ssh"],
        "192.0.2.2": ["80/tcp open http"],
        "192.0.2.3": ["23/tcp open telnet"],
    }
    db.save_scan("tiers", "a", targets)
    db.save_scan("tiers", "b", targets)
    client = dash.app.test_client()
    with client.session_transaction() as sess:
        sess["authenticated"] = True
    page = client.get("/").get_data(as_text=True)
    assert _host_classes(page, "192.0.2.1") == {"host", "low"}
    assert _host_classes(page, "192.0.2.2") == {"host", "medium"}
    assert _host_classes(page, "192.0.2.3") == {"host", "vuln"}
