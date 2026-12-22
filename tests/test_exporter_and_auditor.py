"""Unit tests for the audit report exporter and unified full-audit orchestrator."""

import json

import pytest

from droidnet.core import database as db
from droidnet.modules import auditor, exporter


def _seed_full_audit_db(network: str = "HomeLab") -> int:
    """Populate SQLite with two scans (diff), CVEs (incl. KEV), exploits and Wi-Fi audit."""
    db.init_db()
    db.save_scan(
        network,
        "20261128_100000",
        {"192.168.1.1": ["80/tcp open http lighttpd 1.4.55"]},
        {"192.168.1.1": {"hostname": "router", "vendor": "TP-Link"}},
    )
    scan_id = db.save_scan(
        network,
        "20261129_120000",
        {
            "192.168.1.1": [
                "80/tcp open http lighttpd 1.4.55 [nse: http-title: Router Admin]",
                "23/tcp open telnet BusyBox telnetd",
            ],
            "192.168.1.50": ["Shield intact"],
        },
        {
            "192.168.1.1": {"hostname": "router", "vendor": "TP-Link", "mac": "AA:BB:CC:DD:EE:01"},
            "192.168.1.50": {"hostname": "phone", "os": "Android"},
        },
    )
    db.save_cve_alert(
        cve_id="CVE-2024-9999",
        severity="CRITICAL",
        score=9.8,
        service="lighttpd 1.4.55",
        ip="192.168.1.1",
        summary="Remote code execution in lighttpd.",
        impact="CISA KEV actively exploited vulnerability.",
        network=network,
        scan_id=scan_id,
        match_type="cpe",
    )
    db.save_exploit_alert(
        edb_id="51234",
        title="lighttpd 1.4.55 RCE PoC",
        path="https://www.exploit-db.com/exploits/51234",
        date_published="2024-06-01",
        service="lighttpd 1.4.55",
        ip="192.168.1.1",
        network=network,
        source="exploitdb",
        scan_id=scan_id,
    )
    db.save_wifi_audit(
        [
            {
                "ssid": "HomeLab",
                "bssid": "AA:BB:CC:DD:EE:01",
                "channel": 36,
                "signal": -45.0,
                "security": "WPA2",
                "ciphers": ["CCMP"],
                "pmf": "disabled",
                "wps": "enabled",
                "associated": True,
                "deauth_vulnerable": True,
                "risk": "MEDIUM",
                "issues": [
                    "WPS enabled (unlocked)",
                    "PMF (802.11w) disabled — vulnerable to 802.11 deauth",
                ],
            }
        ],
        batch_id="20261129_120000",
    )
    db.refresh_scan_host_risks(scan_id)
    return scan_id


# ── exporter: collect_audit_bundle ─────────────────────────────────

def test_collect_audit_bundle_returns_none_when_db_empty():
    db.init_db()
    assert exporter.collect_audit_bundle() is None
    assert exporter.collect_audit_bundle(scan_id=999) is None


def test_collect_audit_bundle_aggregates_all_sources_and_strips_target_suffix():
    scan_id = _seed_full_audit_db(network="HomeLab [target: 192.168.1.1]")
    bundle = exporter.collect_audit_bundle(scan_id=scan_id)
    assert bundle is not None
    assert bundle["scan"]["id"] == scan_id
    assert bundle["summary"]["total_hosts"] == 2
    assert bundle["summary"]["risk_counts"]["CRITICAL"] == 1
    assert bundle["summary"]["total_cves"] == 1
    assert bundle["summary"]["kev_count"] == 1
    assert bundle["summary"]["exploit_count"] == 1
    assert bundle["summary"]["wifi_aps"] == 1
    assert bundle["summary"]["wifi_issues"] == 2
    assert "192.168.1.50" in bundle["scan"]["new_ips"]
    assert "192.168.1.1" in bundle["scan"]["port_changes"]
    priorities = [r["priority"] for r in bundle["recommendations"]]
    assert "P0" in priorities and "P1" in priorities and "P2" in priorities


def test_collect_audit_bundle_expands_same_router_radios_but_excludes_neighbors():
    db.init_db()
    scan_id = db.save_scan("HomeNet 5G", "20261130_100000", {"192.168.2.1": ["Shield intact"]})
    db.save_wifi_audit(
        [
            {
                "ssid": "HomeNet 5G", "bssid": "EC:75:0C:C8:B1:72", "channel": 44,
                "signal": -56.0, "security": "WPA2", "ciphers": ["CCMP"],
                "pmf": "disabled", "wps": "locked", "associated": True,
                "deauth_vulnerable": True, "risk": "LOW",
                "issues": ["PMF (802.11w) disabled"],
            },
            {
                "ssid": "HomeNet", "bssid": "EC:75:0C:C8:B1:70", "channel": 11,
                "signal": -61.0, "security": "WPA2", "ciphers": ["CCMP", "TKIP"],
                "pmf": "disabled", "wps": "locked", "associated": False,
                "deauth_vulnerable": True, "risk": "MEDIUM",
                "issues": ["Deprecated TKIP cipher enabled"],
            },
            {
                "ssid": "", "bssid": "EE:75:0C:C8:B1:70", "channel": 11,
                "signal": -63.0, "security": "WPA2", "ciphers": ["CCMP"],
                "pmf": "disabled", "wps": "disabled", "associated": False,
                "deauth_vulnerable": True, "risk": "LOW",
                "issues": ["PMF (802.11w) disabled"],
            },
            {
                "ssid": "NeighborNet", "bssid": "EC:75:0C:1C:E1:70", "channel": 1,
                "signal": -83.0, "security": "WPA2", "ciphers": ["CCMP"],
                "pmf": "disabled", "wps": "enabled", "associated": False,
                "deauth_vulnerable": True, "risk": "MEDIUM",
                "issues": ["WPS enabled (unlocked)"],
            },
        ],
        batch_id="20261130_100000",
    )

    bundle = exporter.collect_audit_bundle(scan_id=scan_id)
    assert bundle is not None
    bssids = {ap["bssid"] for ap in bundle["wifi"]}
    assert bssids == {"EC:75:0C:C8:B1:72", "EC:75:0C:C8:B1:70", "EE:75:0C:C8:B1:70"}
    assert any("TKIP" in rec["title"] for rec in bundle["recommendations"])


# ── exporter: Markdown & HTML rendering + escaping ─────────────────

def test_render_markdown_and_html_escape_hostile_input():
    hostile_ssid = '<script>alert("xss")</script> | Evil\nSSID'
    scan_id = db.save_scan(
        hostile_ssid,
        "20261129_150000",
        {"10.0.0.2": ['80/tcp open http <img src=x onerror=alert(1)> | line2\nbreak']},
        {"10.0.0.2": {"hostname": "<b>bad</b>"}},
    )
    db.save_exploit_alert(
        edb_id="999",
        title="<svg onload=alert(1)> | Bad",
        path="javascript:alert(1)",
        date_published="2025-01-01",
        service="http",
        ip="10.0.0.2",
        network=hostile_ssid,
        source="exploitdb",
        scan_id=scan_id,
    )
    db.save_exploit_alert(
        edb_id="51234",
        title="Trusted link exploit",
        path="https://www.exploit-db.com/exploits/51234",
        date_published="2025-01-02",
        service="http",
        ip="10.0.0.2",
        network=hostile_ssid,
        source="exploitdb",
        scan_id=scan_id,
    )

    bundle = exporter.collect_audit_bundle(scan_id=scan_id)
    assert bundle is not None

    md = exporter.render_markdown_report(bundle)
    assert "## Executive Summary" in md
    assert "## Prioritized Remediation" in md
    assert "## 802.11 Wi-Fi Security Posture" in md
    assert "## Discovered Hosts & Services" in md
    assert "## Vulnerability Findings (CVE / CISA KEV)" in md
    assert "## Public Exploits (Hunter)" in md
    assert "## Changes vs Previous Scan" in md
    assert r"\|" in md
    # Hostile newline inside SSID must not split the metadata bullet line
    ssid_line = next(line for line in md.splitlines() if line.startswith("- **Network:**"))
    assert "Evil SSID" in ssid_line

    html_doc = exporter.render_html_report(bundle)
    assert "<style>" in html_doc
    assert "<script>" not in html_doc
    assert "<img src=x" not in html_doc
    assert "<svg onload=" not in html_doc
    assert 'href="javascript:' not in html_doc
    assert 'href="https://www.exploit-db.com/exploits/51234"' in html_doc
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in html_doc


# ── exporter: export_audit_report ──────────────────────────────────

@pytest.mark.parametrize("fmt, expected_exts", [
    ("both", {".html", ".md"}),
    ("html", {".html"}),
    ("md",   {".md"}),
    ("json", {".json"}),
    ("all",  {".html", ".md", ".json"}),
])
def test_export_audit_report_writes_requested_formats(tmp_path, fmt, expected_exts):
    scan_id = _seed_full_audit_db()
    files = exporter.export_audit_report(fmt=fmt, output_dir=tmp_path, scan_id=scan_id)
    assert {p.suffix for p in files} == expected_exts
    for path in files:
        assert path.exists()
        assert path.resolve().parent == tmp_path.resolve()
        if path.suffix == ".json":
            parsed = json.loads(path.read_text(encoding="utf-8"))
            assert parsed["scan"]["id"] == scan_id


def test_export_audit_report_sanitizes_traversal_ssid(tmp_path):
    db.init_db()
    scan_id = db.save_scan("../../etc/passwd", "20261129_150000", {"192.168.1.2": []})
    files = exporter.export_audit_report(fmt="both", output_dir=tmp_path, scan_id=scan_id)
    assert len(files) == 2
    for path in files:
        assert path.resolve().parent == tmp_path.resolve()
        assert ".." not in path.name


def test_export_audit_report_rejects_unknown_format(tmp_path):
    with pytest.raises(ValueError, match="Unsupported export format"):
        exporter.export_audit_report(fmt="pdf", output_dir=tmp_path)


def test_export_audit_report_returns_empty_when_no_scans(tmp_path):
    db.init_db()
    assert exporter.export_audit_report(fmt="both", output_dir=tmp_path) == []


# ── auditor: run_full_audit ────────────────────────────────────────

def test_run_full_audit_orchestrates_all_stages(monkeypatch, tmp_path):
    db.init_db()
    events = []

    def fake_wifi():
        events.append("wifi")
        ap = {
            "ssid": "CorpWiFi", "bssid": "11:22:33:44:55:66", "channel": 6,
            "signal": -55.0, "security": "WPA2", "ciphers": ["CCMP"],
            "pmf": "disabled", "wps": "disabled", "associated": True,
            "deauth_vulnerable": True, "risk": "LOW",
            "issues": ["PMF (802.11w) disabled — vulnerable to 802.11 deauth"],
        }
        db.save_wifi_audit([ap], "20261129_160000")
        return [ap]

    def fake_sentinel(**kwargs):
        events.append(("sentinel", kwargs["profile"], kwargs["target"]))
        db.save_scan(
            "CorpWiFi",
            "20261129_160100",
            {"192.168.10.1": ["80/tcp open http nginx 1.18.0"]},
        )

    def fake_cve(**kwargs):
        events.append(("cve", kwargs["days_back"], kwargs["scan"]["id"]))
        return [{"cve_id": "CVE-2025-0001"}]

    def fake_hunter(**kwargs):
        events.append(("hunter", kwargs["scan"]["id"]))
        return [{"edb_id": "12345"}]

    def fake_export(fmt="both", scan_id=None):
        events.append(("export", fmt, scan_id))
        return exporter.export_audit_report(fmt=fmt, output_dir=tmp_path, scan_id=scan_id)

    monkeypatch.setattr(auditor, "run_wifi_recon", fake_wifi)
    monkeypatch.setattr(auditor, "run_sentinel", fake_sentinel)
    monkeypatch.setattr(auditor, "run_cve_watcher", fake_cve)
    monkeypatch.setattr(auditor, "run_hunter", fake_hunter)
    monkeypatch.setattr(auditor, "export_audit_report", fake_export)

    summary = auditor.run_full_audit(profile="standard", export_format="both")

    assert summary["network"] == "CorpWiFi"
    assert summary["hosts"] == 1
    assert summary["wifi_aps"] == 1
    assert summary["cves"] == 1
    assert summary["exploits"] == 1
    assert len(summary["exported_files"]) == 2
    assert events[0] == "wifi"
    assert events[1] == ("sentinel", "standard", None)
    assert events[2][0] == "cve" and events[2][1] is None
    assert events[3][0] == "hunter"
    assert events[4][0] == "export"


def test_run_full_audit_survives_wifi_failure_and_skips_cve_when_no_open_ports(
    monkeypatch, tmp_path
):
    db.init_db()
    called = []

    monkeypatch.setattr(
        auditor, "run_wifi_recon",
        lambda: (_ for _ in ()).throw(RuntimeError("no wireless interface")),
    )
    monkeypatch.setattr(
        auditor, "run_sentinel",
        lambda **kw: db.save_scan("WiredLAN", "20261129_170000",
                                  {"10.0.0.5": ["Shield intact"]}),
    )
    monkeypatch.setattr(auditor, "run_cve_watcher", lambda **kw: called.append("cve"))
    monkeypatch.setattr(auditor, "run_hunter", lambda **kw: called.append("hunter"))
    monkeypatch.setattr(
        auditor, "export_audit_report",
        lambda fmt="both", scan_id=None: exporter.export_audit_report(
            fmt=fmt, output_dir=tmp_path, scan_id=scan_id
        ),
    )

    summary = auditor.run_full_audit(profile="quick", export_format="md")
    assert summary["wifi_aps"] == 0
    assert summary["hosts"] == 1
    assert summary["cves"] == 0
    assert summary["exploits"] == 0
    assert called == []
    assert len(summary["exported_files"]) == 1


def test_run_full_audit_rejects_public_target_before_running_anything(monkeypatch):
    called = []
    monkeypatch.setattr(auditor, "run_wifi_recon", lambda: called.append("wifi"))
    monkeypatch.setattr(auditor, "run_sentinel", lambda **kw: called.append("sentinel"))

    with pytest.raises(ValueError, match="allow-public"):
        auditor.run_full_audit(target="8.8.8.8", allow_public=False)
    assert called == []


def test_run_full_audit_handles_sentinel_saving_no_scan(monkeypatch):
    db.init_db()
    monkeypatch.setattr(auditor, "run_wifi_recon", lambda: [])
    monkeypatch.setattr(auditor, "run_sentinel", lambda **kw: None)
    summary = auditor.run_full_audit()
    assert summary["scan_id"] is None
    assert summary["exported_files"] == []


def test_collect_audit_bundle_scopes_alerts_to_scanned_hosts_and_sorts_ips_numerically():
    db.init_db()
    scan_id = db.save_scan(
        "HomeLab",
        "20261130_100000",
        {"192.168.1.10": ["22/tcp open ssh"], "192.168.1.2": ["22/tcp open ssh"]},
    )
    # Alert on a host NOT in this scan must not leak into this scan's report.
    db.save_cve_alert(
        cve_id="CVE-2025-1111", severity="CRITICAL", score=9.8, service="ssh",
        ip="192.168.1.99", summary="stale host", impact="x", network="HomeLab", match_type="cpe",
    )
    db.save_exploit_alert(
        edb_id="99999", title="stale exploit", path="https://www.exploit-db.com/exploits/99999",
        date_published="2025-01-01", service="ssh", ip="192.168.1.99", network="HomeLab",
    )
    bundle = exporter.collect_audit_bundle(scan_id=scan_id)
    assert bundle["cves"] == []
    assert bundle["exploits"] == []
    ordered_ips = [ip for ip, *_ in exporter._sorted_hosts(bundle["scan"])]
    assert ordered_ips == ["192.168.1.2", "192.168.1.10"]


def test_md_cell_escapes_backticks_and_raw_html():
    escaped = exporter._md_cell("`evil` <script>x</script> | cell")
    assert "\\`evil\\`" in escaped
    assert "<script>" not in escaped and "&lt;script&gt;" in escaped
    assert "\\|" in escaped


def test_run_full_audit_uses_returned_scan_id_even_if_another_scan_arrives(monkeypatch, tmp_path):
    db.init_db()

    def fake_sentinel(**kwargs):
        own_id = db.save_scan("OwnNet", "20261130_110000", {"10.0.0.1": ["Shield intact"]})
        # Simulate a concurrent daemon saving a scan right after ours.
        db.save_scan("DaemonNet", "20261130_110001", {"10.0.0.2": ["Shield intact"]})
        return own_id

    monkeypatch.setattr(auditor, "run_wifi_recon", lambda: [])
    monkeypatch.setattr(auditor, "run_sentinel", fake_sentinel)
    monkeypatch.setattr(
        auditor, "export_audit_report",
        lambda fmt="both", scan_id=None: exporter.export_audit_report(
            fmt=fmt, output_dir=tmp_path, scan_id=scan_id
        ),
    )

    summary = auditor.run_full_audit(profile="quick", export_format="md")
    assert summary["network"] == "OwnNet"


def test_collect_audit_bundle_excludes_stale_alerts_after_service_upgrade_or_close():
    db.init_db()
    scan1 = db.save_scan(
        "HomeLab", "20261130_100000",
        {
            "192.168.1.1": ["80/tcp open http lighttpd 1.4.55"],
            "192.168.1.2": ["22/tcp open ssh OpenSSH 8.2p1"],
        },
    )
    db.save_cve_alert(
        cve_id="CVE-2024-9999", severity="CRITICAL", score=9.8,
        service="lighttpd 1.4.55", ip="192.168.1.1", summary="outdated lighttpd advisory",
        impact="CISA KEV", network="HomeLab", scan_id=scan1, match_type="cpe",
    )
    db.save_exploit_alert(
        edb_id="EDB-51234", title="old PoC", path="https://www.exploit-db.com/exploits/51234",
        date_published="2024-06-01", service="OpenSSH 8.2p1", ip="192.168.1.2",
        network="HomeLab", scan_id=scan1,
    )

    # Scan 2: .1 upgraded to 1.4.76 and .2 closed all ports.
    scan2 = db.save_scan(
        "HomeLab", "20261201_100000",
        {
            "192.168.1.1": ["80/tcp open http lighttpd 1.4.76"],
            "192.168.1.2": ["Shield intact"],
        },
    )
    db.refresh_scan_host_risks(scan2)
    bundle = exporter.collect_audit_bundle(scan_id=scan2)
    assert bundle is not None
    assert bundle["cves"] == []
    assert bundle["exploits"] == []
    assert bundle["summary"]["risk_counts"]["CRITICAL"] == 0
