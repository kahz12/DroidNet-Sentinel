"""Unit tests for 802.11 Wi-Fi reconnaissance and security posture auditing."""
import io
import json
from types import SimpleNamespace

import pytest
from rich.console import Console

from droidnet.core import database as db
from droidnet.modules import wifi_recon


IW_SAMPLE = """\
BSS aa:bb:cc:dd:ee:01(on wlp3s0) -- associated
\tfreq: 5220.0
\tcapability: ESS Privacy ShortPreamble (0x1031)
\tsignal: -60.00 dBm
\tSSID: HomeNet 5G
\tDS Parameter set: channel 44
\tRSN:\t * Version: 1
\t\t * Group cipher: CCMP
\t\t * Pairwise ciphers: CCMP
\t\t * Authentication suites: PSK
\t\t * Capabilities: 1-PTKSA-RC 1-GTKSA-RC (0x0000)
BSS aa:bb:cc:dd:ee:02(on wlp3s0)
\tfreq: 2437.0
\tcapability: ESS (0x0001)
\tsignal: -55.00 dBm
\tSSID: HomeNet 5G
BSS aa:bb:cc:dd:ee:03(on wlp3s0)
\tfreq: 2412.0
\tcapability: ESS Privacy (0x0011)
\tsignal: -72.00 dBm
\tSSID: SafeWPA3
\tRSN:\t * Version: 1
\t\t * Pairwise ciphers: CCMP
\t\t * Authentication suites: SAE
\t\t * Capabilities: MFP-required MFP-capable (0x00c0)
BSS aa:bb:cc:dd:ee:04(on wlp3s0)
\tfreq: 2462.0
\tcapability: ESS Privacy (0x0011)
\tsignal: -78.00 dBm
\tSSID: LegacyRouter
\tRSN:\t * Version: 1
\t\t * Pairwise ciphers: TKIP CCMP
\t\t * Authentication suites: PSK
\tWPS:\t * Version: 1.0
\t\t * Wi-Fi Protected Setup State: 2 (Configured)
"""


@pytest.mark.parametrize("freq, expected", [
    (2412, 1), (2437, 6), (2462, 11), (2484, 14),
    (5180, 36), (5220, 44), (5745, 149), (5955, 1),
    (1234, None), (None, None),
])
def test_freq_to_channel(freq, expected):
    assert wifi_recon.freq_to_channel(freq) == expected


def test_parse_iw_scan_and_posture_assessment():
    aps = wifi_recon.parse_iw_scan(IW_SAMPLE)
    assert len(aps) == 4
    assessed = {ap["bssid"]: wifi_recon.assess_ap_posture(ap, aps) for ap in aps}

    home = assessed["AA:BB:CC:DD:EE:01"]
    assert home["associated"] is True
    assert home["channel"] == 44
    assert home["security"] == "WPA2"
    assert home["pmf"] == "disabled"
    assert home["deauth_vulnerable"] is True
    assert home["risk"] == "LOW"

    # Open sibling BSSID sharing SSID "HomeNet 5G" must be flagged as Evil Twin suspect.
    evil = assessed["AA:BB:CC:DD:EE:02"]
    assert evil["security"] == "OPEN"
    assert evil["risk"] == "CRITICAL"
    assert any("Evil Twin" in msg for msg in evil["issues"])

    # WPA3 with MFP-required is immune to 802.11 deauth.
    safe = assessed["AA:BB:CC:DD:EE:03"]
    assert safe["security"] == "WPA3"
    assert safe["pmf"] == "required"
    assert safe["deauth_vulnerable"] is False
    assert safe["risk"] == "MINIMAL"

    # Legacy TKIP + unlocked WPS elevates to MEDIUM.
    legacy = assessed["AA:BB:CC:DD:EE:04"]
    assert "TKIP" in legacy["ciphers"]
    assert legacy["wps"] == "enabled"
    assert legacy["risk"] == "MEDIUM"
    assert any("TKIP" in msg for msg in legacy["issues"])
    assert any("WPS" in msg for msg in legacy["issues"])


def test_parse_nmcli_and_termux_fallbacks():
    nm_out = (
        "*:AA\\:BB\\:CC\\:DD\\:EE\\:01:Cafe\\:WiFi:6:80:WPA2:pair_ccmp:pair_ccmp\n"
        " :AA\\:BB\\:CC\\:DD\\:EE\\:02:Guest:11:65:::\n"
    )
    nm_aps = wifi_recon.parse_nmcli_wifi(nm_out)
    assert len(nm_aps) == 2
    assert nm_aps[0]["associated"] is True and nm_aps[0]["ssid"] == "Cafe:WiFi"
    assert nm_aps[0]["security"] == "WPA2"
    assert nm_aps[1]["security"] == "OPEN"

    termux_json = json.dumps([
        {
            "bssid": "11:22:33:44:55:66",
            "ssid": "AndroidLab",
            "frequency_mhz": 5220,
            "rssi": -58,
            "capabilities": "[WPA2-PSK-CCMP][RSN-SAE-CCMP][MFPC][WPS][ESS]",
        }
    ])
    t_aps = wifi_recon.parse_termux_scan(termux_json, associated_bssid="11:22:33:44:55:66")
    assert len(t_aps) == 1
    assert t_aps[0]["associated"] is True
    assert t_aps[0]["security"] == "WPA2/WPA3"
    assert t_aps[0]["pmf"] == "optional"
    assert t_aps[0]["wps"] == "enabled"
    assert t_aps[0]["channel"] == 44


def test_scan_wifi_networks_uses_iw_scan_dump_without_root_and_persists(monkeypatch):
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        return SimpleNamespace(returncode=0, stdout=IW_SAMPLE, stderr="")

    monkeypatch.setattr(wifi_recon, "is_termux", lambda: False)
    monkeypatch.setattr(wifi_recon, "check_root", lambda: False)
    monkeypatch.setattr(wifi_recon, "resolve_command", lambda c: "/usr/sbin/iw" if c == "iw" else None)
    monkeypatch.setattr(wifi_recon, "get_default_iface", lambda: "wlp3s0")
    monkeypatch.setattr(wifi_recon.subprocess, "run", fake_run)

    rec = Console(file=io.StringIO(), record=True, width=200, color_system=None)
    monkeypatch.setattr(wifi_recon, "console", rec)
    monkeypatch.setattr(wifi_recon, "rprint", rec.print)

    aps = wifi_recon.run_wifi_recon()
    assert calls == [["/usr/sbin/iw", "dev", "wlp3s0", "scan", "dump"]]
    assert len(aps) == 4
    assert aps[0]["associated"] is True

    stored = db.get_latest_wifi_audit(ssid="HomeNet 5G")
    assert len(stored) == 2
    assert stored[0]["bssid"] == "AA:BB:CC:DD:EE:01"
    assert wifi_recon.get_associated_ap_hint()["bssid"] == "AA:BB:CC:DD:EE:01"


def test_display_wifi_table_preserves_bssid_hex_and_handles_narrow_terminals(monkeypatch):
    # Even on a default Console(emoji=True) at 100 columns, :AB:/:CD: inside a
    # BSSID must never turn into emojis and Notes must drop cleanly instead of
    # truncating the BSSID.
    rec = Console(file=io.StringIO(), record=True, width=100, color_system=None)
    monkeypatch.setattr(wifi_recon, "console", rec)
    monkeypatch.setattr(wifi_recon, "rprint", rec.print)

    wifi_recon.display_wifi_table([
        {
            "ssid": "Net:ab:cd",
            "bssid": "E4:AB:89:56:48:CD",
            "channel": 44,
            "signal": -62.0,
            "security": "WPA2",
            "ciphers": ["CCMP"],
            "pmf": "disabled",
            "wps": "enabled",
            "associated": True,
            "deauth_vulnerable": True,
            "risk": "MEDIUM",
            "issues": ["UNIQUE-WIFI-NOTE"],
        }
    ])

    text = rec.export_text()
    assert "E4:AB:89:56:48:CD" in text
    assert "Net:ab:cd" in text
    assert "\U0001f18e" not in text  # 🆎
    assert "\U0001f4bf" not in text  # 💿
    assert "UNIQUE-WIFI-NOTE" not in text
    assert "Wi-Fi issue notes hidden on narrow terminals" in text


def test_parse_iw_does_not_duplicate_base_cipher_for_256bit():
    sample = (
        "BSS aa:bb:cc:dd:ee:99(on wlan0)\n"
        "\tfreq: 5180.0\n"
        "\tsignal: -45.0 dBm\n"
        "\tSSID: StrongNet\n"
        "\tRSN:\t * Version: 1\n"
        "\t\t * Pairwise ciphers: CCMP-256 GCMP-256\n"
        "\t\t * Authentication suites: SAE\n"
    )
    aps = wifi_recon.parse_iw_scan(sample)
    assert aps[0]["ciphers"] == ["CCMP-256", "GCMP-256"]


def test_parse_termux_wpa3_only_and_malformed_numbers():
    payload = json.dumps([
        {
            "bssid": "aa:bb:cc:dd:ee:10",
            "ssid": "PureWPA3",
            "frequency_mhz": "bad",
            "rssi": "",
            "capabilities": "[WPA2-SAE-CCMP][WPS-PBC][ESS]",
        }
    ])
    aps = wifi_recon.parse_termux_scan(payload)
    assert len(aps) == 1
    assert aps[0]["security"] == "WPA3"
    assert aps[0]["wps"] == "enabled"
    assert aps[0]["freq"] is None and aps[0]["signal"] is None


def test_format_signal_distinguishes_dbm_and_nmcli_percent():
    assert wifi_recon.format_signal(-58.0) == "-58 dBm"
    assert wifi_recon.format_signal(82.0) == "82%"
    assert wifi_recon.format_signal(None) == "—"


def test_run_wifi_recon_logs_summary_and_sanitizes_ssid(monkeypatch):
    infos = []
    monkeypatch.setattr(wifi_recon.log, "info", lambda msg, *a: infos.append(msg % a if a else msg))
    monkeypatch.setattr(wifi_recon, "init_db", lambda: None)
    monkeypatch.setattr(wifi_recon, "save_wifi_audit", lambda _aps, _batch: None)
    monkeypatch.setattr(wifi_recon, "display_wifi_table", lambda _aps: None)
    monkeypatch.setattr(
        wifi_recon,
        "scan_wifi_networks",
        lambda iface=None: [
            {"ssid": "Evil\nFakeLog", "bssid": "AA:BB:CC:DD:EE:FF", "associated": True},
            {"ssid": "Guest", "bssid": "11:22:33:44:55:66", "associated": False},
        ],
    )

    wifi_recon.run_wifi_recon(iface="wlp3s0")

    assert len(infos) == 1
    assert "wifi recon finished iface=wlp3s0 aps=2" in infos[0]
    assert "associated=Evil FakeLog" in infos[0]
    assert "\n" not in infos[0]
