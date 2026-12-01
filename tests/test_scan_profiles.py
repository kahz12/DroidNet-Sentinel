"""Tests for scan profiles (quick/standard/deep), safe NSE parsing and --target."""
from types import SimpleNamespace

import pytest

from droidnet.cli import args as cli
from droidnet.modules import sentinel


def _ok(xml: str):
    return SimpleNamespace(returncode=0, stdout=xml, stderr="")


def _xml(ports_xml: str) -> str:
    return (
        f'<nmaprun><host><status state="up"/><ports>{ports_xml}</ports></host>'
        '<runstats><finished exit="success"/></runstats></nmaprun>'
    )


def test_port_scan_args_include_curated_iot_ports_and_udp_only_as_root():
    quick_args = sentinel._port_scan_args("quick", is_root=False)
    assert quick_args[:2] == ["-T4", "-p"]
    # Curated ports missing from nmap -F must be covered in quick.
    for port in ("1883", "5555", "6379", "2375", "8883", "5683"):
        assert port in quick_args[2]

    deep_nonroot = sentinel._port_scan_args("deep", is_root=False)
    assert "-sU" not in deep_nonroot and "-p" in deep_nonroot

    deep_root = sentinel._port_scan_args("deep", is_root=True)
    assert "-sS" in deep_root and "-sU" in deep_root
    p_spec = deep_root[deep_root.index("-p") + 1]
    assert p_spec.startswith("T:") and ",U:" in p_spec
    assert "161" in p_spec.split(",U:", 1)[1]


def test_standard_profile_runs_safe_nse_and_appends_summaries(monkeypatch):
    calls = []
    pass1 = _xml(
        '<port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>'
        '<port protocol="tcp" portid="21"><state state="open"/><service name="ftp"/></port>'
    )
    pass2 = _xml(
        '<port protocol="tcp" portid="80"><state state="open"/>'
        '<service name="http"/>'
        '<script id="http-title" output="TP-Link [Admin]"/>'
        '<script id="fingerprint-strings" output="FourOhFourRequest, GetRequest"/>'
        '</port>'
        '<port protocol="tcp" portid="21"><state state="open"/>'
        '<service name="ftp" product="vsftpd" version="3.0.3"/>'
        '<script id="ftp-anon" output="Anonymous FTP login allowed (FTP code 230)"/>'
        '</port>'
    )

    def fake_run(argv, **kwargs):
        calls.append(argv)
        return _ok(pass2 if "-sV" in argv else pass1)

    monkeypatch.setattr(sentinel.subprocess, "run", fake_run)
    monkeypatch.setattr(sentinel, "check_root", lambda: False)

    ip, lines = sentinel._scan_one("192.0.2.1", profile="standard")
    assert ip == "192.0.2.1"
    assert any(arg.startswith("--script=") for arg in calls[1])
    assert lines == [
        "80/tcp open http [nse: http-title: TP-Link (Admin)]",
        "21/tcp open ftp vsftpd 3.0.3 [nse: ftp-anon: Anonymous FTP login allowed]",
    ]


def test_deep_profile_handles_mixed_tcp_and_udp_open_ports(monkeypatch):
    calls = []
    pass1 = _xml(
        '<port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>'
        '<port protocol="udp" portid="161"><state state="open"/><service name="snmp"/></port>'
    )
    pass2 = _xml(
        '<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx" version="1.24"/></port>'
        '<port protocol="udp" portid="161"><state state="open"/><service name="snmp" product="SNMPv1 server"/>'
        '<script id="snmp-info" output="enterprise: 8072.3.2.10"/>'
        '</port>'
    )

    def fake_run(argv, **kwargs):
        calls.append(argv)
        return _ok(pass2 if "-sV" in argv else pass1)

    monkeypatch.setattr(sentinel.subprocess, "run", fake_run)
    monkeypatch.setattr(sentinel, "check_root", lambda: True)

    _, lines = sentinel._scan_one("192.0.2.1", profile="deep")
    assert "-sU" in calls[0] and "-sU" in calls[1]
    assert "T:80,U:161" in calls[1]
    assert "161/udp open snmp SNMPv1 server [nse: snmp-info: enterprise: 8072.3.2.10]" in lines


def test_parse_targets_validates_private_and_cidr_bounds():
    assert sentinel.parse_targets("192.168.2.1, 192.168.2.19") == (
        ["192.168.2.1", "192.168.2.19"], []
    )
    assert sentinel.parse_targets("192.168.2.0/28,192.168.2.1") == (
        ["192.168.2.1"], ["192.168.2.0/28"]
    )
    with pytest.raises(ValueError, match="public address"):
        sentinel.parse_targets("8.8.8.8")
    assert sentinel.parse_targets("8.8.8.8", allow_public=True) == (["8.8.8.8"], [])
    with pytest.raises(ValueError, match="wider than /22"):
        sentinel.parse_targets("10.0.0.0/16")
    with pytest.raises(ValueError, match="Invalid IPv4 target"):
        sentinel.parse_targets("not-an-ip")


def test_discover_targets_keeps_firewalled_explicit_hosts(monkeypatch):
    # Even if nmap -sn returns empty, explicit /32 target stays in metadata.
    empty = '<nmaprun><runstats><finished exit="success"/></runstats></nmaprun>'
    monkeypatch.setattr(sentinel, "_run_nmap_sn", lambda argv: (0, empty))
    found = sentinel._discover_targets(["192.0.2.1"], [], [])
    assert found == {"192.0.2.1": {"hostname": None, "mac": None, "vendor": None}}


def test_cli_scan_forwards_profile_and_target(monkeypatch):
    seen = []
    monkeypatch.setattr(sentinel, "run_sentinel", lambda **kw: seen.append(kw))
    args = cli._build_parser().parse_args(
        ["scan", "--profile", "deep", "--target", "192.168.2.1"]
    )
    assert cli.handle_args(args) is True
    assert seen == [{
        "interactive": True,
        "auto_cut": False,
        "profile": "deep",
        "target": "192.168.2.1",
    }]


def test_deep_scan_retries_unreachable_hosts_with_no_ping(monkeypatch):
    calls = []
    down = '<nmaprun><runstats><finished exit="success"/></runstats></nmaprun>'
    open_p1 = _xml(
        '<port protocol="tcp" portid="8008"><state state="open"/><service name="http"/></port>'
    )
    open_p2 = _xml(
        '<port protocol="tcp" portid="8008"><state state="open"/>'
        '<service name="http" product="Google Cast"/></port>'
    )

    def fake_run(argv, **kwargs):
        calls.append(argv)
        if "-Pn" not in argv:
            return _ok(down)
        return _ok(open_p2 if "-sV" in argv else open_p1)

    monkeypatch.setattr(sentinel.subprocess, "run", fake_run)
    monkeypatch.setattr(sentinel, "check_root", lambda: False)

    res = sentinel.deep_scan(["192.0.2.6"], profile="deep")
    assert res == {"192.0.2.6": ["8008/tcp open http Google Cast"]}
    assert len(calls) == 3
    assert "-Pn" not in calls[0]
    assert "-Pn" in calls[1]
    assert "-Pn" in calls[2] and "-sV" in calls[2]


def test_mqtt_subscribe_requires_positive_topic_evidence():
    assert sentinel._summarize_nse_script("mqtt-subscribe", "Connection Refused: not authorized") is None
    assert sentinel._summarize_nse_script("mqtt-subscribe", "not authorized") is None
    assert sentinel._summarize_nse_script(
        "mqtt-subscribe", "Publish Message:\n  Topic: $SYS/broker/version\n  Payload: 2.0"
    ) == "mqtt-subscribe: Anonymous MQTT subscribe allowed"


def test_discover_targets_respects_excluded_explicit_ips(monkeypatch):
    empty = '<nmaprun><runstats><finished exit="success"/></runstats></nmaprun>'
    monkeypatch.setattr(sentinel, "_run_nmap_sn", lambda argv: (0, empty))
    found = sentinel._discover_targets(["192.0.2.1", "192.0.2.2"], [], ["192.0.2.2"])
    assert list(found.keys()) == ["192.0.2.1"]
    assert sentinel._discover_targets(["192.0.2.2"], [], ["192.0.2.2"]) == {}


def test_deep_scan_default_profile_retries_unreachable_with_no_ping(monkeypatch):
    calls = []
    down = '<nmaprun><runstats><finished exit="success"/></runstats></nmaprun>'
    open_p1 = _xml(
        '<port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>'
    )

    def fake_run(argv, **kwargs):
        calls.append(argv)
        if "-Pn" not in argv:
            return _ok(down)
        return _ok(open_p1)

    monkeypatch.setattr(sentinel.subprocess, "run", fake_run)
    res = sentinel.deep_scan(["192.0.2.9"])
    assert res == {"192.0.2.9": ["80/tcp open http"]}
    assert "-Pn" not in calls[0]
    assert "-Pn" in calls[1]
