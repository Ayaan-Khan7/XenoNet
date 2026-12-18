"""Diagnostics: injection safety, output parsers (real Windows/Linux samples),
verdict rules, sweep authorization, and the control API."""
import ipaddress

import pytest
from fastapi.testclient import TestClient

from xenonet_agent.api.control_api import create_app
from xenonet_agent.diagnostics.connectivity import verdict
from xenonet_agent.diagnostics.ping import parse_ping_output
from xenonet_agent.diagnostics.traceroute import parse_linux, parse_windows
from xenonet_agent.discovery.arp_sweep import SweepNotAllowed, check_sweep_allowed
from xenonet_agent.discovery.arp_table import parse_windows_arp
from xenonet_agent.netinfo import mac_is_randomized
from xenonet_agent.validation import InvalidTarget, validate_target, validate_url

# ── input validation (command/argument injection) ──

@pytest.mark.parametrize("bad", [
    "8.8.8.8 & del C:\\x", "8.8.8.8; rm -rf /", "-t", "-n 99999 1.1.1.1", "$(whoami)", "`id`",
    "a|b", "host name", "", "x" * 300, "exa_mple.com", "1.1.1.1\nping evil", "..", "-example.com",
])
def test_injection_attempts_are_rejected(bad):
    with pytest.raises(InvalidTarget):
        validate_target(bad)


@pytest.mark.parametrize("good,expected", [
    ("1.1.1.1", "1.1.1.1"), (" Example.COM ", "example.com"), ("router.local", "router.local"),
    ("2606:4700:4700::1111", "2606:4700:4700::1111"), ("localhost", "localhost"),
])
def test_valid_targets(good, expected):
    assert validate_target(good) == expected


def test_url_validation():
    assert validate_url("https://example.com/health?x=1")
    for bad in ("file:///etc/passwd", "ftp://x.com", "https://exa mple.com", "javascript:alert(1)", "https://-x.com"):
        with pytest.raises(InvalidTarget):
            validate_url(bad)


# ── parsers, using real output captured on Windows 11 ──

WIN_PING = """
Pinging 1.1.1.1 with 32 bytes of data:
Reply from 1.1.1.1: bytes=32 time=88ms TTL=64
Request timed out.
Reply from 1.1.1.1: bytes=32 time<1ms TTL=64
Reply from 192.168.1.5: Destination host unreachable.

Ping statistics for 1.1.1.1:
    Packets: Sent = 4, Received = 3, Lost = 1 (25% loss),
"""


def test_windows_ping_parser_counts_only_real_replies():
    m = parse_ping_output(WIN_PING, sent=4)
    # "Destination host unreachable" is NOT a reply even though Windows counts it as received
    assert m["received"] == 2 and m["lossPercent"] == 50.0
    assert (m["rttMinMs"], m["rttMaxMs"]) == (0.5, 88.0)


def test_linux_ping_parser():
    out = "64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=12.3 ms\n64 bytes from 1.1.1.1: icmp_seq=2 ttl=57 time=14.1 ms\n"
    m = parse_ping_output(out, sent=3)
    assert m["received"] == 2 and m["rttAvgMs"] == 13.2 and m["jitterMs"] == 1.8


WIN_TRACERT = """
Tracing route to example.com [93.184.216.34]
over a maximum of 30 hops:

  1    <1 ms    <1 ms    <1 ms  192.168.1.1
  2     *        *        *     Request timed out.
  3    12 ms    11 ms    13 ms  93.184.216.34

Trace complete.
"""


def test_windows_tracert_parser():
    hops = parse_windows(WIN_TRACERT)
    assert [h["hop"] for h in hops] == [1, 2, 3]
    assert hops[0] == {"hop": 1, "address": "192.168.1.1", "rttMs": [0.5, 0.5, 0.5], "note": None}
    assert hops[1]["address"] is None and hops[1]["rttMs"] == [None, None, None]
    assert hops[2]["address"] == "93.184.216.34"


def test_linux_traceroute_parser_does_not_mistake_rtt_for_address():
    out = "traceroute to 1.1.1.1 (1.1.1.1), 30 hops max\n 1  192.168.1.1  0.512 ms  0.4 ms  0.3 ms\n 2  * * *\n"
    hops = parse_linux(out)
    assert hops[0]["address"] == "192.168.1.1" and hops[0]["rttMs"] == [0.512, 0.4, 0.3]
    assert hops[1]["address"] is None


WIN_ARP = """
Interface: 198.18.10.164 --- 0x7
  Internet Address      Physical Address      Type
  198.18.0.14         00-00-5e-00-53-01     dynamic
  198.18.2.224        02-00-5e-00-53-02     dynamic
  198.18.31.255        ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
"""


def test_arp_parser_skips_broadcast_and_multicast_and_flags_random_macs():
    entries = parse_windows_arp(WIN_ARP)
    assert [e["ip"] for e in entries] == ["198.18.0.14", "198.18.2.224"]
    assert entries[0]["mac"] == "00:00:5e:00:53:01" and entries[0]["ifaceIp"] == "198.18.10.164"
    assert mac_is_randomized("02:00:5e:00:53:02") is True   # 0x02 has the locally-administered bit
    assert mac_is_randomized("00:00:5e:00:53:01") is False


# ── connectivity verdict rules ──

def _r(**statuses):
    return {k: {"status": v, "observed": f"{k} {v}"} for k, v in statuses.items()}


@pytest.mark.parametrize("statuses,layer", [
    (dict(interfaces="pass", gateway="pass", internet_ip="pass", dns="pass", http="pass"), "none"),
    (dict(interfaces="fail", gateway="fail", internet_ip="fail", dns="fail", http="fail"), "local"),
    (dict(interfaces="pass", gateway="fail", internet_ip="fail", dns="fail", http="fail"), "lan"),
    (dict(interfaces="pass", gateway="fail", internet_ip="pass", dns="pass", http="pass"), "none"),  # router blocks ICMP
    (dict(interfaces="pass", gateway="pass", internet_ip="fail", dns="fail", http="fail"), "wan"),
    (dict(interfaces="pass", gateway="pass", internet_ip="pass", dns="fail", http="fail"), "dns"),
    (dict(interfaces="pass", gateway="pass", internet_ip="pass", dns="pass", http="fail"), "application"),
    (dict(interfaces="pass", gateway="pass", internet_ip="fail", dns="pass", http="pass"), "none"),  # ICMP filtered
    (dict(interfaces="pass", gateway="pass", internet_ip="warn", dns="pass", http="pass"), "degraded"),
])
def test_verdict_rules(statuses, layer):
    assert verdict(_r(**statuses))["layer"] == layer


# ── ARP sweep authorization ──

LAB = [ipaddress.ip_network("192.168.56.0/24")]


@pytest.mark.parametrize("cidr,reason", [
    ("198.18.0.0/19", "limit is 256"),          # a big shared network
    ("198.18.10.0/24", "not inside an authorized network"),
    ("8.8.8.0/24", "not inside an authorized network"),
    ("192.168.56.0/24", "not directly attached"),  # authorized, but this test machine has no lab adapter
    ("not-a-network", "invalid network"),
])
def test_sweep_refuses_unauthorized_ranges(cidr, reason, monkeypatch):
    monkeypatch.setattr("xenonet_agent.discovery.arp_sweep.own_networks", lambda: [])
    with pytest.raises(SweepNotAllowed, match=reason):
        check_sweep_allowed(cidr, LAB)


def test_sweep_allowed_for_attached_lab_network(monkeypatch):
    monkeypatch.setattr("xenonet_agent.discovery.arp_sweep.own_networks",
                        lambda: [{"iface": "VirtualBox", "network": ipaddress.ip_network("192.168.56.0/24")}])
    monkeypatch.setattr("xenonet_agent.system_info.can_capture", lambda: (True, None))
    net, iface = check_sweep_allowed("192.168.56.0/24", LAB)
    assert str(net) == "192.168.56.0/24" and iface["iface"] == "VirtualBox"


# ── control API ──

@pytest.fixture
def api():
    return TestClient(create_app(pipeline=None))


def test_control_api_requires_token(api):
    assert api.post("/diagnostics/run", json={"test": "ping", "target": "1.1.1.1"}).status_code == 401


def test_control_api_rejects_injection_and_unknown_tests(api):
    h = {"x-xenonet-internal-token": "test-internal-token-123456"}
    r = api.post("/diagnostics/run", json={"test": "ping", "target": "1.1.1.1 & calc"}, headers=h)
    assert r.status_code == 400
    assert api.post("/diagnostics/run", json={"test": "shell", "target": "x"}, headers=h).status_code == 422
    r = api.post("/diagnostics/run", json={"test": "ping", "target": "1.1.1.1", "options": {"count": "abc"}}, headers=h)
    assert r.status_code == 400
    r = api.post("/discovery/sweep", json={"cidr": "198.18.0.0/19"}, headers=h)
    assert r.status_code == 403
