"""Milestone 6 lab tooling: target guard, caps, header-only capture, offline flows."""
import http.server
import ipaddress
import json
import socket
import threading

import pytest

from xenonet_agent.config import Settings
from xenonet_agent.lab import runner
from xenonet_agent.lab.guard import LIMITS, LabTargetRejected, check_lab_target, parse_ports
from xenonet_agent.lab.offline import pcap_to_records, write_jsonl
from xenonet_agent.lab.recorder import strip_payload
from xenonet_agent.lab.scenarios import SCENARIOS, LabOptions, http_flood, portscan, ssh_bruteforce, normal_ssh

LAB = [ipaddress.ip_network("192.168.56.0/24")]
ATTACHED = [
    {"iface": "VirtualBox Host-Only Network", "ip": "192.168.56.1", "network": ipaddress.ip_network("192.168.56.0/24")},
    {"iface": "Wi-Fi", "ip": "198.18.10.164", "network": ipaddress.ip_network("198.18.0.0/19")},
]


# ── guard ──
def test_guard_accepts_only_the_attached_lab_vm():
    info = check_lab_target("192.168.56.101", LAB, ATTACHED)
    assert info == {"target": "192.168.56.101", "network": "192.168.56.0/24",
                    "iface": "VirtualBox Host-Only Network", "localIp": "192.168.56.1"}


@pytest.mark.parametrize("target, why", [
    ("198.18.22.1", "not inside XENONET_LAB_CIDRS"),   # the shared Wi-Fi gateway
    ("8.8.8.8", "not inside"),
    ("192.168.56.1", "this machine"),
    ("192.168.56.255", "broadcast"),
    ("192.168.56.0", "network/broadcast"),
    ("127.0.0.1", "not a usable"),
    ("lab-vm.local", "not an IP"),
    ("192.168.56.101; rm -rf /", "not an IP"),
    ("::1", "IPv4"),
])
def test_guard_rejects(target, why):
    with pytest.raises(LabTargetRejected, match=why):
        check_lab_target(target, LAB, ATTACHED)


def test_guard_requires_the_lab_network_to_be_attached():
    with pytest.raises(LabTargetRejected, match="not on a network attached"):
        check_lab_target("192.168.56.101", LAB, ATTACHED[1:])  # host-only adapter down


def test_guard_refuses_oversized_lab_cidr():
    with pytest.raises(LabTargetRejected, match="larger than /24"):
        check_lab_target("10.1.2.3", [ipaddress.ip_network("10.0.0.0/8")],
                         [{"iface": "x", "ip": "10.0.0.1", "network": ipaddress.ip_network("10.0.0.0/8")}])


# ── caps ──
def test_caps_are_enforced_in_the_scenarios_not_only_the_cli():
    assert parse_ports("22,80,1-3") == [1, 2, 3, 22, 80]
    with pytest.raises(ValueError, match="lab limit"):
        parse_ports("1-65535")
    with pytest.raises(ValueError, match="lab limit"):
        ssh_bruteforce("192.168.56.101", LabOptions(ssh_attempts=LIMITS["max_ssh_attempts"] + 1), threading.Event())
    with pytest.raises(ValueError, match="lab limit"):
        http_flood("192.168.56.101", LabOptions(flood_rate=10_000), threading.Event())
    with pytest.raises(ValueError, match="lab limit"):
        http_flood("192.168.56.101", LabOptions(flood_seconds=3600), threading.Event())


def test_scenario_labels_match_the_classifier_families():
    families = {"BENIGN", "DoS", "DDoS", "PortScan", "BruteForce", "WebAttack", "Bot", "Infiltration", "Heartbleed"}
    assert {s.label for s in SCENARIOS.values()} <= families


# ── scenarios against local stand-ins (the guard is tested above; here 127.0.0.1 is used directly) ──
def _listener():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(50)
    def serve():
        while True:
            try:
                srv.accept()[0].close()
            except OSError:  # listener closed at the end of the test
                return
    threading.Thread(target=serve, daemon=True).start()
    return srv


def test_portscan_finds_the_open_port():
    srv = _listener()
    port = srv.getsockname()[1]
    r = portscan("127.0.0.1", LabOptions(scan_ports=f"{port - 2}-{port + 2}"), threading.Event())
    assert r == {"portsProbed": 5, "openPorts": [port]}
    srv.close()


def test_ssh_bruteforce_counts_failures_and_never_has_the_password():
    srv = _listener()  # accepts and immediately closes: no SSH server there
    o = LabOptions(ssh_port=srv.getsockname()[1], ssh_attempts=3, ssh_password="the-real-one")
    r = ssh_bruteforce("127.0.0.1", o, threading.Event())
    assert r["attempts"] == 3 and r["connectionErrors"] == 3 and r["unexpectedSuccess"] == 0
    srv.close()


def test_normal_ssh_needs_a_key_or_password():
    r = normal_ssh("127.0.0.1", LabOptions(), threading.Event())
    assert "skipped" in r and "XENONET_LAB_SSH_KEY" in r["skipped"]


def test_normal_ssh_uses_the_key_when_given():
    srv = _listener()  # no SSH server there: the session fails, but it is attempted with the key
    o = LabOptions(ssh_port=srv.getsockname()[1], ssh_key="does-not-matter", normal_seconds=0.5)
    r = normal_ssh("127.0.0.1", o, threading.Event())
    assert "skipped" not in r and r["errors"] >= 1 and r["sessions"] == 0
    srv.close()


def test_http_flood_is_bounded_in_time():
    class Quiet(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()

        def log_message(self, *a):
            pass

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Quiet)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    r = http_flood("127.0.0.1", LabOptions(web_port=httpd.server_address[1], flood_seconds=1, flood_rate=40,
                                           flood_concurrency=5), threading.Event())
    httpd.shutdown()
    assert 20 <= r["sent"] <= 45 and r["ok"] >= 20


# ── header-only capture keeps every feature ──
def _handshake_with_data(t0=1000.0):
    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import Ether
    from scapy.packet import Raw

    c, s = "192.168.56.1", "192.168.56.101"
    # Explicit MACs: a bare Ether() makes Scapy resolve them on the real network.
    cm, sm = "0a:00:27:00:00:01", "08:00:27:aa:bb:cc"
    pkts = [
        Ether(src=cm, dst=sm) / IP(src=c, dst=s) / TCP(sport=50000, dport=80, flags="S", seq=1),
        Ether(src=sm, dst=cm) / IP(src=s, dst=c) / TCP(sport=80, dport=50000, flags="SA", seq=9, ack=2),
        Ether(src=cm, dst=sm) / IP(src=c, dst=s) / TCP(sport=50000, dport=80, flags="A", seq=2, ack=10),
        Ether(src=cm, dst=sm) / IP(src=c, dst=s) / TCP(sport=50000, dport=80, flags="PA", seq=2, ack=10) / Raw(b"GET / HTTP/1.1\r\n\r\n"),
        Ether(src=sm, dst=cm) / IP(src=s, dst=c) / TCP(sport=80, dport=50000, flags="PA", seq=10, ack=20) / Raw(b"x" * 900),
        Ether(src=cm, dst=sm) / IP(src=c, dst=s) / TCP(sport=50000, dport=80, flags="FA", seq=20, ack=910),
        Ether(src=sm, dst=cm) / IP(src=s, dst=c) / TCP(sport=80, dport=50000, flags="FA", seq=910, ack=21),
    ]
    out = []
    for i, p in enumerate(pkts):
        p = p.__class__(bytes(p))  # as if read from the wire (all fields parsed)
        p.time = t0 + i * 0.01
        out.append(p)
    return out


def test_strip_payload_keeps_header_lengths():
    from scapy.layers.inet import IP
    from xenonet_agent.capture.packet import from_scapy

    for p in _handshake_with_data():
        before = from_scapy(p)
        stripped = strip_payload(p.copy())
        stripped = stripped.__class__(bytes(stripped))
        stripped.time = p.time
        after = from_scapy(stripped)
        assert after == before, "features are computed from header fields only"
        assert len(bytes(stripped[IP])) <= 40


def test_pcap_to_records_matches_live_processing(tmp_path):
    from scapy.utils import wrpcap

    full, header_only = tmp_path / "full.pcap", tmp_path / "hdr.pcap"
    pkts = _handshake_with_data()
    wrpcap(str(full), pkts)
    wrpcap(str(header_only), [strip_payload(p.copy()) for p in pkts])
    s = Settings()
    a, b = pcap_to_records(full, s), pcap_to_records(header_only, s)
    assert len(a["flows"]) == 1
    fa, fb = a["flows"][0], b["flows"][0]
    assert fa["features"] == fb["features"], "header-only capture yields identical features"
    assert fa["dstPort"] == 80 and fa["features"]["bwd_pkt_len_max"] == 900

    out = tmp_path / "x.flows.jsonl"
    write_jsonl(b, out)
    lines = [json.loads(line) for line in out.read_text().splitlines()]
    assert lines[0]["type"] == "header" and lines[0]["flows"] == 1
    assert {line["type"] for line in lines[1:]} == {"flow", "hostWindow"}


# ── runner writes an honest manifest ──
def test_runner_manifest_records_phases_and_failures(tmp_path, monkeypatch):
    monkeypatch.setattr(runner, "check_lab_target", lambda t, n: {
        "target": t, "network": "192.168.56.0/24", "iface": "lab0", "localIp": "192.168.56.1"})
    calls = []
    monkeypatch.setitem(SCENARIOS, "portscan", SCENARIOS["portscan"].__class__(
        "portscan", "PortScan", "fake", lambda t, o, s: calls.append(t) or {"portsProbed": 3}))

    def broken(t, o, s):
        raise RuntimeError("web server not reachable")
    monkeypatch.setitem(SCENARIOS, "normal_web", SCENARIOS["normal_web"].__class__("normal_web", "BENIGN", "fake", broken))

    m = runner.run_plan("192.168.56.101", ["normal_web", "portscan"], LabOptions(), [], tmp_path,
                        gap_seconds=0, record=False)
    assert calls == ["192.168.56.101"]
    assert [p["label"] for p in m["phases"]] == ["BENIGN", "PortScan"]
    assert m["phases"][0]["error"] == "web server not reachable"
    assert m["phases"][0]["end"] <= m["phases"][1]["start"]
    saved = json.loads((tmp_path / f"{m['runId']}.manifest.json").read_text())
    assert saved["attacker"] == "192.168.56.1" and saved["target"] == "192.168.56.101"
    with pytest.raises(ValueError, match="unknown scenario"):
        runner.run_plan("192.168.56.101", ["nuke"], LabOptions(), [], tmp_path, record=False)


def test_cli_reads_ethernet_pcaps_in_a_fresh_process(tmp_path):
    """Regression: in a fresh interpreter Scapy had not registered Ethernet, so the
    pcap was read as raw bytes and 0 packets came out (also affected replay mode)."""
    import os
    import subprocess
    import sys
    from pathlib import Path

    from scapy.utils import wrpcap

    pcap = tmp_path / "fresh.pcap"
    wrpcap(str(pcap), _handshake_with_data())
    agent_dir = Path(__file__).resolve().parents[1]
    env = {**os.environ, "PYTHONPATH": str(agent_dir)}
    for code in (
        f"from xenonet_agent.lab.__main__ import main; raise SystemExit(main(['flows', r'{pcap}']))",
        # replay mode's reader, also in a fresh process
        "import threading,time; from xenonet_agent.capture.sources import PcapReplay; "
        f"r=PcapReplay(r'{pcap}'); got=[]; r.start(got.append); "
        "[time.sleep(0.05) for _ in range(100) if not r.finished]; print('replayed', len(got))",
    ):
        out = subprocess.run([sys.executable, "-c", code], cwd=agent_dir, env=env, capture_output=True, text=True, timeout=60)
        assert out.returncode == 0, out.stderr
        assert "7 packets -> 1 flows" in out.stdout or "replayed 7" in out.stdout, out.stdout + out.stderr
