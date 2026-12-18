"""End-to-end inside the agent: a real .pcap file is parsed by Scapy, replayed
through the pipeline, and delivered (or buffered during an outage)."""
import time

from conftest import FakeClient
from scapy.layers.inet import IP, TCP, UDP
from scapy.packet import Raw
from scapy.utils import wrpcap

from xenonet_agent.capture.packet import from_scapy
from xenonet_agent.capture.sources import PcapReplay
from xenonet_agent.pipeline import Pipeline


def make_pcap(path):
    c, s = "192.168.1.20", "198.51.100.7"
    pkts = [
        IP(src=c, dst=s) / TCP(sport=51000, dport=80, flags="S"),
        IP(src=s, dst=c) / TCP(sport=80, dport=51000, flags="SA"),
        IP(src=c, dst=s) / TCP(sport=51000, dport=80, flags="A"),
        IP(src=c, dst=s) / TCP(sport=51000, dport=80, flags="PA") / Raw(b"x" * 120),
        IP(src=s, dst=c) / TCP(sport=80, dport=51000, flags="A") / Raw(b"y" * 900),
        IP(src=c, dst=s) / TCP(sport=51000, dport=80, flags="FA"),
        IP(src=s, dst=c) / TCP(sport=80, dport=51000, flags="FA"),
        IP(src=c, dst="192.168.1.1") / UDP(sport=53111, dport=53) / Raw(b"q" * 30),
    ]
    for i, p in enumerate(pkts):
        p.time = 1_700_000_000 + i * 0.1
    wrpcap(str(path), pkts)
    return pkts


def test_scapy_parsing_extracts_payload_lengths(tmp_path):
    pkts = make_pcap(tmp_path / "t.pcap")
    info = from_scapy(IP(bytes(pkts[3])))
    assert (info.sport, info.dport, info.payload_len) == (51000, 80, 120)
    assert info.ip_len == 20 + 20 + 120
    udp_info = from_scapy(IP(bytes(pkts[7])))
    assert (udp_info.proto, udp_info.payload_len) == (17, 30)


def run_replay(test_settings, tmp_path, client):
    make_pcap(tmp_path / "t.pcap")
    p = Pipeline(test_settings, source=PcapReplay(str(tmp_path / "t.pcap")), client=client)
    p.source.start(p.on_packet)
    deadline = time.time() + 10
    while not p.source.finished and time.time() < deadline:
        time.sleep(0.05)
    p.housekeeping_tick()  # flushes everything once the file has ended
    p._send_once()
    return p


def test_replay_delivers_flows_with_replay_label(test_settings, tmp_path):
    client = FakeClient()
    p = run_replay(test_settings, tmp_path, client)
    flows = [f for b in client.batches for f in b["flows"]]
    assert len(flows) == 2
    http = next(f for f in flows if f["dstPort"] == 80)
    assert http["source"] == "replay" and http["tcpState"] == "closed"
    assert http["features"]["total_fwd_bytes"] == 120 and http["features"]["total_bwd_bytes"] == 900
    assert http["startTs"].startswith("2023-11-14T22:13:20")  # original capture time kept
    windows = [w for b in client.batches for w in b["hostWindows"]]
    assert any(w["hostIp"] == "192.168.1.20" for w in windows)
    assert p.stats["flowsSent"] == 2


def test_outage_buffers_to_disk_then_catches_up(test_settings, tmp_path):
    client = FakeClient()
    client.fail = True
    p = run_replay(test_settings, tmp_path, client)
    assert client.batches == []
    assert p.buffer.pending() == 1
    assert "unreachable" in p.stats["lastError"]

    client.fail = False  # backend comes back
    p._send_once()
    assert p.buffer.pending() == 0
    assert len([f for b in client.batches for f in b["flows"]]) == 2
