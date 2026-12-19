"""Simulator output goes through the real flow table; host windows catch the scan pattern."""
import ipaddress

from xenonet_agent.capture.simulator import SCAN_TARGET, SCANNER, TrafficSimulator
from xenonet_agent.flows.features import flow_record
from xenonet_agent.flows.flow_table import FlowTable
from xenonet_agent.windows.host_windows import HostWindowAggregator

LOCAL = [ipaddress.ip_network("10.0.0.0/8")]


def run(sim_packets):
    table = FlowTable()
    for p in sorted(sim_packets, key=lambda p: p.ts):
        table.add(p, "simulation")
    return table.expire(now=10_000.0)


def test_normal_traffic_produces_labelled_realistic_flows():
    sim = TrafficSimulator(anomalies=False, seed=7)
    flows = run([p for s in range(20) for p in sim.generate_second(1000.0 + s)])
    records = [flow_record(f, r) for f, r in flows]
    assert records, "simulator produced no flows"
    assert all(r["source"] == "simulation" for r in records)
    https = [r for r in records if r["dstPort"] == 443]
    assert https and all(r["tcpState"] == "closed" for r in https)
    dns = [r for r in records if r["dstPort"] == 53]
    assert dns and all(r["protocol"] == "UDP" and r["bwdPackets"] == 1 for r in dns)


def test_port_probe_pattern_visible_in_host_window():
    sim = TrafficSimulator(seed=1)
    flows = run(sim.port_probe(1000.0, range(1, 501)))
    states = [f.tcp_state() for f, _ in flows]
    assert len(flows) == 500
    assert states.count("rejected") == 497  # closed ports answered with RST
    assert states.count("reset") == 3      # open ports 22/80/443: SYN/ACK then RST from the prober

    agg = HostWindowAggregator(LOCAL, window_seconds=60)
    for f, _ in flows:
        agg.add_flow(f, now=1000.0)
    windows = {w["hostIp"]: w for w in agg.flush_if_due(now=1100.0)}
    scanner = windows[SCANNER]["features"]
    assert scanner["unique_dst_ports"] == 500
    assert scanner["failed_conn_out"] == 497
    assert scanner["flows_out"] == 500
    assert windows[SCAN_TARGET]["features"]["flows_in"] == 500
    assert windows[SCAN_TARGET]["features"]["tcp_flows"] == 500  # inbound flows count for the target too
    assert windows[SCANNER]["windowStart"] == "1970-01-01T00:16:00Z"  # aligned to 60 s


def test_window_not_flushed_before_it_ends():
    agg = HostWindowAggregator(LOCAL, window_seconds=60)
    sim = TrafficSimulator(seed=2)
    for f, _ in run(sim.generate_second(1200.0)):
        agg.add_flow(f, now=1201.0)
    assert agg.flush_if_due(now=1230.0) == []
    assert agg.flush_if_due(now=1261.0)


def test_windows_are_marked_partial_when_not_fully_observed():
    """The agent started mid-window, or is shutting down: counts are artificially low,
    so the window is flagged and the ML models skip it."""
    agg = HostWindowAggregator(LOCAL, window_seconds=60)
    sim = TrafficSimulator(seed=4)

    def feed(t):
        for f, _ in run(sim.generate_second(t)):
            agg.add_flow(f, now=t + 1)

    feed(1229.0)                       # agent started at :29 of window 1200–1260
    first = agg.flush_if_due(now=1261.0)
    assert first and all(w["partial"] for w in first)
    feed(1270.0)                       # observed from the start of window 1260–1320
    full = agg.flush_if_due(now=1321.0)
    assert full and not any(w["partial"] for w in full)
    feed(1330.0)
    last = agg.flush_if_due(now=1335.0, force=True)  # shutdown before 1380
    assert last and all(w["partial"] for w in last)
