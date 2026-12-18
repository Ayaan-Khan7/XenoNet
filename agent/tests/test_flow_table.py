"""Flow building: direction, TCP lifecycle states and timeouts."""
from conftest import CLIENT, SERVER, tcp, udp

from xenonet_agent.capture.packet import ACK, FIN, PSH, RST, SYN
from xenonet_agent.flows.flow_table import FlowTable


def full_tcp_session(t=0.0, sport=50000):
    return [
        tcp(t + 0.00, CLIENT, sport, SERVER, 443, SYN),
        tcp(t + 0.05, SERVER, 443, CLIENT, sport, SYN | ACK, window=65535),
        tcp(t + 0.06, CLIENT, sport, SERVER, 443, ACK),
        tcp(t + 0.10, CLIENT, sport, SERVER, 443, PSH | ACK, payload=300),
        tcp(t + 0.20, SERVER, 443, CLIENT, sport, ACK, payload=1200, window=65535),
        tcp(t + 0.30, CLIENT, sport, SERVER, 443, FIN | ACK),
        tcp(t + 0.35, SERVER, 443, CLIENT, sport, FIN | ACK, window=65535),
        tcp(t + 0.36, CLIENT, sport, SERVER, 443, ACK),
    ]


def test_both_directions_form_one_flow_with_initiator_forward():
    table = FlowTable()
    for p in full_tcp_session():
        table.add(p, "live")
    assert len(table) == 1
    [(flow, reason)] = table.expire(now=10.0)
    assert reason == "fin"
    assert (flow.src, flow.dst, flow.dport) == (CLIENT, SERVER, 443)  # client initiated
    assert flow.fwd_len.n == 5 and flow.bwd_len.n == 3
    assert flow.tcp_state() == "closed"


def test_closed_flow_waits_for_grace_period_to_absorb_final_ack():
    table = FlowTable()
    for p in full_tcp_session():
        table.add(p, "live")
    assert table.expire(now=0.37) == []  # still inside the 2 s grace period
    assert len(table.expire(now=2.5)) == 1


def test_closed_port_is_rejected():
    table = FlowTable()
    table.add(tcp(0.0, CLIENT, 50001, SERVER, 23, SYN), "live")
    table.add(tcp(0.01, SERVER, 23, CLIENT, 50001, RST | ACK, window=0), "live")
    [(flow, reason)] = table.expire(now=5.0)
    assert reason == "rst"
    assert flow.tcp_state() == "rejected"


def test_unanswered_syn_times_out_as_no_response():
    table = FlowTable(idle_timeout=30)
    table.add(tcp(0.0, CLIENT, 50002, SERVER, 8080, SYN), "live")
    assert table.expire(now=29.0) == []
    [(flow, reason)] = table.expire(now=31.0)
    assert reason == "idle_timeout"
    assert flow.tcp_state() == "no_response"


def test_udp_flow_ends_on_idle_timeout():
    table = FlowTable(idle_timeout=30)
    table.add(udp(0.0, CLIENT, 53000, "192.168.1.1", 53, 40), "live")
    table.add(udp(0.02, "192.168.1.1", 53, CLIENT, 53000, 120), "live")
    [(flow, reason)] = table.expire(now=40.0)
    assert reason == "idle_timeout"
    assert flow.tcp_state() is None
    assert flow.bwd_len.total == 120


def test_long_flow_is_split_at_active_timeout():
    table = FlowTable(idle_timeout=30, active_timeout=120)
    exported = []
    for i in range(0, 300, 10):  # one packet every 10 s, t = 0 … 290
        exported += table.add(udp(float(i), CLIENT, 40000, SERVER, 9999, 100), "live")
    # pieces: [0 … 120], [130 … 250], [260 … still open]
    assert [r for _, r in exported] == ["active_timeout", "active_timeout"]
    assert [f.start for f, _ in exported] == [0.0, 130.0]
    assert len(table) == 1  # third piece still open


def test_full_table_counts_dropped_flows():
    table = FlowTable(max_flows=2)
    for port in (1, 2, 3):
        table.add(tcp(0.0, CLIENT, 50000 + port, SERVER, port, SYN), "live")
    assert len(table) == 2
    assert table.dropped_new_flows == 1
