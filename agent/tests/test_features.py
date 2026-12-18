"""Feature values checked against numbers worked out by hand."""
import json

import pytest
from conftest import CLIENT, SERVER, udp

from xenonet_agent.config import FEATURE_SPEC_PATH
from xenonet_agent.flows.features import FEATURE_NAMES, compute_features, flow_record
from xenonet_agent.flows.flow_table import FlowTable


@pytest.fixture
def flow():
    # forward payloads 100, 200, 300 at t = 0, 1, 3 ; one backward payload 50 at t = 0.5
    table = FlowTable()
    for p in [
        udp(0.0, CLIENT, 40000, SERVER, 5000, 100),
        udp(0.5, SERVER, 5000, CLIENT, 40000, 50),
        udp(1.0, CLIENT, 40000, SERVER, 5000, 200),
        udp(3.0, CLIENT, 40000, SERVER, 5000, 300),
    ]:
        table.add(p, "live")
    [(f, _)] = table.flush_all()
    return f


def test_feature_names_match_shared_spec_exactly():
    spec = json.loads(FEATURE_SPEC_PATH.read_text(encoding="utf-8"))
    assert FEATURE_NAMES == [f["name"] for f in spec["flow_features"]]


def test_hand_computed_values(flow):
    f = compute_features(flow)
    assert list(f) == FEATURE_NAMES  # same order as the spec
    assert f["destination_port"] == 5000
    assert f["flow_duration"] == 3_000_000  # 3 s in microseconds
    assert (f["total_fwd_packets"], f["total_bwd_packets"]) == (3, 1)
    assert (f["total_fwd_bytes"], f["total_bwd_bytes"]) == (600, 50)
    assert (f["fwd_pkt_len_min"], f["fwd_pkt_len_max"], f["fwd_pkt_len_mean"]) == (100, 300, 200)
    assert f["fwd_pkt_len_std"] == 100  # sample std of 100, 200, 300
    assert f["bwd_pkt_len_std"] == 0  # only one value
    assert f["flow_bytes_per_s"] == pytest.approx(650 / 3, abs=1e-3)
    assert f["flow_packets_per_s"] == pytest.approx(4 / 3, abs=1e-3)
    # gaps between all packets: 0.5, 0.5, 2.0 s
    assert (f["flow_iat_min"], f["flow_iat_max"], f["flow_iat_mean"]) == (500_000, 2_000_000, 1_000_000)
    # gaps between forward packets: 1.0, 2.0 s
    assert (f["fwd_iat_total"], f["fwd_iat_mean"]) == (3_000_000, 1_500_000)
    assert f["bwd_iat_total"] == 0  # one backward packet = no gaps
    assert f["init_win_bytes_fwd"] == -1  # UDP has no TCP window (CIC convention)
    assert f["down_up_ratio"] == pytest.approx(1 / 3, abs=1e-3)
    assert f["syn_flag_count"] == 0


def test_flow_record_shape(flow):
    r = flow_record(flow, "idle_timeout")
    assert r["protocol"] == "UDP" and r["tcpState"] is None
    assert r["fwdBytes"] == 3 * 28 + 600  # IP bytes include headers
    assert r["startTs"].endswith("Z") and r["source"] == "live"
    assert len(r["flowId"]) == 36
