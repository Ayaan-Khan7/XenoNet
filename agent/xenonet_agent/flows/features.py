"""Turns a finished Flow into a record for the backend, including the ML
feature vector defined in shared/feature_spec.json.
"""
import json
from datetime import datetime, timezone

from xenonet_agent.capture.packet import PROTO_NAMES
from xenonet_agent.config import FEATURE_SPEC_PATH
from xenonet_agent.flows.flow import Flow


def load_feature_names() -> list[str]:
    spec = json.loads(FEATURE_SPEC_PATH.read_text(encoding="utf-8"))
    return [f["name"] for f in spec["flow_features"]]


FEATURE_NAMES = load_feature_names()


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def compute_features(flow: Flow) -> dict[str, float]:
    duration_s = max(0.0, flow.last - flow.start)
    total_bytes = flow.fwd_len.total + flow.bwd_len.total
    fwd, bwd = flow.fwd_len, flow.bwd_len
    fc = flow.flag_counts

    features = {
        "destination_port": flow.dport,
        "flow_duration": duration_s * 1e6,
        "total_fwd_packets": fwd.n,
        "total_bwd_packets": bwd.n,
        "total_fwd_bytes": fwd.total,
        "total_bwd_bytes": bwd.total,
        "fwd_pkt_len_max": fwd.max,
        "fwd_pkt_len_min": fwd.min,
        "fwd_pkt_len_mean": fwd.mean,
        "fwd_pkt_len_std": fwd.std,
        "bwd_pkt_len_max": bwd.max,
        "bwd_pkt_len_min": bwd.min,
        "bwd_pkt_len_mean": bwd.mean,
        "bwd_pkt_len_std": bwd.std,
        # CIC-IDS2017 produces Infinity here when duration is 0; we use 0 and
        # handle those rows the same way during training (Milestone 5).
        "flow_bytes_per_s": total_bytes / duration_s if duration_s > 0 else 0.0,
        "flow_packets_per_s": flow.packets / duration_s if duration_s > 0 else 0.0,
        "flow_iat_mean": flow.flow_iat.mean,
        "flow_iat_std": flow.flow_iat.std,
        "flow_iat_max": flow.flow_iat.max,
        "flow_iat_min": flow.flow_iat.min,
        "fwd_iat_total": flow.fwd_iat.total,
        "fwd_iat_mean": flow.fwd_iat.mean,
        "fwd_iat_std": flow.fwd_iat.std,
        "fwd_iat_max": flow.fwd_iat.max,
        "fwd_iat_min": flow.fwd_iat.min,
        "bwd_iat_total": flow.bwd_iat.total,
        "bwd_iat_mean": flow.bwd_iat.mean,
        "bwd_iat_std": flow.bwd_iat.std,
        "bwd_iat_max": flow.bwd_iat.max,
        "bwd_iat_min": flow.bwd_iat.min,
        "pkt_len_min": flow.all_len.min,
        "pkt_len_max": flow.all_len.max,
        "pkt_len_mean": flow.all_len.mean,
        "pkt_len_std": flow.all_len.std,
        "fin_flag_count": fc["fin"],
        "syn_flag_count": fc["syn"],
        "rst_flag_count": fc["rst"],
        "psh_flag_count": fc["psh"],
        "ack_flag_count": fc["ack"],
        "urg_flag_count": fc["urg"],
        "init_win_bytes_fwd": flow.init_win_fwd,
        "init_win_bytes_bwd": flow.init_win_bwd,
        "down_up_ratio": bwd.n / fwd.n if fwd.n else 0.0,
    }
    # Keep the spec's order and round to keep JSON small.
    return {name: round(float(features[name]), 3) for name in FEATURE_NAMES}


def flow_record(flow: Flow, end_reason: str) -> dict:
    """The JSON document sent to the backend for one flow."""
    return {
        "flowId": flow.id,
        "source": flow.source,
        "startTs": _iso(flow.start),
        "endTs": _iso(flow.last),
        "srcIp": flow.src,
        "srcPort": flow.sport,
        "dstIp": flow.dst,
        "dstPort": flow.dport,
        "protocol": PROTO_NAMES.get(flow.proto, "OTHER"),
        "protoNum": flow.proto,
        "endReason": end_reason,
        "tcpState": flow.tcp_state(),
        "fwdPackets": flow.fwd_len.n,
        "bwdPackets": flow.bwd_len.n,
        "fwdBytes": flow.fwd_ip_bytes,
        "bwdBytes": flow.bwd_ip_bytes,
        "features": compute_features(flow),
    }
