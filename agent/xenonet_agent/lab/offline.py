"""Turns a pcap into flow records + host windows OFFLINE, with the agent's own code.

Used for evaluation: the exact FlowTable / feature / window code that runs live
processes the lab capture, so the evaluation measures what XenoNet really sees.
Time comes from the packets, so the result doesn't depend on how fast it runs.
"""
import json
from pathlib import Path

from xenonet_agent.capture.packet import from_scapy, load_scapy_layers
from xenonet_agent.config import Settings
from xenonet_agent.flows.features import flow_record
from xenonet_agent.flows.flow_table import FlowTable
from xenonet_agent.windows.host_windows import HostWindowAggregator


def pcap_to_records(pcap: Path, s: Settings, source: str = "replay") -> dict:
    from scapy.utils import PcapReader

    load_scapy_layers()
    table = FlowTable(s.flow_idle_timeout, s.flow_active_timeout, s.max_active_flows)
    windows = HostWindowAggregator(s.local_networks, s.window_seconds)
    flows: list[dict] = []
    host_windows: list[dict] = []
    packets = skipped = 0
    last_tick = None
    last_ts = 0.0

    def export(items, now):
        for flow, reason in items:
            flows.append(flow_record(flow, reason))
            windows.add_flow(flow, now)

    with PcapReader(str(pcap)) as reader:
        for raw in reader:
            pkt = from_scapy(raw)
            if pkt is None:
                skipped += 1
                continue
            packets += 1
            last_ts = pkt.ts
            export(table.add(pkt, source), pkt.ts)
            if last_tick is None or pkt.ts - last_tick >= 1.0:  # same 1-s housekeeping as live
                export(table.expire(pkt.ts), pkt.ts)
                host_windows.extend(windows.flush_if_due(pkt.ts))
                last_tick = pkt.ts
    export(table.flush_all("end_of_capture"), last_ts)
    host_windows.extend(windows.flush_if_due(last_ts, force=True))
    return {"pcap": Path(pcap).name, "packets": packets, "skippedPackets": skipped,
            "flows": flows, "hostWindows": host_windows}


def write_jsonl(result: dict, out: Path) -> None:
    """One JSON object per line: a header, then flows, then host windows."""
    out = Path(out)
    with out.open("w", encoding="utf-8") as f:
        f.write(json.dumps({"type": "header", "pcap": result["pcap"], "packets": result["packets"],
                            "flows": len(result["flows"]), "hostWindows": len(result["hostWindows"])}) + "\n")
        for r in result["flows"]:
            f.write(json.dumps({"type": "flow", **r}) + "\n")
        for w in result["hostWindows"]:
            f.write(json.dumps({"type": "hostWindow", **w}) + "\n")
