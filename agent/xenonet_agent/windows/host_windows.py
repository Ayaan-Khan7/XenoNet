"""Per-host behaviour windows (input for the Isolation Forest in Milestone 5).

Every `window_seconds` we summarise what each INTERNAL host did: how many
connections it opened, how many different IPs/ports it touched, how many of
its TCP attempts failed, and so on. A laptop normally talks to a handful of
ports; a host that suddenly touches 500 ports in a minute stands out.

A flow is counted in the window in which it was exported (finished).
"""
import ipaddress
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone

from xenonet_agent.capture.packet import PROTO_ICMP, PROTO_TCP, PROTO_UDP
from xenonet_agent.flows.flow import Flow


@dataclass
class _HostAcc:
    flows_out: int = 0
    flows_in: int = 0
    dst_ips: set = field(default_factory=set)
    dst_ports: set = field(default_factory=set)
    packets_out: int = 0
    packets_in: int = 0
    bytes_out: int = 0
    bytes_in: int = 0
    failed_conn_out: int = 0
    tcp_flows: int = 0
    udp_flows: int = 0
    icmp_flows: int = 0
    dns_queries: int = 0


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class HostWindowAggregator:
    def __init__(self, local_networks: list, window_seconds: int = 60) -> None:
        self.local_networks = local_networks
        self.window_seconds = window_seconds
        self._window_start: float | None = None
        self._hosts: dict[str, _HostAcc] = {}
        self._source = "live"
        self._observed_from: float | None = None  # when this aggregator saw its first flow
        self._lock = threading.Lock()

    def is_local(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self.local_networks)

    def _align(self, ts: float) -> float:
        return ts - (ts % self.window_seconds)

    def add_flow(self, flow: Flow, now: float) -> None:
        with self._lock:
            if self._window_start is None:
                self._window_start = self._align(now)
            if self._observed_from is None:
                self._observed_from = now
            self._source = flow.source
            proto_field = {PROTO_TCP: "tcp_flows", PROTO_UDP: "udp_flows", PROTO_ICMP: "icmp_flows"}.get(flow.proto)

            # From the initiator's point of view, forward = out, backward = in.
            if self.is_local(flow.src):
                h = self._hosts.setdefault(flow.src, _HostAcc())
                h.flows_out += 1
                h.dst_ips.add(flow.dst)
                if flow.dport:
                    h.dst_ports.add(flow.dport)
                h.packets_out += flow.fwd_len.n
                h.packets_in += flow.bwd_len.n
                h.bytes_out += flow.fwd_ip_bytes
                h.bytes_in += flow.bwd_ip_bytes
                if flow.tcp_state() in ("rejected", "no_response"):
                    h.failed_conn_out += 1
                if flow.dport == 53:
                    h.dns_queries += 1
                if proto_field:
                    setattr(h, proto_field, getattr(h, proto_field) + 1)

            if self.is_local(flow.dst):
                h = self._hosts.setdefault(flow.dst, _HostAcc())
                h.flows_in += 1
                h.packets_in += flow.fwd_len.n
                h.packets_out += flow.bwd_len.n
                h.bytes_in += flow.fwd_ip_bytes
                h.bytes_out += flow.bwd_ip_bytes
                # Count the protocol for the receiving host too: each host's window
                # describes ALL flows it took part in, whichever side started them.
                if proto_field:
                    setattr(h, proto_field, getattr(h, proto_field) + 1)

    def flush_if_due(self, now: float, force: bool = False) -> list[dict]:
        """Return finished windows as records; start a new window."""
        with self._lock:
            if self._window_start is None:
                return []
            end = self._window_start + self.window_seconds
            if not force and now < end:
                return []
            # A window is PARTIAL if we didn't watch all of it: the agent started after the
            # window began, or is shutting down before it ended. Partial windows have
            # artificially low counts, so the ML models skip them (they would look unusual).
            partial = force or self._observed_from is None or self._observed_from > self._window_start
            records = []
            for ip, h in self._hosts.items():
                packets = h.packets_out + h.packets_in
                records.append({
                    "hostIp": ip,
                    "source": self._source,
                    "windowStart": _iso(self._window_start),
                    "windowEnd": _iso(end),
                    "partial": partial,
                    "features": {
                        "flows_out": h.flows_out,
                        "flows_in": h.flows_in,
                        "unique_dst_ips": len(h.dst_ips),
                        "unique_dst_ports": len(h.dst_ports),
                        "packets_out": h.packets_out,
                        "packets_in": h.packets_in,
                        "bytes_out": h.bytes_out,
                        "bytes_in": h.bytes_in,
                        "failed_conn_out": h.failed_conn_out,
                        "tcp_flows": h.tcp_flows,
                        "udp_flows": h.udp_flows,
                        "icmp_flows": h.icmp_flows,
                        "dns_queries": h.dns_queries,
                        "avg_packet_size": round((h.bytes_out + h.bytes_in) / packets, 2) if packets else 0.0,
                    },
                })
            self._hosts = {}
            self._window_start = self._align(now) if not force else None
            return records
