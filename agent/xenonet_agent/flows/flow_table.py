"""FlowTable: groups packets into flows and decides when a flow is finished.

A flow is exported (handed on for feature extraction) when:
  * TCP closed (FIN both ways) or reset (RST)  -> after a short grace period, so the
    final ACK/retransmissions are absorbed instead of creating tiny junk flows
  * idle timeout: no packet for `idle_timeout` seconds (UDP/ICMP never "close")
  * active timeout: the flow has lasted `active_timeout` seconds. CIC-IDS2017 uses
    120 s, so long connections are cut into 120 s pieces exactly like the training data.

Thread safety: the capture thread calls add(); the housekeeping thread calls
expire(). A lock protects the dictionary.
"""
import threading

from xenonet_agent.capture.packet import PacketInfo
from xenonet_agent.flows.flow import Flow

CLOSE_GRACE_SECONDS = 2.0


def flow_key(pkt: PacketInfo) -> tuple:
    """Same key for both directions: sort the two endpoints."""
    a, b = (pkt.src, pkt.sport), (pkt.dst, pkt.dport)
    return (pkt.proto, a, b) if a <= b else (pkt.proto, b, a)


class FlowTable:
    def __init__(self, idle_timeout: float = 30.0, active_timeout: float = 120.0, max_flows: int = 100_000) -> None:
        self.idle_timeout = idle_timeout
        self.active_timeout = active_timeout
        self.max_flows = max_flows
        self._flows: dict[tuple, Flow] = {}
        self._lock = threading.Lock()
        self.packets_seen = 0
        self.dropped_new_flows = 0  # new flows refused because the table was full

    def __len__(self) -> int:
        return len(self._flows)

    def add(self, pkt: PacketInfo, source: str) -> list[tuple[Flow, str]]:
        """Add a packet. Returns flows that had to be exported immediately (active timeout)."""
        exported: list[tuple[Flow, str]] = []
        key = flow_key(pkt)
        with self._lock:
            self.packets_seen += 1
            flow = self._flows.get(key)

            # A long flow is cut at the active timeout; this packet starts the next piece.
            if flow and pkt.ts - flow.start > self.active_timeout:
                exported.append((self._flows.pop(key), "active_timeout"))
                flow = None
            # A new connection re-using the same ports after a close starts a new flow.
            if flow and flow.closing and pkt.ts - flow.last > CLOSE_GRACE_SECONDS:
                exported.append((self._flows.pop(key), "fin" if not (flow.rst_fwd or flow.rst_bwd) else "rst"))
                flow = None

            if flow is None:
                if len(self._flows) >= self.max_flows:
                    self.dropped_new_flows += 1
                    return exported
                flow = Flow(key, pkt, source)
                self._flows[key] = flow
            flow.add(pkt)
        return exported

    def expire(self, now: float) -> list[tuple[Flow, str]]:
        """Remove and return finished flows as (flow, end_reason)."""
        done: list[tuple[Flow, str]] = []
        with self._lock:
            for key, flow in list(self._flows.items()):
                reason = None
                if flow.closing and now - flow.last > CLOSE_GRACE_SECONDS:
                    reason = "rst" if (flow.rst_fwd or flow.rst_bwd) else "fin"
                elif now - flow.last > self.idle_timeout:
                    reason = "idle_timeout"
                elif now - flow.start > self.active_timeout:
                    reason = "active_timeout"
                if reason:
                    done.append((self._flows.pop(key), reason))
        return done

    def flush_all(self, reason: str = "shutdown") -> list[tuple[Flow, str]]:
        """Export everything (agent stopping, or a pcap replay finished)."""
        with self._lock:
            done = [(f, reason) for f in self._flows.values()]
            self._flows.clear()
        return done
