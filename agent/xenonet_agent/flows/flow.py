"""A Flow is one conversation between two endpoints.

NETWORKING BACKGROUND
A flow is identified by the "5-tuple": (source IP, source port, destination IP,
destination port, protocol). Packets in BOTH directions belong to the same flow:
the request A:51000 -> B:443 and the reply B:443 -> A:51000 are one conversation.
The side that sent the first packet we saw is the INITIATOR ("forward" direction).

TCP connections have a lifecycle we can observe from flags:
  SYN          initiator asks to connect
  SYN+ACK      responder accepts         -> "established"
  RST          responder refuses (port closed) -> "rejected"
  FIN ... FIN  both sides close politely
A port scan produces many short flows that are "rejected" or get no answer at all,
which is exactly what the detection models look for later.
"""
import uuid

from xenonet_agent.capture.packet import ACK, FIN, PSH, PROTO_TCP, RST, SYN, URG, PacketInfo
from xenonet_agent.flows.stats import RunningStats


class Flow:
    __slots__ = (
        "id", "key", "proto", "src", "sport", "dst", "dport", "source",
        "start", "last", "last_fwd", "last_bwd",
        "fwd_len", "bwd_len", "all_len", "flow_iat", "fwd_iat", "bwd_iat",
        "fwd_ip_bytes", "bwd_ip_bytes",
        "flag_counts", "init_win_fwd", "init_win_bwd",
        "syn_fwd", "synack_bwd", "rst_fwd", "rst_bwd", "fin_fwd", "fin_bwd",
        "closing",
    )

    def __init__(self, key: tuple, pkt: PacketInfo, source: str) -> None:
        self.id = str(uuid.uuid4())  # lets the backend ignore duplicate deliveries
        self.key = key
        self.proto = pkt.proto
        # The first packet's sender is the initiator.
        self.src, self.sport, self.dst, self.dport = pkt.src, pkt.sport, pkt.dst, pkt.dport
        self.source = source
        self.start = self.last = pkt.ts
        self.last_fwd: float | None = None
        self.last_bwd: float | None = None
        self.fwd_len, self.bwd_len, self.all_len = RunningStats(), RunningStats(), RunningStats()
        self.flow_iat, self.fwd_iat, self.bwd_iat = RunningStats(), RunningStats(), RunningStats()
        self.fwd_ip_bytes = self.bwd_ip_bytes = 0
        self.flag_counts = {"fin": 0, "syn": 0, "rst": 0, "psh": 0, "ack": 0, "urg": 0}
        self.init_win_fwd = self.init_win_bwd = -1
        self.syn_fwd = self.synack_bwd = self.rst_fwd = self.rst_bwd = self.fin_fwd = self.fin_bwd = False
        self.closing = False  # set when the TCP connection has finished; exported after a short grace period

    def is_forward(self, pkt: PacketInfo) -> bool:
        return pkt.src == self.src and pkt.sport == self.sport

    def add(self, pkt: PacketInfo) -> None:
        forward = self.is_forward(pkt)

        # Inter-arrival times (IAT), in microseconds like CIC-IDS2017.
        if self.all_len.n > 0:
            self.flow_iat.add(max(0.0, pkt.ts - self.last) * 1e6)
        if forward:
            if self.last_fwd is not None:
                self.fwd_iat.add(max(0.0, pkt.ts - self.last_fwd) * 1e6)
            self.last_fwd = pkt.ts
            self.fwd_len.add(pkt.payload_len)
            self.fwd_ip_bytes += pkt.ip_len
        else:
            if self.last_bwd is not None:
                self.bwd_iat.add(max(0.0, pkt.ts - self.last_bwd) * 1e6)
            self.last_bwd = pkt.ts
            self.bwd_len.add(pkt.payload_len)
            self.bwd_ip_bytes += pkt.ip_len
        self.all_len.add(pkt.payload_len)
        self.last = max(self.last, pkt.ts)

        if self.proto == PROTO_TCP:
            self._track_tcp(pkt, forward)

    def _track_tcp(self, pkt: PacketInfo, forward: bool) -> None:
        f = pkt.flags
        for name, bit in (("fin", FIN), ("syn", SYN), ("rst", RST), ("psh", PSH), ("ack", ACK), ("urg", URG)):
            if f & bit:
                self.flag_counts[name] += 1

        if forward and self.init_win_fwd == -1:
            self.init_win_fwd = pkt.window
        if not forward and self.init_win_bwd == -1:
            self.init_win_bwd = pkt.window

        if forward:
            self.syn_fwd |= bool(f & SYN and not f & ACK)
            self.rst_fwd |= bool(f & RST)
            self.fin_fwd |= bool(f & FIN)
        else:
            self.synack_bwd |= bool(f & SYN and f & ACK)
            self.rst_bwd |= bool(f & RST)
            self.fin_bwd |= bool(f & FIN)

        # Connection is over: reset by either side, or both sides sent FIN.
        if f & RST or (self.fin_fwd and self.fin_bwd):
            self.closing = True

    @property
    def packets(self) -> int:
        return self.all_len.n

    def tcp_state(self) -> str | None:
        """Human-readable outcome of a TCP conversation (None for UDP/ICMP)."""
        if self.proto != PROTO_TCP:
            return None
        if self.syn_fwd and self.rst_bwd and not self.synack_bwd:
            return "rejected"      # port closed: SYN answered with RST
        if self.syn_fwd and not self.synack_bwd and self.bwd_len.n == 0:
            return "no_response"   # SYN never answered (filtered port or host down)
        if self.synack_bwd:
            if self.rst_fwd or self.rst_bwd:
                return "reset"     # established, then aborted
            return "closed" if (self.fin_fwd and self.fin_bwd) else "established"
        return "partial"           # handshake not observed (flow already running when capture started)
