"""PacketInfo: the only thing the rest of the agent knows about a packet.

Every source (live capture, pcap replay, simulator) produces PacketInfo
objects, so flow building and feature extraction are identical no matter
where the traffic came from.

Privacy: we keep header METADATA only (addresses, ports, sizes, flags,
timing). Payload contents are never stored or sent anywhere.
"""
from dataclasses import dataclass

# IP protocol numbers (from the IP header's "protocol" field)
PROTO_ICMP = 1
PROTO_TCP = 6
PROTO_UDP = 17
PROTO_NAMES = {PROTO_ICMP: "ICMP", PROTO_TCP: "TCP", PROTO_UDP: "UDP"}

# TCP flag bits (from the TCP header)
FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20


@dataclass(slots=True)
class PacketInfo:
    ts: float          # capture time, seconds since epoch
    src: str           # source IP
    dst: str           # destination IP
    sport: int         # source port (0 for ICMP)
    dport: int         # destination port (0 for ICMP)
    proto: int         # 1=ICMP, 6=TCP, 17=UDP, others possible
    ip_len: int        # total IP packet length (header + payload)
    payload_len: int   # transport payload bytes (what CICFlowMeter calls "packet length")
    flags: int = 0     # TCP flags bitmask, 0 for non-TCP
    window: int = 0    # TCP receive window, 0 for non-TCP


def load_scapy_layers() -> None:
    """Register Scapy's Ethernet/IP dissectors.

    Scapy loads layers lazily: if nothing has imported scapy.layers.l2 yet, a pcap
    with Ethernet frames (link type 1) is read as raw bytes and yields no packets.
    Every pcap reader and sniffer calls this first instead of relying on luck.
    """
    import scapy.layers.inet  # noqa: F401
    import scapy.layers.l2  # noqa: F401


def from_scapy(pkt) -> PacketInfo | None:
    """Convert a Scapy packet into PacketInfo. Returns None for non-IPv4 packets."""
    # Imported here so the rest of the agent (and its tests) work without Scapy loaded.
    from scapy.layers.inet import ICMP, IP, TCP, UDP

    if IP not in pkt:
        return None
    ip = pkt[IP]
    ihl = (ip.ihl or 5) * 4
    ip_len = int(ip.len or len(ip))
    sport = dport = flags = window = 0

    if TCP in pkt:
        tcp = pkt[TCP]
        sport, dport = int(tcp.sport), int(tcp.dport)
        flags, window = int(tcp.flags), int(tcp.window)
        payload = ip_len - ihl - (tcp.dataofs or 5) * 4
    elif UDP in pkt:
        udp = pkt[UDP]
        sport, dport = int(udp.sport), int(udp.dport)
        payload = int(udp.len or 8) - 8
    elif ICMP in pkt:
        payload = ip_len - ihl - 8
    else:
        payload = ip_len - ihl

    return PacketInfo(
        ts=float(pkt.time),
        src=ip.src,
        dst=ip.dst,
        sport=sport,
        dport=dport,
        proto=int(ip.proto),
        ip_len=ip_len,
        payload_len=max(0, payload),
        flags=flags,
        window=window,
    )
