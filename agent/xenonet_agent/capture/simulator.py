"""Traffic simulator – for development and demos when live capture is not possible.

Everything it produces is labelled source="simulation" all the way to the
dashboard. It uses address ranges that cannot be confused with real devices:
  * 10.200.0.0/24       simulated internal hosts (gateway/DNS = 10.200.0.1)
  * 198.51.100.0/24,
    203.0.113.0/24      "documentation" ranges reserved by RFC 5737 for examples,
                        used as simulated internet servers

It generates realistic PACKET sequences (TCP handshakes, DNS request/response,
pings), not finished flows, so the real flow table and feature code are exercised.

With anomalies enabled, a simulated host 10.200.0.66 periodically probes many
ports of 10.200.0.10 (SYN -> RST for closed ports, SYN -> SYN/ACK for open ones).
These are synthetic packets fed into our own pipeline – nothing is sent on any network.
"""
import logging
import random
import threading
import time

from xenonet_agent.capture.packet import ACK, FIN, PROTO_ICMP, PROTO_TCP, PROTO_UDP, PSH, RST, SYN, PacketInfo
from xenonet_agent.capture.sources import PacketCallback, PacketSource

log = logging.getLogger("agent.simulator")

GATEWAY = "10.200.0.1"
HOSTS = [f"10.200.0.{i}" for i in range(10, 16)]
SCANNER = "10.200.0.66"
SCAN_TARGET = "10.200.0.10"
OPEN_PORTS_ON_TARGET = {22, 80, 443}
SERVERS = [f"198.51.100.{i}" for i in (10, 20, 30, 40)] + [f"203.0.113.{i}" for i in (5, 15, 25)]
IP_HDR, TCP_HDR, UDP_HDR, ICMP_HDR = 20, 20, 8, 8


class TrafficSimulator(PacketSource):
    name = "simulation"
    label = "simulation"

    def __init__(self, anomalies: bool = True, scan_every: float = 180.0, seed: int | None = None) -> None:
        super().__init__()
        self.anomalies = anomalies
        self.scan_every = scan_every
        self.rng = random.Random(seed)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.sessions_generated = 0
        self.scans_generated = 0

    # ── packet helpers ──
    @staticmethod
    def _tcp(ts, src, sport, dst, dport, flags, payload=0, window=64240) -> PacketInfo:
        return PacketInfo(ts, src, dst, sport, dport, PROTO_TCP, IP_HDR + TCP_HDR + payload, payload, flags, window)

    @staticmethod
    def _udp(ts, src, sport, dst, dport, payload) -> PacketInfo:
        return PacketInfo(ts, src, dst, sport, dport, PROTO_UDP, IP_HDR + UDP_HDR + payload, payload)

    @staticmethod
    def _icmp(ts, src, dst, payload=32) -> PacketInfo:
        return PacketInfo(ts, src, dst, 0, 0, PROTO_ICMP, IP_HDR + ICMP_HDR + payload, payload)

    def _eph(self) -> int:
        return self.rng.randint(49152, 65535)  # ephemeral (client) port range

    # ── behaviours ──
    def dns_lookup(self, t: float, host: str) -> list[PacketInfo]:
        sport, q = self._eph(), self.rng.randint(28, 60)
        rtt = self.rng.uniform(0.005, 0.03)
        return [self._udp(t, host, sport, GATEWAY, 53, q), self._udp(t + rtt, GATEWAY, 53, host, sport, q + self.rng.randint(16, 120))]

    def https_session(self, t: float, host: str) -> list[PacketInfo]:
        """TCP handshake, request/response exchanges, polite FIN close."""
        srv, sport = self.rng.choice(SERVERS), self._eph()
        rtt = self.rng.uniform(0.01, 0.08)
        pkts = [
            self._tcp(t, host, sport, srv, 443, SYN),
            self._tcp(t + rtt, srv, 443, host, sport, SYN | ACK, window=65535),
            self._tcp(t + rtt * 1.05, host, sport, srv, 443, ACK),
        ]
        t += rtt * 1.1
        for _ in range(self.rng.randint(1, 6)):
            req, resp = self.rng.randint(200, 900), self.rng.randint(300, 1460)
            pkts.append(self._tcp(t, host, sport, srv, 443, PSH | ACK, req))
            t += rtt
            for _ in range(self.rng.randint(1, 8)):
                pkts.append(self._tcp(t, srv, 443, host, sport, ACK, resp, 65535))
                t += self.rng.uniform(0.0005, 0.004)
            pkts.append(self._tcp(t, host, sport, srv, 443, ACK))
            t += self.rng.uniform(0.02, 0.4)
        pkts += [
            self._tcp(t, host, sport, srv, 443, FIN | ACK),
            self._tcp(t + rtt, srv, 443, host, sport, FIN | ACK, window=65535),
            self._tcp(t + rtt * 1.05, host, sport, srv, 443, ACK),
        ]
        return pkts

    def ping(self, t: float, host: str) -> list[PacketInfo]:
        rtt = self.rng.uniform(0.001, 0.005)
        return [self._icmp(t, host, GATEWAY), self._icmp(t + rtt, GATEWAY, host)]

    def port_probe(self, t: float, ports: range) -> list[PacketInfo]:
        """Synthetic scan pattern: many ports, tiny flows, mostly rejected."""
        pkts, sport = [], self._eph()
        for port in ports:
            pkts.append(self._tcp(t, SCANNER, sport, SCAN_TARGET, port, SYN, window=1024))
            if port in OPEN_PORTS_ON_TARGET:
                pkts.append(self._tcp(t + 0.0004, SCAN_TARGET, port, SCANNER, sport, SYN | ACK, window=65535))
                pkts.append(self._tcp(t + 0.0008, SCANNER, sport, SCAN_TARGET, port, RST, window=0))
            else:
                pkts.append(self._tcp(t + 0.0004, SCAN_TARGET, port, SCANNER, sport, RST | ACK, window=0))
            t += self.rng.uniform(0.002, 0.01)
        return pkts

    def generate_second(self, t: float) -> list[PacketInfo]:
        """All packets for one simulated second of normal activity."""
        pkts: list[PacketInfo] = []
        for host in HOSTS:
            r = self.rng.random()
            if r < 0.35:
                start = t + self.rng.random()
                pkts += self.dns_lookup(start, host)
                pkts += self.https_session(start + 0.05, host)
            elif r < 0.45:
                pkts += self.dns_lookup(t + self.rng.random(), host)
            elif r < 0.48:
                pkts += self.ping(t + self.rng.random(), host)
        self.sessions_generated += len(HOSTS)
        return pkts

    # ── thread ──
    def start(self, on_packet: PacketCallback) -> None:
        self.started_at = time.time()
        self._thread = threading.Thread(target=self._run, args=(on_packet,), name="simulator", daemon=True)
        self._thread.start()
        log.info("SIMULATION mode: generating synthetic traffic (anomalies=%s)", self.anomalies)

    def _run(self, on_packet: PacketCallback) -> None:
        next_scan = time.time() + 30  # first synthetic scan 30 s after start
        while not self._stop.is_set():
            t = time.time()
            batch = self.generate_second(t)
            if self.anomalies and t >= next_scan:
                batch += self.port_probe(t, range(1, 201))
                self.scans_generated += 1
                next_scan = t + self.scan_every
            for pkt in sorted(batch, key=lambda p: p.ts):
                on_packet(pkt)
            self._stop.wait(1.0)

    def stop(self) -> None:
        self._stop.set()

    def describe(self) -> dict:
        return {**super().describe(), "anomalies": self.anomalies, "scansGenerated": self.scans_generated}
