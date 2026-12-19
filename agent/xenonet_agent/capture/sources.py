"""Packet sources. Each one calls `on_packet(PacketInfo)` for every packet and
exposes `now()`, the clock the flow table should use for timeouts:
  * live / simulation: wall-clock time
  * replay: the timestamp of the last packet read, so a 1-hour capture
    replayed in 5 seconds still gets correct 30 s idle timeouts.
"""
import logging
import threading
import time
from collections.abc import Callable
from pathlib import Path

from xenonet_agent import system_info
from xenonet_agent.capture.packet import PacketInfo, from_scapy

log = logging.getLogger("agent.capture")
PacketCallback = Callable[[PacketInfo], None]


class PacketSource:
    name = "base"
    label = "live"  # stored with every flow: live | replay | simulation

    def __init__(self) -> None:
        self.error: str | None = None
        self.finished = False  # only replay ever finishes
        self.started_at: float | None = None

    def start(self, on_packet: PacketCallback) -> None:
        raise NotImplementedError

    def stop(self) -> None:
        pass

    def now(self) -> float:
        return time.time()

    def describe(self) -> dict:
        return {"type": self.name, "label": self.label, "error": self.error, "finished": self.finished}


class LiveCapture(PacketSource):
    """Real packets from a network interface using Scapy + Npcap."""

    name = "live"
    label = "live"

    def __init__(self, iface: str = "", bpf_filter: str = "ip") -> None:
        super().__init__()
        self.iface = iface or None
        self.bpf_filter = bpf_filter
        self._sniffer = None
        self.frames_captured = 0
        self.frames_not_ipv4 = 0  # if this equals frames_captured, decoding is broken

    def start(self, on_packet: PacketCallback) -> None:
        # Explain the common problems (no Npcap / admin-only Npcap) instead of failing cryptically.
        ok, reason = system_info.can_capture()
        if not ok:
            self.error = reason
            log.error(self.error)
            return

        # The layer modules MUST be imported before sniffing: they register how to
        # decode link types (Ethernet = linktype 1). Without them Scapy hands us
        # undecoded raw frames and no packet would ever look like IP.
        import scapy.layers.inet  # noqa: F401
        import scapy.layers.l2  # noqa: F401
        from scapy.config import conf
        from scapy.sendrecv import AsyncSniffer

        def handle(pkt) -> None:
            self.frames_captured += 1
            info = from_scapy(pkt)
            if info:
                on_packet(info)
            else:
                self.frames_not_ipv4 += 1

        self.iface = self.iface or str(conf.iface)
        try:
            # store=False: never keep packets in memory; we only need the metadata.
            self._sniffer = AsyncSniffer(iface=self.iface, filter=self.bpf_filter, prn=handle, store=False)
            self._sniffer.start()
            self.started_at = time.time()
            log.info("Live capture started on %s (filter: %s)", self.iface, self.bpf_filter)
        except Exception as exc:  # e.g. unknown interface name, bad BPF filter
            self.error = f"Could not start capture on '{self.iface}': {exc}"
            log.error(self.error)

    def stop(self) -> None:
        if self._sniffer is not None and self._sniffer.running:
            self._sniffer.stop()

    def describe(self) -> dict:
        # The sniffer runs in its own thread; surface errors it hit after starting.
        exc = getattr(self._sniffer, "exception", None) if self._sniffer else None
        if exc and not self.error:
            self.error = f"Capture stopped: {exc}"
        if self.frames_captured >= 50 and self.frames_not_ipv4 == self.frames_captured and not self.error:
            self.error = "Frames are being captured but none decode as IPv4 – check the interface/link type."
        return {
            **super().describe(),
            "iface": self.iface,
            "filter": self.bpf_filter,
            "framesCaptured": self.frames_captured,
            "framesNotIpv4": self.frames_not_ipv4,
        }


class PcapReplay(PacketSource):
    """Feeds a saved capture file through the pipeline (repeatable experiments)."""

    name = "replay"
    label = "replay"

    def __init__(self, path: str, realtime: bool = False) -> None:
        super().__init__()
        self.path = Path(path) if path else None
        self.realtime = realtime
        self.packets_read = 0
        self._clock = time.time()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def last_packet_ts(self) -> float:
        return self._clock

    def now(self) -> float:
        # After the file ends, jump far ahead so every remaining flow times out.
        return float("inf") if self.finished else self._clock

    def start(self, on_packet: PacketCallback) -> None:
        if not self.path or not self.path.is_file():
            self.error = f"pcap file not found: {self.path}. Set XENONET_PCAP_PATH."
            log.error(self.error)
            return
        self._thread = threading.Thread(target=self._run, args=(on_packet,), name="pcap-replay", daemon=True)
        self._thread.start()

    def _run(self, on_packet: PacketCallback) -> None:
        from scapy.utils import PcapReader

        from xenonet_agent.capture.packet import load_scapy_layers

        load_scapy_layers()

        self.started_at = time.time()
        first_pkt_ts = None
        try:
            with PcapReader(str(self.path)) as reader:
                for pkt in reader:
                    if self._stop.is_set():
                        break
                    info = from_scapy(pkt)
                    if info is None:
                        continue
                    if self.realtime:  # wait so packets arrive with their original spacing
                        first_pkt_ts = first_pkt_ts or info.ts
                        delay = (info.ts - first_pkt_ts) - (time.time() - self.started_at)
                        if delay > 0:
                            time.sleep(min(delay, 1.0))
                    self._clock = max(self._clock if self.packets_read else 0, info.ts)
                    self.packets_read += 1
                    on_packet(info)
            log.info("Replay finished: %d packets from %s", self.packets_read, self.path.name)
        except Exception as exc:
            self.error = f"Failed reading {self.path.name}: {exc}"
            log.error(self.error)
        finally:
            self.finished = True

    def stop(self) -> None:
        self._stop.set()

    def describe(self) -> dict:
        return {**super().describe(), "file": self.path.name if self.path else None, "packetsRead": self.packets_read}
