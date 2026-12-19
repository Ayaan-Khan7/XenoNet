"""Records lab traffic to a pcap, keeping HEADERS ONLY.

Payload bytes are removed before writing (the brief: do not store unnecessary
payloads). Every feature XenoNet computes comes from header fields – the IP
total length, TCP data offset and UDP length – so a header-only capture gives
exactly the same flows as the full one (tested in test_lab.py).
"""
import logging
import threading
from pathlib import Path

log = logging.getLogger("agent.lab")


def strip_payload(pkt):
    """Remove the transport payload in place; header length fields keep their wire values."""
    from scapy.layers.inet import ICMP, IP, TCP, UDP

    if IP not in pkt:
        return pkt
    ip = pkt[IP]
    ip.len = ip.len  # pin the parsed value so Scapy doesn't recompute it on write
    for layer in (TCP, UDP, ICMP):
        if layer in pkt:
            if layer is UDP:
                pkt[UDP].len = pkt[UDP].len
            pkt[layer].remove_payload()
            return pkt
    ip.remove_payload()
    return pkt


class HeaderOnlyRecorder:
    def __init__(self, iface: str, target: str, path: Path) -> None:
        self.iface = iface
        self.target = target
        self.path = Path(path)
        self.packets = 0
        self._lock = threading.Lock()
        self._sniffer = None
        self._writer = None

    def _write(self, pkt) -> None:
        with self._lock:
            self._writer.write(strip_payload(pkt))
            self.packets += 1

    def start(self) -> None:
        from scapy.sendrecv import AsyncSniffer
        from scapy.utils import PcapWriter

        from xenonet_agent.capture.packet import load_scapy_layers

        load_scapy_layers()

        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._writer = PcapWriter(str(self.path), sync=True)
        # Only traffic to/from the lab VM is captured – nothing else on the machine.
        self._sniffer = AsyncSniffer(iface=self.iface, filter=f"ip host {self.target}", prn=self._write, store=False)
        self._sniffer.start()
        log.info("Recording %s <-> %s on %s to %s (headers only)", "this machine", self.target, self.iface, self.path)

    def stop(self) -> int:
        if self._sniffer:
            self._sniffer.stop()
        with self._lock:
            if self._writer:
                self._writer.close()
        return self.packets
