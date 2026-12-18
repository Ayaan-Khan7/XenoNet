"""The agent's processing pipeline.

    packet source ──► FlowTable ──► finished flows ──► features ──► outbox ──► backend
                                         └──────► HostWindowAggregator ──┘
    psutil interface counters ─────────────────────────────────────────┘

Three background threads:
  * the packet source (Scapy sniffer, pcap reader or simulator)
  * housekeeping (every second): expire flows, close host windows, read interface counters
  * sender (every few seconds): batch the outbox, POST to the backend, buffer on failure
"""
import logging
import threading
import time
from collections import deque
from datetime import datetime, timezone

from xenonet_agent.capture.simulator import TrafficSimulator
from xenonet_agent.capture.sources import LiveCapture, PacketSource, PcapReplay
from xenonet_agent.config import Settings
from xenonet_agent.flows.features import flow_record
from xenonet_agent.flows.flow_table import FlowTable
from xenonet_agent.metrics.interface_metrics import InterfaceMetrics
from xenonet_agent.transport.backend_client import BackendClient, IngestError
from xenonet_agent.transport.disk_buffer import DiskBuffer
from xenonet_agent.windows.host_windows import HostWindowAggregator

log = logging.getLogger("agent.pipeline")


def make_source(s: Settings) -> PacketSource:
    if s.mode == "live":
        return LiveCapture(s.capture_iface, s.bpf_filter)
    if s.mode == "replay":
        return PcapReplay(s.pcap_path, s.replay_realtime)
    return TrafficSimulator(anomalies=s.sim_anomalies)


class Pipeline:
    def __init__(self, s: Settings, source: PacketSource | None = None, client: BackendClient | None = None) -> None:
        self.s = s
        self.source = source or make_source(s)
        self.table = FlowTable(s.flow_idle_timeout, s.flow_active_timeout, s.max_active_flows)
        self.windows = HostWindowAggregator(s.local_networks, s.window_seconds)
        self.iface_metrics = InterfaceMetrics()
        self.client = client or BackendClient(s.backend_url, s.ingest_key)
        self.buffer = DiskBuffer(s.buffer_dir, s.buffer_max_mb)

        self._flows: deque[dict] = deque()
        self._host_windows: deque[dict] = deque()
        self._metrics: deque[dict] = deque(maxlen=2000)
        self._devices: deque[dict] = deque(maxlen=5000)
        self._probes: deque[dict] = deque(maxlen=2000)
        self.last_discovery: dict = {"at": None, "devices": 0, "error": None}
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._replay_flushed = False

        self.stats = {
            "flowsExported": 0, "flowsSent": 0, "batchesSent": 0, "batchesFailed": 0,
            "batchesRejected": 0, "lastSendOkAt": None, "lastError": None, "startedAt": None,
        }

    # ── packet path (runs on the source's thread) ──
    def on_packet(self, pkt) -> None:
        for flow, reason in self.table.add(pkt, self.source.label):
            self._export(flow, reason, pkt.ts)

    def _export(self, flow, reason: str, now: float) -> None:
        self._flows.append(flow_record(flow, reason))
        self.windows.add_flow(flow, now)
        self.stats["flowsExported"] += 1

    # ── lifecycle ──
    def start(self) -> None:
        self.stats["startedAt"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        self.source.start(self.on_packet)
        loops = [(self._housekeeping_loop, "housekeeping"), (self._sender_loop, "sender"), (self._monitor_loop, "monitor")]
        for target, name in loops:
            t = threading.Thread(target=target, name=name, daemon=True)
            t.start()
            self._threads.append(t)
        log.info("Pipeline started: mode=%s agent=%s backend=%s", self.s.mode, self.s.agent_id, self.s.backend_url)

    def stop(self) -> None:
        log.info("Stopping pipeline – flushing open flows")
        self.source.stop()
        self._stop.set()
        for t in self._threads:
            t.join(timeout=5)
        now = time.time()
        for flow, reason in self.table.flush_all("shutdown"):
            self._export(flow, reason, now)
        self._host_windows.extend(self.windows.flush_if_due(now, force=True))
        self._send_once(final=True)
        self.client.close()

    # ── housekeeping ──
    def housekeeping_tick(self) -> None:
        now = self.source.now()
        if self.source.finished and not self._replay_flushed:
            # Replay ended: everything still open is complete now.
            last_ts = getattr(self.source, "last_packet_ts", time.time())
            for flow, reason in self.table.flush_all("end_of_capture"):
                self._export(flow, reason, last_ts)
            self._host_windows.extend(self.windows.flush_if_due(last_ts, force=True))
            self._replay_flushed = True
            return
        for flow, reason in self.table.expire(now):
            self._export(flow, reason, now)
        self._host_windows.extend(self.windows.flush_if_due(now))

    def _housekeeping_loop(self) -> None:
        next_metrics = 0.0
        while not self._stop.wait(1.0):
            try:
                self.housekeeping_tick()
                if time.time() >= next_metrics:
                    self._metrics.extend(self.iface_metrics.collect())
                    next_metrics = time.time() + self.s.metrics_interval
            except Exception:  # never let one bad tick kill monitoring
                log.exception("housekeeping tick failed")

    # ── device discovery + latency probes (real measurements in every mode) ──
    def discover_now(self) -> None:
        from xenonet_agent.discovery.inventory import collect_devices

        try:
            found = collect_devices()
            self._devices.extend(found)
            self.last_discovery = {"at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                                   "devices": len(found), "error": None}
        except Exception as exc:
            self.last_discovery = {**self.last_discovery, "error": str(exc)[:200]}
            log.warning("device discovery failed: %s", exc)

    def _monitor_loop(self) -> None:
        from xenonet_agent.diagnostics.probes import run_probes

        next_discovery = next_probe = time.time() + 2
        while not self._stop.wait(1.0):
            now = time.time()
            if self.s.discovery_enabled and now >= next_discovery:
                self.discover_now()
                next_discovery = now + self.s.discovery_interval
            if self.s.probe_target_list and now >= next_probe:
                try:
                    self._probes.extend(run_probes(self.s.probe_target_list))
                except Exception:
                    log.exception("latency probes failed")
                next_probe = now + self.s.probe_interval

    # ── sending ──
    def _take_batch(self) -> dict | None:
        flows = [self._flows.popleft() for _ in range(min(len(self._flows), self.s.batch_max_flows))]
        windows = [self._host_windows.popleft() for _ in range(len(self._host_windows))]
        metrics = [self._metrics.popleft() for _ in range(len(self._metrics))]
        devices = [self._devices.popleft() for _ in range(len(self._devices))]
        probes = [self._probes.popleft() for _ in range(len(self._probes))]
        if not (flows or windows or metrics or devices or probes):
            return None
        return {
            "agentId": self.s.agent_id,
            "mode": self.s.mode,
            "sentAt": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "flows": flows,
            "hostWindows": windows,
            "interfaceMetrics": metrics,
            "devices": devices,
            "probes": probes,
            "agentStats": self.snapshot(compact=True),
        }

    def _deliver(self, batch: dict) -> bool:
        """True if the batch is done with (sent or permanently rejected)."""
        try:
            self.client.send(batch)
            self.stats["batchesSent"] += 1
            self.stats["flowsSent"] += len(batch["flows"])
            self.stats["lastSendOkAt"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
            self.stats["lastError"] = None
            return True
        except IngestError as exc:
            self.stats["lastError"] = str(exc)
            if not exc.retryable:
                self.stats["batchesRejected"] += 1
                log.error("Batch rejected by backend (not retrying): %s", exc)
                return True
            self.stats["batchesFailed"] += 1
            log.warning("Send failed, buffering to disk: %s", exc)
            return False

    def _send_once(self, final: bool = False) -> None:
        # 1) Send everything queued, in batches.
        while (batch := self._take_batch()) is not None:
            if self._deliver(batch):
                continue
            # Backend is down: park this batch and the rest of the queue on disk,
            # and stop trying until the next cycle (don't hammer a dead service).
            self.buffer.save(batch)
            while (rest := self._take_batch()) is not None:
                self.buffer.save(rest)
            return
        # 2) Backend is reachable: catch up on buffered batches, a few per cycle.
        if not final:
            for path, old in self.buffer.oldest(5):
                if not self._deliver(old):
                    break
                self.buffer.remove(path)

    def _sender_loop(self) -> None:
        while not self._stop.wait(self.s.send_interval):
            try:
                self._send_once()
            except Exception:
                log.exception("sender cycle failed")

    # ── status ──
    def snapshot(self, compact: bool = False) -> dict:
        snap = {
            "mode": self.s.mode,
            "packetsSeen": self.table.packets_seen,
            "activeFlows": len(self.table),
            "droppedNewFlows": self.table.dropped_new_flows,
            "queuedFlows": len(self._flows),
            "bufferedBatches": self.buffer.pending(),
            **{k: v for k, v in self.stats.items() if not compact or k in ("flowsExported", "flowsSent", "lastError")},
        }
        if not compact:
            snap["source"] = self.source.describe()
            snap["bufferBytes"] = self.buffer.size_bytes()
            snap["bufferDroppedBatches"] = self.buffer.dropped_batches
            snap["discovery"] = self.last_discovery
        else:
            snap["sourceError"] = self.source.error
        return snap
