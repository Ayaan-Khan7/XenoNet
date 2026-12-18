"""Continuous latency / packet-loss monitoring.

Every `interval` seconds, ping the gateway and an internet IP a few times.
The results feed the dashboard's availability, latency and packet-loss
figures. These are REAL measurements in every agent mode (source="system").
"""
import logging
from datetime import datetime, timezone

from xenonet_agent.diagnostics.ping import ping
from xenonet_agent.netinfo import default_gateway

log = logging.getLogger("agent.probes")


def run_probes(targets: list[str]) -> list[dict]:
    samples = []
    ts = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    for t in targets:
        kind = "gateway" if t == "gateway" else "internet"
        address = default_gateway() if t == "gateway" else t
        if not address:
            continue
        try:
            r = ping(address, count=3, timeout_ms=1000)
        except Exception as exc:
            log.warning("probe to %s failed: %s", address, exc)
            continue
        m = r["measurements"]
        samples.append({
            "ts": ts,
            "target": address,
            "targetKind": kind,
            "reachable": bool(m.get("received")),
            "lossPercent": m.get("lossPercent", 100.0),
            "rttAvgMs": m.get("rttAvgMs"),
            "rttMinMs": m.get("rttMinMs"),
            "rttMaxMs": m.get("rttMaxMs"),
            "jitterMs": m.get("jitterMs"),
        })
    return samples
