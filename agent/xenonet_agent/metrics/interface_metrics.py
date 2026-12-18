"""Interface counters from the operating system (via psutil).

These numbers are REAL in every mode – even in simulation mode they describe
your actual network adapters – so they are labelled source="system".

The OS gives running totals since boot; we report the change per second
between two readings, which is what "throughput" means.
"""
import time
from datetime import datetime, timezone

import psutil

SKIP_PREFIXES = ("loopback", "lo", "vethernet", "isatap", "teredo")


class InterfaceMetrics:
    def __init__(self) -> None:
        self._prev: dict | None = None
        self._prev_t: float | None = None

    def collect(self) -> list[dict]:
        now = time.time()
        stats = psutil.net_if_stats()
        counters = psutil.net_io_counters(pernic=True)
        if self._prev is None:
            self._prev, self._prev_t = counters, now
            return []  # need two readings to compute a rate

        dt = max(now - self._prev_t, 1e-6)
        ts = datetime.fromtimestamp(now, tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        out = []
        for name, c in counters.items():
            st = stats.get(name)
            p = self._prev.get(name)
            if not p or not st or not st.isup or name.lower().startswith(SKIP_PREFIXES):
                continue
            rate = lambda a, b: max(0, a - b) / dt  # noqa: E731 – counters can reset; never negative
            out.append({
                "ts": ts,
                "iface": name,
                "source": "system",
                "bytesSentPerSec": round(rate(c.bytes_sent, p.bytes_sent), 1),
                "bytesRecvPerSec": round(rate(c.bytes_recv, p.bytes_recv), 1),
                "packetsSentPerSec": round(rate(c.packets_sent, p.packets_sent), 1),
                "packetsRecvPerSec": round(rate(c.packets_recv, p.packets_recv), 1),
                "errorsIn": max(0, c.errin - p.errin),
                "errorsOut": max(0, c.errout - p.errout),
                "dropsIn": max(0, c.dropin - p.dropin),
                "dropsOut": max(0, c.dropout - p.dropout),
                "linkSpeedMbps": st.speed,
            })
        self._prev, self._prev_t = counters, now
        return out
