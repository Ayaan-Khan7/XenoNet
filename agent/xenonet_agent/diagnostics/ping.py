"""Ping: reachability, latency (round-trip time) and packet loss.

NETWORKING BACKGROUND
`ping` sends ICMP Echo Request packets; a reachable host that allows ICMP
answers with Echo Reply. Round-trip time (RTT) = latency there and back.
Packet loss = replies missing. IMPORTANT: no reply does NOT prove a host is
down – many firewalls (including Windows' own by default) drop ICMP. So
"no reply" is reported as "unreachable by ICMP", not "offline".
"""
import re

from xenonet_agent.diagnostics.runner import IS_WINDOWS, run_command
from xenonet_agent.validation import validate_target

# Locale-tolerant: replies are recognised by "TTL=" / "ttl=" and the time value.
_REPLY = re.compile(r"ttl[=:]\s*\d+", re.IGNORECASE)
_TIME = re.compile(r"(?:time|zeit|tiempo|temps|durata)\s*([=<])\s*([\d.,]+)\s*ms", re.IGNORECASE)


def parse_ping_output(output: str, sent: int) -> dict:
    rtts = []
    replies = 0
    for line in output.splitlines():
        if not _REPLY.search(line):
            continue  # "Request timed out", "Destination host unreachable", headers…
        replies += 1
        m = _TIME.search(line)
        if m:
            value = float(m.group(2).replace(",", "."))
            # Windows prints "time<1ms" for sub-millisecond replies.
            rtts.append(0.5 if m.group(1) == "<" and value <= 1 else value)
    replies = min(replies, sent)
    loss = round(100 * (sent - replies) / sent, 1) if sent else 100.0
    return {
        "sent": sent,
        "received": replies,
        "lossPercent": loss,
        "rttMinMs": min(rtts) if rtts else None,
        "rttAvgMs": round(sum(rtts) / len(rtts), 2) if rtts else None,
        "rttMaxMs": max(rtts) if rtts else None,
        # jitter = average change between consecutive RTTs (affects calls/video)
        "jitterMs": round(sum(abs(a - b) for a, b in zip(rtts, rtts[1:])) / (len(rtts) - 1), 2) if len(rtts) > 1 else None,
    }


def ping(target: str, count: int = 4, timeout_ms: int = 1000) -> dict:
    target = validate_target(target)
    count = max(1, min(int(count), 20))
    timeout_ms = max(200, min(int(timeout_ms), 5000))
    if IS_WINDOWS:
        args = ["ping", "-4" if ":" not in target else "-6", "-n", str(count), "-w", str(timeout_ms), target]
    else:
        args = ["ping", "-c", str(count), "-W", str(max(1, timeout_ms // 1000)), target]
    res = run_command(args, timeout=count * (timeout_ms / 1000 + 1) + 5)
    if res.error and not res.stdout:
        return {"test": "ping", "target": target, "status": "error", "observed": res.error, "measurements": {}}

    m = parse_ping_output(res.stdout, count)
    if m["received"] == 0:
        status, observed = "fail", f"No ICMP replies from {target} ({count} sent). Host down, or ICMP blocked by a firewall."
    elif m["lossPercent"] > 0:
        status, observed = "warn", f"{m['lossPercent']}% packet loss to {target}, average RTT {m['rttAvgMs']} ms"
    elif m["rttAvgMs"] is not None and m["rttAvgMs"] > 150:
        status, observed = "warn", f"Reachable but slow: average RTT {m['rttAvgMs']} ms"
    else:
        status, observed = "pass", f"Reachable: {m['received']}/{count} replies, average RTT {m['rttAvgMs']} ms"
    return {"test": "ping", "target": target, "status": status, "observed": observed, "measurements": m,
            "raw": res.stdout[-2000:]}
