"""Traceroute: the path packets take, hop by hop.

NETWORKING BACKGROUND
Every IP packet has a TTL (time to live). Each router decrements it; at 0 the
router discards the packet and replies "ICMP Time Exceeded". Traceroute sends
packets with TTL = 1, 2, 3 … so each router along the path reveals itself.
"*" means that router didn't answer in time – common and often harmless (many
routers rate-limit or ignore these probes). Where latency jumps, or where the
trace stops, is where to look for a problem.
"""
import re

from xenonet_agent.diagnostics.runner import IS_WINDOWS, run_command
from xenonet_agent.validation import validate_target

# Windows: "  3    12 ms    <1 ms     *     10.0.0.1"
_WIN_HOP = re.compile(r"^\s*(\d+)\s+((?:(?:<?\d+\s*ms|\*)\s+){3})(.*?)\s*$")
# Linux (traceroute -n): " 3  10.0.0.1  1.234 ms  1.1 ms  *"
_LINUX_HOP = re.compile(r"^\s*(\d+)\s+(.*)$")
_IP = re.compile(r"^[0-9a-fA-F.:]+$")


def _rtt(token: str) -> float | None:
    if token == "*":
        return None
    v = float(re.sub(r"[^\d.]", "", token) or 0)
    return 0.5 if token.startswith("<") else v


def parse_windows(output: str) -> list[dict]:
    hops = []
    for line in output.splitlines():
        m = _WIN_HOP.match(line)
        if not m:
            continue
        rtts = [_rtt(t) for t in re.findall(r"<?\d+\s*ms|\*", m.group(2))]
        tail = m.group(3).strip()
        hops.append({"hop": int(m.group(1)), "address": tail if _IP.match(tail) else None,
                     "rttMs": rtts, "note": None if _IP.match(tail) else tail or None})
    return hops


def parse_linux(output: str) -> list[dict]:
    hops = []
    for line in output.splitlines()[1:]:
        m = _LINUX_HOP.match(line)
        if not m:
            continue
        tokens = m.group(2).split()
        # The address is the first token, unless the hop timed out ("*").
        # (An RTT like "1.234" also looks like digits+dots, so check it isn't followed by "ms".)
        first_is_ip = tokens and tokens[0] != "*" and _IP.match(tokens[0]) and (len(tokens) < 2 or tokens[1] != "ms")
        address = tokens[0] if first_is_ip else None
        rtts = [float(tokens[i - 1]) for i, t in enumerate(tokens) if t == "ms"]
        rtts += [None] * tokens.count("*")
        hops.append({"hop": int(m.group(1)), "address": address, "rttMs": rtts[:3], "note": None})
    return hops


def traceroute(target: str, max_hops: int = 20, timeout_ms: int = 1000) -> dict:
    target = validate_target(target)
    max_hops = max(1, min(int(max_hops), 30))
    if IS_WINDOWS:
        args = ["tracert", "-d", "-h", str(max_hops), "-w", str(timeout_ms), target]  # -d: no DNS lookups (faster)
        parse = parse_windows
    else:
        args = ["traceroute", "-n", "-m", str(max_hops), "-w", str(max(1, timeout_ms // 1000)), target]
        parse = parse_linux
    res = run_command(args, timeout=max_hops * 3 * (timeout_ms / 1000) + 10)
    hops = parse(res.stdout)
    if res.error and not hops:
        return {"test": "traceroute", "target": target, "status": "error", "observed": res.error, "measurements": {}}

    # The header shows the resolved address: "Tracing route to example.com [93.184.216.34]"
    # or "traceroute to example.com (93.184.216.34)". "Trace complete." is printed even
    # when the target was NOT reached, so we compare addresses instead.
    hdr = re.search(r"[\[(]([0-9a-fA-F.:]+)[\])]", res.stdout.splitlines()[0] if res.stdout else "")
    if not hdr:
        hdr = re.search(r"[\[(]([0-9a-fA-F.:]+)[\])]", res.stdout[:300])
    target_ip = hdr.group(1) if hdr else target

    responding = [h for h in hops if h["address"]]
    last = responding[-1]["address"] if responding else None
    reached = last is not None and last in (target, target_ip)
    silent = sum(1 for h in hops if not h["address"])
    if reached:
        status = "pass"
        observed = f"Reached {target} in {responding[-1]['hop']} hops"
    elif responding:
        status = "warn"
        observed = f"Trace stopped after hop {responding[-1]['hop']} ({last}); later hops did not answer"
    else:
        status = "fail"
        observed = "No router answered (traceroute probes may be blocked)"
    if silent and reached:
        observed += f"; {silent} hop(s) did not answer (often harmless)"
    return {"test": "traceroute", "target": target, "status": status, "observed": observed,
            "measurements": {"hops": hops, "hopCount": len(hops), "reached": reached, "resolvedTarget": target_ip,
                             "timedOut": res.timed_out},
            "raw": res.stdout[-3000:]}
