"""Connectivity check: the classic bottom-up troubleshooting sequence.

    1. local interface  – do I have an address, gateway and DNS servers?
    2. gateway          – can I reach my router?
    3. internet by IP   – can I reach a public IP (no DNS involved)?
    4. DNS              – can names be resolved?
    5. HTTP             – does a real web request work end to end?

Each step isolates one layer, so the FIRST failing step tells us where the
problem is. The verdict below is computed from the measured results with
fixed rules: it never guesses, and every claim points at a test result.
"""
from xenonet_agent.diagnostics.dns_check import dns_check
from xenonet_agent.diagnostics.http_check import http_check
from xenonet_agent.diagnostics.interfaces import interface_report
from xenonet_agent.diagnostics.ping import ping

DEFAULT_IP_TARGET = "1.1.1.1"
DEFAULT_NAME = "example.com"


def verdict(results: dict) -> dict:
    s = {k: v["status"] for k, v in results.items()}
    if s["interfaces"] == "fail":
        return {"layer": "local", "summary": "Local network configuration problem: " + results["interfaces"]["observed"]}
    if s.get("gateway") == "fail":
        if s["internet_ip"] != "fail":
            return {"layer": "none", "summary": "Gateway does not answer ping, but the internet is reachable: "
                    "the router simply blocks ICMP. Not a fault."}
        return {"layer": "lan", "summary": "Cannot reach the gateway or the internet: problem between this "
                "device and the router (Wi-Fi/cable, or the router itself)."}
    if s["internet_ip"] == "fail":
        if s["http"] == "pass":
            return {"layer": "none", "summary": f"{DEFAULT_IP_TARGET} does not answer ping but web requests work: "
                    "ICMP is filtered on this network. Not a fault."}
        return {"layer": "wan", "summary": "Gateway reachable but the internet is not: problem upstream "
                "(router's internet connection or the ISP)."}
    if s["dns"] == "fail":
        return {"layer": "dns", "summary": "Internet reachable by IP but name resolution fails: DNS problem. "
                + results["dns"]["observed"]}
    if s["http"] == "fail":
        return {"layer": "application", "summary": "Network and DNS work but the HTTP request failed: "
                + results["http"]["observed"]}
    warns = [k for k, v in s.items() if v == "warn"]
    if warns:
        return {"layer": "degraded", "summary": "Connected, with warnings in: " + ", ".join(warns)}
    return {"layer": "none", "summary": "All connectivity checks passed."}


def connectivity_check(ip_target: str = DEFAULT_IP_TARGET, name: str = DEFAULT_NAME) -> dict:
    results = {"interfaces": interface_report()}
    gw = results["interfaces"]["measurements"].get("gateway")
    if gw:
        results["gateway"] = ping(gw, count=4)
    results["internet_ip"] = ping(ip_target, count=4)
    results["dns"] = dns_check(name)
    results["http"] = http_check(f"https://{name}/")
    v = verdict(results)
    order = ["fail", "warn", "pass"]
    worst = min((r["status"] for r in results.values()), key=lambda st: order.index(st) if st in order else 0)
    status = "pass" if v["layer"] == "none" else ("warn" if v["layer"] == "degraded" else worst)
    return {"test": "connectivity", "target": name, "status": status, "observed": v["summary"],
            "measurements": {"verdict": v, "steps": results}}
