"""Builds the device list the agent reports every minute: this machine, its
gateway, and ARP-table neighbours, with reverse-DNS names where available."""
import socket
import time
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timezone

from xenonet_agent.discovery.arp_table import read_arp_table
from xenonet_agent.netinfo import default_gateway, mac_is_randomized, own_networks

_name_cache: dict[str, tuple[float, str | None]] = {}
_pending: set[str] = set()  # lookups still running – never queue the same IP twice
_pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix="rdns")
NAME_TTL = 3600


def _reverse_dns(ip: str) -> None:
    try:
        name = socket.gethostbyaddr(ip)[0]
    except OSError:
        name = None
    _name_cache[ip] = (time.time(), name)
    _pending.discard(ip)


def resolve_names(ips: list[str], timeout: float = 2.0) -> dict[str, str | None]:
    """Reverse DNS for many IPs in parallel, cached for an hour, never blocking > timeout.
    Slow lookups keep running in the background and are picked up next round."""
    now = time.time()
    todo = [ip for ip in ips if ip not in _pending and (ip not in _name_cache or now - _name_cache[ip][0] > NAME_TTL)]
    _pending.update(todo)
    wait([_pool.submit(_reverse_dns, ip) for ip in todo], timeout=timeout)
    return {ip: _name_cache.get(ip, (0, None))[1] for ip in ips}


def collect_devices() -> list[dict]:
    seen_at = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    gateway = default_gateway()
    devices: dict[str, dict] = {}

    for n in own_networks():
        devices[n["ip"]] = {"ip": n["ip"], "mac": n["mac"], "macRandomized": mac_is_randomized(n["mac"]),
                            "method": "self", "isSelf": True, "isGateway": False}
    for e in read_arp_table():
        if e["ip"] in devices:
            continue
        devices[e["ip"]] = {"ip": e["ip"], "mac": e["mac"], "macRandomized": e["macRandomized"],
                            "method": "arp_table", "arpType": e["arpType"], "isSelf": False,
                            "isGateway": e["ip"] == gateway}

    names = resolve_names(list(devices))
    for d in devices.values():
        d["hostname"] = names.get(d["ip"])
        d["seenAt"] = seen_at
    return list(devices.values())
