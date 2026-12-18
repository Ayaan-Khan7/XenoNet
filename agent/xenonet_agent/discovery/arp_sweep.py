"""Active device discovery: an ARP sweep of an AUTHORIZED subnet.

An ARP sweep asks every address in a subnet "who has this IP?". Devices
answer even if their firewall blocks ping, so it finds more than ping does.

SAFETY – this sends packets to every address in the range, so it is only
allowed when ALL of these hold:
  * the range is inside a CIDR listed in XENONET_SWEEP_CIDRS (networks you own or
    are authorized to monitor; default: only the VirtualBox lab network);
  * the range is directly attached to one of this machine's interfaces
    (ARP never crosses routers anyway);
  * the range has at most 256 addresses (/24 or smaller).
The backend additionally requires an analyst/admin user and writes an audit entry.
"""
import ipaddress
import logging
import time

from xenonet_agent import system_info
from xenonet_agent.netinfo import mac_is_randomized, normalize_mac, own_networks

log = logging.getLogger("agent.sweep")
MAX_ADDRESSES = 256


class SweepNotAllowed(Exception):
    pass


def check_sweep_allowed(cidr: str, allowed: list) -> tuple[ipaddress.IPv4Network, dict]:
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError as exc:
        raise SweepNotAllowed(f"invalid network: {cidr}") from exc
    if net.version != 4:
        raise SweepNotAllowed("only IPv4 networks can be swept")
    if net.num_addresses > MAX_ADDRESSES:
        raise SweepNotAllowed(f"{net} has {net.num_addresses} addresses; the limit is {MAX_ADDRESSES} (/24)")
    if not any(net.subnet_of(a) for a in allowed if a.version == 4):
        raise SweepNotAllowed(
            f"{net} is not inside an authorized network (XENONET_SWEEP_CIDRS = "
            f"{', '.join(map(str, allowed)) or 'empty'}). Only sweep networks you own or are authorized to monitor."
        )
    iface = next((n for n in own_networks() if net.subnet_of(n["network"])), None)
    if not iface:
        raise SweepNotAllowed(f"{net} is not directly attached to this machine; ARP cannot reach it")
    ok, reason = system_info.can_capture()
    if not ok:
        raise SweepNotAllowed(reason)
    return net, iface


def arp_sweep(cidr: str, allowed: list, timeout: float = 2.0) -> dict:
    net, iface = check_sweep_allowed(cidr, allowed)
    import scapy.layers.l2  # noqa: F401 – registers Ethernet/ARP
    from scapy.layers.l2 import ARP, Ether
    from scapy.sendrecv import srp

    started = time.time()
    log.info("ARP sweep of %s via %s (authorized)", net, iface["iface"])
    answered, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(net)), timeout=timeout, verbose=False)
    devices = []
    for _sent, reply in answered:
        mac = normalize_mac(reply[ARP].hwsrc)
        devices.append({"ip": reply[ARP].psrc, "mac": mac, "macRandomized": mac_is_randomized(mac)})
    return {"network": str(net), "iface": iface["iface"], "probed": net.num_addresses,
            "found": len(devices), "devices": sorted(devices, key=lambda d: ipaddress.ip_address(d["ip"])),
            "durationMs": round((time.time() - started) * 1000)}
