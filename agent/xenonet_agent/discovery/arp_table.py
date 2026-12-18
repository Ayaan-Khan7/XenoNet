"""Passive device discovery from the operating system's ARP table.

NETWORKING BACKGROUND
On a local network, devices talk using MAC (hardware) addresses. ARP (Address
Resolution Protocol) asks "who has IP 192.168.1.20?" and the owner replies with
its MAC. The OS caches these answers in the ARP table – a free, passive list of
devices this machine has recently talked to or heard from.

LIMITATIONS (shown in the UI too):
  * it only contains devices on the SAME subnet that this machine recently contacted;
  * entries linger for a while after a device leaves, so presence != online right now;
  * devices that never talk to us won't appear at all.
"""
import ipaddress
import re

from xenonet_agent.diagnostics.runner import IS_WINDOWS, run_command
from xenonet_agent.netinfo import mac_is_randomized, normalize_mac

_WIN_IFACE = re.compile(r"^Interface:\s+([\d.]+)", re.IGNORECASE)
_WIN_ENTRY = re.compile(r"^\s+([\d.]+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(\w+)")
# Linux `ip neigh`: "192.168.1.1 dev wlan0 lladdr aa:bb:cc:dd:ee:ff REACHABLE"
_LINUX_ENTRY = re.compile(r"^([\d.]+)\s+dev\s+(\S+)\s+lladdr\s+([0-9a-f:]{17})\s+(\w+)", re.IGNORECASE)


def _is_unicast_host(ip: str, mac: str) -> bool:
    addr = ipaddress.ip_address(ip)
    if addr.is_multicast or addr.is_unspecified or ip.endswith(".255"):
        return False
    if mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00") or mac.startswith("01:00:5e"):
        return False  # broadcast / IPv4-multicast MACs
    return True


def parse_windows_arp(output: str) -> list[dict]:
    entries, iface_ip = [], None
    for line in output.splitlines():
        m = _WIN_IFACE.match(line.strip())
        if m:
            iface_ip = m.group(1)
            continue
        m = _WIN_ENTRY.match(line)
        if m:
            ip, mac, kind = m.group(1), normalize_mac(m.group(2)), m.group(3).lower()
            if _is_unicast_host(ip, mac):
                entries.append({"ip": ip, "mac": mac, "arpType": kind, "ifaceIp": iface_ip})
    return entries


def parse_linux_neigh(output: str) -> list[dict]:
    entries = []
    for line in output.splitlines():
        m = _LINUX_ENTRY.match(line.strip())
        if m and m.group(4).upper() != "FAILED":
            ip, mac = m.group(1), m.group(3).lower()
            if _is_unicast_host(ip, mac):
                entries.append({"ip": ip, "mac": mac, "arpType": m.group(4).lower(), "ifaceIp": None})
    return entries


def read_arp_table() -> list[dict]:
    if IS_WINDOWS:
        res = run_command(["arp", "-a"], timeout=10)
        entries = parse_windows_arp(res.stdout)
    else:
        res = run_command(["ip", "-4", "neigh", "show"], timeout=10)
        entries = parse_linux_neigh(res.stdout)
    for e in entries:
        e["macRandomized"] = mac_is_randomized(e["mac"])
    return entries
