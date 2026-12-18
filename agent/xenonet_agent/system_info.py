"""Facts about the machine the agent runs on: OS, privileges, capture support."""
import ctypes
import os
import platform
import socket
from pathlib import Path

import psutil


def is_admin() -> bool:
    """Packet capture and firewall changes need administrator/root rights."""
    try:
        if platform.system() == "Windows":
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def npcap_installed() -> bool:
    """On Windows, Scapy needs the Npcap driver to capture packets."""
    if platform.system() != "Windows":
        return True  # Linux/macOS use libpcap / raw sockets instead
    return (Path(os.environ.get("WINDIR", r"C:\Windows")) / "System32" / "Npcap").exists()


def npcap_admin_only() -> bool:
    """Npcap can be installed so that only administrators may capture.
    Reads that choice from the registry (True if restricted or unknown)."""
    if platform.system() != "Windows":
        return True  # Linux/macOS: raw capture needs root (or CAP_NET_RAW)
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\npcap\Parameters") as key:
            value, _ = winreg.QueryValueEx(key, "AdminOnly")
            return bool(value)
    except OSError:
        return True


def can_capture() -> tuple[bool, str | None]:
    """Whether live capture should work here, and if not, why."""
    if platform.system() == "Windows" and not npcap_installed():
        return False, "Npcap is not installed. Install it from https://npcap.com (WinPcap API-compatible mode)."
    if npcap_admin_only() and not is_admin():
        return False, "Packet capture is restricted to administrators. Start the agent from an elevated terminal."
    return True, None


def interfaces() -> list[dict]:
    """Network interfaces that are up, with their IPv4 addresses."""
    stats = psutil.net_if_stats()
    result = []
    for name, addrs in psutil.net_if_addrs().items():
        st = stats.get(name)
        if not st or not st.isup:
            continue
        ipv4 = [a.address for a in addrs if a.family == socket.AF_INET]
        if not ipv4:
            continue
        result.append({"name": name, "ipv4": ipv4, "speed_mbps": st.speed, "mtu": st.mtu})
    return result
