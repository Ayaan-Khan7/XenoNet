"""Facts about this machine's network position: its own subnets, default
gateway, configured DNS servers. Used by discovery, diagnostics and to decide
which hosts are "local".
"""
import ipaddress
import socket
from functools import lru_cache

import psutil

SKIP_IFACE_PREFIXES = ("loopback", "lo", "vethernet", "isatap", "teredo", "bluetooth")


def own_networks() -> list[dict]:
    """Connected IPv4 subnets of interfaces that are up (excluding loopback and link-local)."""
    stats = psutil.net_if_stats()
    out = []
    for name, addrs in psutil.net_if_addrs().items():
        st = stats.get(name)
        if not st or not st.isup or name.lower().startswith(SKIP_IFACE_PREFIXES):
            continue
        mac = next((a.address for a in addrs if a.family == psutil.AF_LINK), None)
        for a in addrs:
            if a.family != socket.AF_INET or not a.netmask:
                continue
            iface = ipaddress.ip_interface(f"{a.address}/{a.netmask}")
            if iface.ip.is_loopback or iface.ip.is_link_local:
                continue
            out.append({
                "iface": name,
                "ip": str(iface.ip),
                "network": iface.network,
                "mac": normalize_mac(mac) if mac else None,
            })
    return out


@lru_cache(maxsize=1)
def _scapy_route():
    # conf.route stays None until scapy.route is imported (it reads the OS
    # routing table on import), so import it explicitly.
    import scapy.route  # noqa: F401
    from scapy.config import conf

    return conf.route


def _gateway_from_os() -> str | None:
    """Fallback: ask the OS directly (Windows PowerShell / Linux `ip route`)."""
    from xenonet_agent.diagnostics.runner import IS_WINDOWS, run_command

    if IS_WINDOWS:
        res = run_command(["powershell", "-NoProfile", "-Command",
                           "(Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object RouteMetric | "
                           "Select-Object -First 1).NextHop"], timeout=10)
        gw = res.stdout.strip()
    else:
        res = run_command(["ip", "-4", "route", "show", "default"], timeout=5)
        parts = res.stdout.split()
        gw = parts[parts.index("via") + 1] if "via" in parts else ""
    try:
        return str(ipaddress.ip_address(gw)) if gw and gw != "0.0.0.0" else None
    except ValueError:
        return None


def default_gateway() -> str | None:
    """IPv4 gateway used to reach the internet, or None."""
    try:
        _iface, _src, gw = _scapy_route().route("1.1.1.1")
        if gw and gw != "0.0.0.0":
            return gw
    except Exception:
        pass
    return _gateway_from_os()


def dns_servers() -> list[str]:
    try:
        import dns.resolver

        return list(dns.resolver.get_default_resolver().nameservers)
    except Exception:
        return []


def normalize_mac(mac: str) -> str:
    """'AA-BB-CC-dd-ee-ff' -> 'aa:bb:cc:dd:ee:ff'"""
    return mac.replace("-", ":").lower()


def mac_is_randomized(mac: str | None) -> bool:
    """Locally administered bit (second-lowest bit of the first byte).

    Modern phones and laptops use random MAC addresses per network for privacy,
    so such a MAC can change and does not identify a manufacturer.
    """
    if not mac:
        return False
    try:
        return bool(int(mac.split(":")[0], 16) & 0x02)
    except ValueError:
        return False
