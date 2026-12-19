"""Decides whether an address may be used as a lab target. Fails closed."""
import ipaddress

from xenonet_agent.netinfo import own_networks

# Hard caps for every scenario – enforced here, not just as CLI defaults.
LIMITS = {
    "max_ports": 1024,            # port scan: at most this many ports
    "max_ssh_attempts": 60,       # failed-login scenario: at most this many attempts
    "max_ssh_concurrency": 4,
    "max_flood_seconds": 60,      # HTTP flood: at most a minute
    "max_flood_rate": 300,        # requests per second
    "max_flood_concurrency": 50,
    "max_normal_seconds": 1800,   # normal-traffic phases
}


class LabTargetRejected(Exception):
    pass


def check_lab_target(target: str, lab_networks: list, attached: list[dict] | None = None) -> dict:
    """Return {target, network, iface, localIp} or raise LabTargetRejected.

    `attached` defaults to this machine's interfaces (own_networks()); tests pass a list.
    """
    try:
        ip = ipaddress.ip_address(target.strip())
    except ValueError as exc:
        raise LabTargetRejected(f"'{target}' is not an IP address (hostnames are not accepted for lab targets)") from exc
    if ip.version != 4:
        raise LabTargetRejected("only IPv4 lab targets are supported")
    if ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_link_local:
        raise LabTargetRejected(f"{ip} is not a usable host address")

    lab = next((n for n in lab_networks if n.version == 4 and ip in n), None)
    if lab is None:
        raise LabTargetRejected(
            f"{ip} is not inside XENONET_LAB_CIDRS ({', '.join(map(str, lab_networks)) or 'empty'}). "
            "Lab scenarios only run against your own lab VM."
        )
    if lab.num_addresses > 256:
        raise LabTargetRejected(f"lab network {lab} is larger than /24; narrow XENONET_LAB_CIDRS")
    if ip in (lab.network_address, lab.broadcast_address):
        raise LabTargetRejected(f"{ip} is the network/broadcast address of {lab}")

    attached = own_networks() if attached is None else attached
    iface = next((a for a in attached if ip in a["network"]), None)
    if iface is None:
        raise LabTargetRejected(
            f"{ip} is not on a network attached to this machine. Is the VirtualBox host-only adapter up?"
        )
    if str(ip) == iface["ip"]:
        raise LabTargetRejected(f"{ip} is this machine; the target must be the lab VM")
    return {"target": str(ip), "network": str(lab), "iface": iface["iface"], "localIp": iface["ip"]}


def cap(name: str, value: float, limit_key: str) -> float:
    limit = LIMITS[limit_key]
    if value <= 0:
        raise ValueError(f"{name} must be positive")
    if value > limit:
        raise ValueError(f"{name}={value} is above the lab limit of {limit}")
    return value


def parse_ports(spec: str) -> list[int]:
    """'1-1024' or '22,80,443' or a mix. Capped at LIMITS['max_ports']."""
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = (int(x) for x in part.split("-", 1))
            if lo > hi:
                raise ValueError(f"bad port range {part}")
            ports.update(range(lo, hi + 1))
        else:
            ports.add(int(part))
    if not ports or min(ports) < 1 or max(ports) > 65535:
        raise ValueError("ports must be between 1 and 65535")
    cap("ports", len(ports), "max_ports")
    return sorted(ports)
