"""Local interface report: is the network adapter up, does it have an address,
a gateway and DNS servers, and is it reporting errors or drops?"""
import psutil

from xenonet_agent.netinfo import default_gateway, dns_servers, mac_is_randomized, own_networks


def interface_report() -> dict:
    nets = own_networks()
    counters = psutil.net_io_counters(pernic=True)
    stats = psutil.net_if_stats()
    ifaces = []
    for n in nets:
        c, s = counters.get(n["iface"]), stats.get(n["iface"])
        ifaces.append({
            "name": n["iface"], "ip": n["ip"], "network": str(n["network"]), "mac": n["mac"],
            "macRandomized": mac_is_randomized(n["mac"]),
            "speedMbps": s.speed if s else None, "mtu": s.mtu if s else None,
            "errorsIn": c.errin if c else None, "errorsOut": c.errout if c else None,
            "dropsIn": c.dropin if c else None, "dropsOut": c.dropout if c else None,
        })
    gateway, resolvers = default_gateway(), dns_servers()
    problems = []
    if not ifaces:
        problems.append("no active network interface with an IPv4 address")
    if not gateway:
        problems.append("no default gateway")
    if not resolvers:
        problems.append("no DNS servers configured")
    errors = sum((i["errorsIn"] or 0) + (i["errorsOut"] or 0) for i in ifaces)
    if problems:
        status, observed = "fail", "; ".join(problems)
    else:
        status = "warn" if errors else "pass"
        observed = f"{len(ifaces)} active interface(s), gateway {gateway}, DNS {', '.join(resolvers[:3])}"
        if errors:
            observed += f"; {errors} interface errors since boot"
    return {"test": "interfaces", "target": "local", "status": status, "observed": observed,
            "measurements": {"interfaces": ifaces, "gateway": gateway, "dnsServers": resolvers}}
