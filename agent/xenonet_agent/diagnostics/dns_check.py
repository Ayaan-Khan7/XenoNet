"""DNS resolution test.

NETWORKING BACKGROUND
DNS turns names (example.com) into IP addresses. If DNS fails, "the internet is
down" for the user even though the connection works. We ask the SYSTEM's
configured resolvers and, for comparison, an independent public resolver:
  * system fails, public works  -> problem with the local/ISP DNS server
  * both fail                   -> name doesn't exist, or DNS (port 53) is blocked
  * NXDOMAIN                    -> the name does not exist (a typo, or expired domain)
"""
import time

import dns.exception
import dns.resolver

from xenonet_agent.netinfo import dns_servers
from xenonet_agent.validation import validate_target

COMPARISON_RESOLVER = "1.1.1.1"


def _query(name: str, nameservers: list[str] | None, record: str, timeout: float) -> dict:
    resolver = dns.resolver.Resolver(configure=nameservers is None)
    if nameservers is not None:
        resolver.nameservers = nameservers
    resolver.lifetime = timeout
    started = time.perf_counter()
    try:
        answer = resolver.resolve(name, record)
        return {
            "ok": True,
            "rcode": "NOERROR",
            "answers": sorted(str(r) for r in answer)[:10],
            "ttl": answer.rrset.ttl if answer.rrset else None,
            "latencyMs": round((time.perf_counter() - started) * 1000, 1),
        }
    except dns.resolver.NXDOMAIN:
        rcode, err = "NXDOMAIN", "name does not exist"
    except dns.resolver.NoAnswer:
        rcode, err = "NOERROR", f"no {record} records"
    except dns.resolver.NoNameservers:
        rcode, err = "SERVFAIL", "resolver(s) failed to answer (SERVFAIL/REFUSED)"
    except dns.exception.Timeout:
        rcode, err = "TIMEOUT", f"no response within {timeout}s"
    except Exception as exc:  # network unreachable etc.
        rcode, err = "ERROR", str(exc)[:200]
    return {"ok": False, "rcode": rcode, "error": err, "answers": [],
            "latencyMs": round((time.perf_counter() - started) * 1000, 1)}


def dns_check(name: str, record: str = "A", compare: bool = True, timeout: float = 3.0) -> dict:
    name = validate_target(name)
    record = record.upper() if record.upper() in ("A", "AAAA", "MX", "TXT", "NS", "CNAME") else "A"
    system = _query(name, None, record, timeout)
    system["resolvers"] = dns_servers()
    results = {"system": system}
    if compare:
        results["comparison"] = {**_query(name, [COMPARISON_RESOLVER], record, timeout), "resolvers": [COMPARISON_RESOLVER]}

    cmp_ = results.get("comparison")
    if system["ok"]:
        status = "warn" if system["latencyMs"] > 300 else "pass"
        observed = f"{name} resolved by system DNS in {system['latencyMs']} ms -> {', '.join(system['answers'][:3])}"
        if cmp_ and cmp_["ok"] and set(cmp_["answers"]) != set(system["answers"]):
            observed += " (answers differ from public resolver – often normal for CDNs, but note it)"
    elif system["rcode"] == "NXDOMAIN":
        status, observed = "fail", f"{name} does not exist (NXDOMAIN)"
    elif cmp_ and cmp_["ok"]:
        status = "fail"
        observed = f"System DNS failed ({system['rcode']}: {system['error']}) but {COMPARISON_RESOLVER} resolved it: local DNS server problem"
    else:
        status = "fail"
        observed = f"DNS failed on all resolvers ({system['rcode']}): DNS blocked, no connectivity, or name invalid"
    return {"test": "dns", "target": name, "status": status, "observed": observed,
            "measurements": {"record": record, **results}}
