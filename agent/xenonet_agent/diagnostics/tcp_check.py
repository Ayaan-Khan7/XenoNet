"""TCP port check: can we open a connection to host:port?

This is a single connection attempt to ONE port (like opening a web page),
not a scan. Results:
  * open     – the TCP handshake completed (SYN, SYN/ACK, ACK)
  * refused  – the host answered with RST: reachable, but nothing listens there
  * timeout  – no answer at all: host down, or a firewall silently drops packets
"""
import socket
import time

from xenonet_agent.validation import validate_port, validate_target


def tcp_check(host: str, port: int, timeout: float = 3.0) -> dict:
    host, port = validate_target(host), validate_port(port)
    started = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            ms = round((time.perf_counter() - started) * 1000, 1)
        return {"test": "tcp", "target": f"{host}:{port}", "status": "pass",
                "observed": f"Port {port} is open on {host} (connected in {ms} ms)",
                "measurements": {"host": host, "port": port, "state": "open", "connectMs": ms}}
    except ConnectionRefusedError:
        state, status, observed = "refused", "fail", f"{host} refused the connection on port {port}: nothing is listening"
    except (socket.timeout, TimeoutError):
        state, status, observed = "timeout", "fail", f"No answer from {host}:{port} within {timeout}s (filtered or host down)"
    except socket.gaierror:
        state, status, observed = "dns_error", "fail", f"Could not resolve {host}"
    except OSError as exc:
        state, status, observed = "error", "fail", f"Connection error: {exc}"[:200]
    return {"test": "tcp", "target": f"{host}:{port}", "status": status, "observed": observed,
            "measurements": {"host": host, "port": port, "state": state,
                             "elapsedMs": round((time.perf_counter() - started) * 1000, 1)}}
