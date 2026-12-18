"""HTTP(S) health check and TLS certificate inspection.

A website can be "up" at the IP level yet broken at the application level:
wrong status code (500/503), very slow responses, or an expired TLS
certificate that makes browsers refuse to connect.
"""
import socket
import ssl
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

import httpx

from xenonet_agent.validation import validate_url


def _certificate(host: str, port: int, timeout: float) -> dict:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                version = tls.version()
        expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), tz=timezone.utc)
        issuer = dict(x[0] for x in cert.get("issuer", ()))
        return {"valid": True, "tlsVersion": version, "issuer": issuer.get("organizationName") or issuer.get("commonName"),
                "expiresAt": expires.isoformat(), "daysLeft": (expires - datetime.now(timezone.utc)).days}
    except ssl.SSLCertVerificationError as exc:
        return {"valid": False, "error": exc.verify_message or str(exc)}
    except (OSError, ssl.SSLError) as exc:
        return {"valid": False, "error": str(exc)[:200]}


def http_check(url: str, timeout: float = 8.0, expect_status: int | None = None) -> dict:
    url = validate_url(url)
    parts = urlsplit(url)
    m: dict = {"url": url}
    started = time.perf_counter()
    try:
        with httpx.Client(timeout=timeout, follow_redirects=True, max_redirects=5,
                          headers={"user-agent": "XenoNet-diagnostics/1.0"}) as client:
            resp = client.get(url)
        m.update({
            "statusCode": resp.status_code,
            "latencyMs": round((time.perf_counter() - started) * 1000, 1),
            "finalUrl": str(resp.url),
            "redirects": len(resp.history),
            "server": resp.headers.get("server"),
            "contentLength": len(resp.content),
        })
    except httpx.ConnectTimeout:
        m["error"] = f"connection timed out after {timeout}s"
    except httpx.ReadTimeout:
        m["error"] = f"server accepted the connection but sent no response within {timeout}s"
    except httpx.ConnectError as exc:
        m["error"] = f"connection failed: {exc}"[:200]
    except httpx.HTTPError as exc:
        m["error"] = f"{exc.__class__.__name__}: {exc}"[:200]

    if parts.scheme == "https":
        m["tls"] = _certificate(parts.hostname, parts.port or 443, timeout)

    tls = m.get("tls")
    if "error" in m:
        status, observed = "fail", m["error"]
        if tls and not tls.get("valid"):
            observed += f"; TLS problem: {tls.get('error')}"
    else:
        code = m["statusCode"]
        expected_ok = code == expect_status if expect_status else code < 400
        status = "pass" if expected_ok else "fail"
        observed = f"HTTP {code} in {m['latencyMs']} ms"
        if m["redirects"]:
            observed += f" after {m['redirects']} redirect(s)"
        if status == "pass" and m["latencyMs"] > 2000:
            status, observed = "warn", observed + " (slow)"
        if tls and tls.get("valid") and tls["daysLeft"] < 14:
            status, observed = "warn", observed + f"; certificate expires in {tls['daysLeft']} days"
    return {"test": "http", "target": url, "status": status, "observed": observed, "measurements": m}
