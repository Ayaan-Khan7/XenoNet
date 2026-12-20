"""Lab traffic scenarios. Each one talks ONLY to the guarded lab target.

Labels use the CIC-IDS2017 family names the flow classifier predicts, so the
evaluation can compare like with like:

    normal_web      BENIGN      browsing the VM's web server with think-time pauses
    normal_ssh      BENIGN      a few real SSH sessions with the lab account
    portscan        PortScan    TCP connect scan (like `nmap -sT`) of a port range
    ssh_bruteforce  BruteForce  SSH logins with random WRONG passwords (never succeeds)
    http_flood      DoS         many short HTTP requests, new connection each (like DoS Hulk)

They are deliberately simple and capped (see guard.LIMITS): their purpose is to
produce traffic with known labels, not to be effective attacks.
"""
import asyncio
import random
import secrets
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Callable

from xenonet_agent.lab.guard import LIMITS, cap, parse_ports


@dataclass
class LabOptions:
    web_port: int = 80
    ssh_port: int = 22
    ssh_user: str = "labuser"
    ssh_password: str = ""          # the lab account's real password (normal_ssh only)
    ssh_key: str = ""               # or a private-key file for the lab account (preferred)
    normal_seconds: float = 120
    scan_ports: str = "1-1024"
    ssh_attempts: int = 40
    flood_seconds: float = 30
    flood_rate: int = 150
    flood_concurrency: int = 30
    seed: int | None = None
    rng: random.Random = field(init=False)

    def __post_init__(self) -> None:
        self.rng = random.Random(self.seed)


@dataclass
class Scenario:
    name: str
    label: str
    description: str
    run: Callable[[str, LabOptions, threading.Event], dict]


def _ssh_client():
    try:
        import paramiko
    except ImportError as exc:  # optional dependency, only needed for the SSH scenarios
        raise RuntimeError("SSH scenarios need paramiko: .venv\\Scripts\\pip install paramiko") from exc
    client = paramiko.SSHClient()
    # Lab VM only (guarded); its host key is new on every rebuild, so accept it.
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    return paramiko, client


# ── BENIGN ──
WEB_PATHS = ["/", "/", "/index.html", "/about.html", "/docs/", "/images/logo.png", "/missing-page"]


def normal_web(target: str, o: LabOptions, stop: threading.Event) -> dict:
    import httpx

    duration = cap("normal_seconds", o.normal_seconds, "max_normal_seconds")
    end = time.time() + duration
    statuses: dict[str, int] = {}
    requests = errors = 0
    while time.time() < end and not stop.is_set():
        # A "visit": one connection, a few pages, then a pause like a person reading.
        try:
            with httpx.Client(base_url=f"http://{target}:{o.web_port}", timeout=5) as c:
                for _ in range(o.rng.randint(1, 4)):
                    r = c.get(o.rng.choice(WEB_PATHS))
                    statuses[str(r.status_code)] = statuses.get(str(r.status_code), 0) + 1
                    requests += 1
                    stop.wait(o.rng.uniform(0.2, 1.5))
        except httpx.HTTPError:
            errors += 1
        stop.wait(o.rng.uniform(2, 8))
    return {"requests": requests, "statuses": statuses, "errors": errors, "seconds": duration}


def normal_ssh(target: str, o: LabOptions, stop: threading.Event) -> dict:
    if not (o.ssh_key or o.ssh_password):
        return {"skipped": "neither XENONET_LAB_SSH_KEY nor XENONET_LAB_SSH_PASSWORD is set, so no legitimate SSH sessions were made"}
    auth = {"key_filename": o.ssh_key} if o.ssh_key else {"password": o.ssh_password}
    paramiko, _ = _ssh_client()
    sessions = errors = 0
    end = time.time() + min(o.normal_seconds, LIMITS["max_normal_seconds"])
    while time.time() < end and not stop.is_set():
        _, client = _ssh_client()
        try:
            client.connect(target, port=o.ssh_port, username=o.ssh_user, timeout=10,
                           allow_agent=False, look_for_keys=False, **auth)
            for cmd in o.rng.sample(["uptime", "ls -la", "df -h", "whoami", "cat /etc/os-release", "free -m"], 3):
                _, out, _ = client.exec_command(cmd, timeout=10)
                out.read()
                stop.wait(o.rng.uniform(1, 4))
            sessions += 1
        except (paramiko.SSHException, OSError):
            errors += 1
        finally:
            client.close()
        stop.wait(o.rng.uniform(5, 15))
    return {"sessions": sessions, "errors": errors}


# ── attacks (lab only, capped) ──
def portscan(target: str, o: LabOptions, stop: threading.Event) -> dict:
    ports = parse_ports(o.scan_ports)

    def probe(port: int) -> int | None:
        if stop.is_set():
            return None
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.5)
            return port if s.connect_ex((target, port)) == 0 else None

    with ThreadPoolExecutor(max_workers=50) as pool:
        open_ports = [p for p in pool.map(probe, ports) if p]
    return {"portsProbed": len(ports), "openPorts": open_ports}


def ssh_bruteforce(target: str, o: LabOptions, stop: threading.Event) -> dict:
    attempts = int(cap("ssh_attempts", o.ssh_attempts, "max_ssh_attempts"))
    paramiko, _ = _ssh_client()
    counts = {"rejected": 0, "connectionErrors": 0, "unexpectedSuccess": 0}
    lock = threading.Lock()

    def attempt(_i: int) -> None:
        if stop.is_set():
            return
        _, client = _ssh_client()
        # A random password that cannot be the real one. Each attempt is a new
        # TCP connection, like the Patator tool used in CIC-IDS2017.
        wrong = "wrong-" + secrets.token_urlsafe(12)
        try:
            client.connect(target, port=o.ssh_port, username=o.ssh_user, password=wrong, timeout=10,
                           allow_agent=False, look_for_keys=False, banner_timeout=10, auth_timeout=10)
            key = "unexpectedSuccess"
        except paramiko.AuthenticationException:
            key = "rejected"
        except (paramiko.SSHException, OSError):
            key = "connectionErrors"  # e.g. sshd MaxStartups dropping connections
        finally:
            client.close()
        with lock:
            counts[key] += 1

    with ThreadPoolExecutor(max_workers=LIMITS["max_ssh_concurrency"]) as pool:
        list(pool.map(attempt, range(attempts)))
    return {"attempts": attempts, **counts}


def http_flood(target: str, o: LabOptions, stop: threading.Event) -> dict:
    import httpx

    seconds = cap("flood_seconds", o.flood_seconds, "max_flood_seconds")
    rate = int(cap("flood_rate", o.flood_rate, "max_flood_rate"))
    workers = int(cap("flood_concurrency", o.flood_concurrency, "max_flood_concurrency"))
    counts = {"sent": 0, "ok": 0, "errors": 0}

    async def main() -> None:
        sem = asyncio.Semaphore(workers)
        # No keep-alive: every request opens a new TCP connection (one flow each).
        limits = httpx.Limits(max_keepalive_connections=0, max_connections=workers)
        async with httpx.AsyncClient(base_url=f"http://{target}:{o.web_port}", timeout=5, limits=limits) as c:
            async def one() -> None:
                async with sem:
                    try:
                        r = await c.get(f"/?q={secrets.token_hex(6)}", headers={"Connection": "close"})
                        counts["ok" if r.status_code < 500 else "errors"] += 1
                    except httpx.HTTPError:
                        counts["errors"] += 1

            tasks = []
            start = time.time()
            while time.time() - start < seconds and not stop.is_set():
                tasks.append(asyncio.create_task(one()))
                counts["sent"] += 1
                await asyncio.sleep(1 / rate)
            await asyncio.gather(*tasks)

    asyncio.run(main())
    return {**counts, "seconds": seconds, "targetRate": rate}


SCENARIOS: dict[str, Scenario] = {s.name: s for s in [
    Scenario("normal_web", "BENIGN", "browsing the VM's web server", normal_web),
    Scenario("normal_ssh", "BENIGN", "legitimate SSH sessions", normal_ssh),
    Scenario("portscan", "PortScan", "TCP connect scan", portscan),
    Scenario("ssh_bruteforce", "BruteForce", "failed SSH logins", ssh_bruteforce),
    Scenario("http_flood", "DoS", "HTTP request flood", http_flood),
]}
DEFAULT_PLAN = ["normal_web", "normal_ssh", "portscan", "normal_web", "ssh_bruteforce", "normal_web", "http_flood", "normal_web"]
