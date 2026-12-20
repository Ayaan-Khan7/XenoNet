"""Time-limited lab containment: block ONE lab address in Windows Firewall (Milestone 9).

Safety rules, enforced here (the backend checks them too):
  * Only addresses that pass the lab guard: inside XENONET_LAB_CIDRS (≤ /24), on a
    network attached to this PC, not this PC, not the network/broadcast address.
  * Never the default gateway.
  * Every block has an expiry of at most MAX_BLOCK_MINUTES. The agent removes expired
    rules itself (a background thread), so blocks end even if the backend is down.
  * Rules are named "XenoNet-<actionId>" and only rules with that prefix are ever
    touched. Rules found in Windows Firewall but not in the state file are removed
    on start-up (fail safe: an unknown block is lifted, never kept).
  * netsh is called with a fixed argument list (no shell), and only for these rules.
  * Changing Windows Firewall needs administrator rights; without them the request
    fails with a clear error. Nothing is faked.
"""
import ipaddress
import json
import logging
import re
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from xenonet_agent import system_info
from xenonet_agent.lab.guard import LabTargetRejected, check_lab_target
from xenonet_agent.netinfo import default_gateway

log = logging.getLogger(__name__)

MAX_BLOCK_MINUTES = 24 * 60
RULE_PREFIX = "XenoNet-"
ACTION_ID = re.compile(r"^[a-f0-9]{24}$")  # a MongoDB ObjectId from the backend


class ContainmentError(Exception):
    """Request refused or failed; the message is safe to show to the user."""


class NotElevated(ContainmentError):
    pass


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class NetshFirewall:
    """The only code that changes Windows Firewall. Fixed arguments, no shell."""

    def __init__(self, runner=subprocess.run) -> None:
        self._run = runner

    def _netsh(self, *args: str) -> subprocess.CompletedProcess:
        return self._run(["netsh", "advfirewall", "firewall", *args], capture_output=True, text=True, timeout=20, shell=False)

    def add(self, name: str, ip: str) -> None:
        for direction in ("in", "out"):
            r = self._netsh("add", "rule", f"name={name}", f"dir={direction}", "action=block", f"remoteip={ip}",
                            "enable=yes", "profile=any", f"description=XenoNet lab containment of {ip} (time-limited)")
            if r.returncode != 0:
                self.delete(name)  # don't leave half a block behind
                raise ContainmentError(f"Windows Firewall refused the rule: {(r.stdout or r.stderr).strip()[:300]}")

    def delete(self, name: str) -> bool:
        r = self._netsh("delete", "rule", f"name={name}")
        return r.returncode == 0

    def exists(self, name: str) -> bool:
        return self._netsh("show", "rule", f"name={name}").returncode == 0

    def list_names(self) -> list[str]:
        """Names of XenoNet rules currently in Windows Firewall."""
        r = self._run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                       f"Get-NetFirewallRule -DisplayName '{RULE_PREFIX}*' -ErrorAction SilentlyContinue | "
                       "Select-Object -ExpandProperty DisplayName"],
                      capture_output=True, text=True, timeout=30, shell=False)
        return sorted({line.strip() for line in r.stdout.splitlines() if line.strip().startswith(RULE_PREFIX)})


class Containment:
    def __init__(self, lab_networks: list, state_path: Path, firewall=None, *, is_admin=None,
                 attached=None, gateway=None) -> None:
        self.lab_networks = lab_networks
        self.state_path = state_path
        self.fw = firewall or NetshFirewall()
        self._is_admin = is_admin or system_info.is_admin
        self._attached = attached          # tests pass interfaces; None = this machine's
        self._gateway = gateway or default_gateway
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # ── state file: {actionId: {ip, expiresAt, appliedAt}} ──
    def _load(self) -> dict:
        try:
            return json.loads(self.state_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        except (OSError, ValueError) as exc:
            log.error("containment state unreadable (%s); treating as empty", exc)
            return {}

    def _save(self, state: dict) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
        tmp.replace(self.state_path)

    def ready(self) -> tuple[bool, str | None]:
        if not self._is_admin():
            return False, "the agent is not running as Administrator, so it cannot change Windows Firewall"
        return True, None

    def check_target(self, ip: str) -> dict:
        try:
            info = check_lab_target(ip, self.lab_networks, self._attached)
        except LabTargetRejected as exc:
            raise ContainmentError(str(exc)) from exc
        gw = self._gateway()
        if gw and ipaddress.ip_address(info["target"]) == ipaddress.ip_address(gw):
            raise ContainmentError(f"{ip} is the default gateway; it is never blocked")
        return info

    def block(self, action_id: str, ip: str, minutes: int) -> dict:
        if not ACTION_ID.match(action_id or ""):
            raise ContainmentError("invalid action id")
        if not isinstance(minutes, int) or not 1 <= minutes <= MAX_BLOCK_MINUTES:
            raise ContainmentError(f"duration must be 1–{MAX_BLOCK_MINUTES} minutes")
        info = self.check_target(ip)
        ok, why = self.ready()
        if not ok:
            raise NotElevated(why)
        name = RULE_PREFIX + action_id
        with self._lock:
            state = self._load()
            if action_id in state:
                raise ContainmentError("this action is already applied")
            self.fw.add(name, info["target"])
            if not self.fw.exists(name):
                self.fw.delete(name)
                raise ContainmentError("the firewall rule could not be verified after adding it")
            now = _utcnow()
            entry = {"ip": info["target"], "appliedAt": now.isoformat(), "expiresAt": (now + timedelta(minutes=minutes)).isoformat()}
            state[action_id] = entry
            self._save(state)
        log.warning("CONTAINMENT: blocked %s until %s (rule %s)", info["target"], entry["expiresAt"], name)
        return {"actionId": action_id, "rule": name, **entry}

    def unblock(self, action_id: str, reason: str) -> dict:
        if not ACTION_ID.match(action_id or ""):
            raise ContainmentError("invalid action id")
        name = RULE_PREFIX + action_id
        with self._lock:
            state = self._load()
            entry = state.get(action_id)
            existed = self.fw.exists(name)
            if existed:
                if not self._is_admin():
                    raise NotElevated("the agent is not running as Administrator, so it cannot remove the rule")
                self.fw.delete(name)
                if self.fw.exists(name):
                    raise ContainmentError("the firewall rule is still present after deleting it")
            state.pop(action_id, None)
            self._save(state)
        log.warning("CONTAINMENT: removed rule %s (%s)", name, reason)
        return {"actionId": action_id, "removed": existed, "ip": entry["ip"] if entry else None, "reason": reason}

    def active(self) -> list[dict]:
        return [{"actionId": k, **v} for k, v in sorted(self._load().items())]

    def expire_due(self) -> list[str]:
        """Remove blocks whose expiry has passed. Returns the action ids removed."""
        now = _utcnow()
        removed = []
        for action_id, entry in list(self._load().items()):
            if datetime.fromisoformat(entry["expiresAt"]) <= now:
                try:
                    self.unblock(action_id, "expired")
                    removed.append(action_id)
                except ContainmentError as exc:
                    log.error("could not remove expired block %s: %s", action_id, exc)
        return removed

    def reconcile(self) -> dict:
        """On start-up: lift expired blocks and remove XenoNet rules the state file doesn't know."""
        if not self._is_admin():
            return {"skipped": "not running as Administrator"}
        expired = self.expire_due()
        known = {RULE_PREFIX + k for k in self._load()}
        orphans = [n for n in self.fw.list_names() if n not in known]
        for name in orphans:
            self.fw.delete(name)
            log.warning("CONTAINMENT: removed unknown rule %s", name)
        return {"expired": expired, "orphansRemoved": orphans}

    def start(self, interval: float = 15.0) -> None:
        try:
            log.info("containment reconcile: %s", self.reconcile())
        except Exception as exc:  # never stop the agent because of this
            log.error("containment reconcile failed: %s", exc)

        def loop():
            while not self._stop.wait(interval):
                try:
                    self.expire_due()
                except Exception as exc:
                    log.error("containment expiry check failed: %s", exc)

        self._thread = threading.Thread(target=loop, name="containment-expiry", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
