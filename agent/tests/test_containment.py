"""Milestone 9: lab containment. A fake firewall stands in for netsh, so these tests
never touch the real Windows Firewall."""
import ipaddress
import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from xenonet_agent.api.control_api import create_app
from xenonet_agent.config import settings
from xenonet_agent.containment.firewall import Containment, ContainmentError, NetshFirewall, NotElevated

LAB = [ipaddress.ip_network("192.168.56.0/24")]
ATTACHED = [{"iface": "VirtualBox Host-Only", "ip": "192.168.56.1", "network": ipaddress.ip_network("192.168.56.0/24")}]
AID = "6b26a635bf1c5630f7bd040e"
AID2 = "6b26a635bf1c5630f7bd040f"


class FakeFirewall:
    def __init__(self, fail_add=False):
        self.rules = {}
        self.fail_add = fail_add
        self.calls = []

    def add(self, name, ip):
        self.calls.append(("add", name, ip))
        if self.fail_add:
            raise ContainmentError("Windows Firewall refused the rule: test")
        self.rules[name] = ip

    def delete(self, name):
        self.calls.append(("delete", name))
        return self.rules.pop(name, None) is not None

    def exists(self, name):
        return name in self.rules

    def list_names(self):
        return sorted(self.rules)


@pytest.fixture
def make(tmp_path):
    def _make(admin=True, fw=None, gateway="192.168.56.254"):
        fw = fw or FakeFirewall()
        c = Containment(LAB, tmp_path / "state.json", fw, is_admin=lambda: admin, attached=ATTACHED, gateway=lambda: gateway)
        return c, fw
    return _make


def test_block_and_unblock(make):
    c, fw = make()
    r = c.block(AID, "192.168.56.101", 30)
    assert r["rule"] == f"XenoNet-{AID}" and fw.rules == {f"XenoNet-{AID}": "192.168.56.101"}
    exp = datetime.fromisoformat(r["expiresAt"]) - datetime.fromisoformat(r["appliedAt"])
    assert exp == timedelta(minutes=30)
    assert [b["actionId"] for b in c.active()] == [AID]
    with pytest.raises(ContainmentError, match="already applied"):
        c.block(AID, "192.168.56.101", 30)
    u = c.unblock(AID, "rolled_back")
    assert u["removed"] is True and u["ip"] == "192.168.56.101"
    assert fw.rules == {} and c.active() == []


@pytest.mark.parametrize("ip, why", [
    ("8.8.8.8", "not inside XENONET_LAB_CIDRS"),
    ("198.18.22.1", "not inside XENONET_LAB_CIDRS"),   # the shared campus gateway
    ("192.168.56.1", "this machine"),
    ("192.168.56.255", "broadcast"),
    ("192.168.56.254", "default gateway"),
    ("evil.example.com", "not an IP address"),
    ("127.0.0.1", "not a usable host address"),
])
def test_refuses_anything_but_a_lab_host(make, ip, why):
    c, fw = make()
    with pytest.raises(ContainmentError, match=why):
        c.block(AID, ip, 30)
    assert fw.calls == [], "nothing reached the firewall"


def test_refuses_bad_ids_durations_and_unelevated(make):
    c, fw = make(admin=False)
    with pytest.raises(ContainmentError, match="invalid action id"):
        c.block("../../x", "192.168.56.101", 30)
    with pytest.raises(ContainmentError, match="duration"):
        c.block(AID, "192.168.56.101", 24 * 60 + 1)
    with pytest.raises(NotElevated, match="Administrator"):
        c.block(AID, "192.168.56.101", 30)
    assert fw.calls == []


def test_failed_rule_leaves_nothing_behind(make):
    c, fw = make(fw=FakeFirewall(fail_add=True))
    with pytest.raises(ContainmentError, match="refused"):
        c.block(AID, "192.168.56.101", 30)
    assert c.active() == []


def test_expiry_and_reconcile_remove_blocks_without_the_backend(make, tmp_path):
    c, fw = make()
    c.block(AID, "192.168.56.101", 30)
    c.block(AID2, "192.168.56.102", 30)
    state = json.loads((tmp_path / "state.json").read_text())
    state[AID]["expiresAt"] = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
    (tmp_path / "state.json").write_text(json.dumps(state))
    assert c.expire_due() == [AID]
    assert list(fw.rules) == [f"XenoNet-{AID2}"]

    fw.rules["XenoNet-ffffffffffffffffffffffff"] = "192.168.56.103"  # a rule the state file doesn't know
    r = c.reconcile()
    assert r["orphansRemoved"] == ["XenoNet-ffffffffffffffffffffffff"]
    assert list(fw.rules) == [f"XenoNet-{AID2}"], "known, unexpired block kept"


def test_netsh_is_called_with_fixed_arguments_and_no_shell():
    calls = []

    class R:
        returncode = 0
        stdout = ""
        stderr = ""

    def runner(args, **kw):
        calls.append((args, kw))
        return R()

    NetshFirewall(runner).add(f"XenoNet-{AID}", "192.168.56.101")
    assert all(kw["shell"] is False for _, kw in calls)
    assert calls[0][0][:6] == ["netsh", "advfirewall", "firewall", "add", "rule", f"name=XenoNet-{AID}"]
    assert {a for args, _ in calls for a in args if a.startswith("dir=")} == {"dir=in", "dir=out"}
    assert all("remoteip=192.168.56.101" in args for args, _ in calls)


def test_control_api(make):
    c, fw = make()
    client = TestClient(create_app(pipeline=None, containment=c))
    h = {"x-xenonet-internal-token": settings.internal_token}
    assert client.post("/containment/block", json={"actionId": AID, "ip": "192.168.56.101", "minutes": 5}).status_code == 401
    assert client.post("/containment/block", headers=h, json={"actionId": AID, "ip": "8.8.8.8", "minutes": 5}).status_code == 400
    assert client.post("/containment/block", headers=h, json={"actionId": AID, "ip": "192.168.56.101", "minutes": 5000}).status_code == 422
    r = client.post("/containment/block", headers=h, json={"actionId": AID, "ip": "192.168.56.101", "minutes": 5})
    assert r.status_code == 200 and r.json()["ip"] == "192.168.56.101"
    assert [b["actionId"] for b in client.get("/containment/blocks", headers=h).json()["blocks"]] == [AID]
    assert client.post("/containment/unblock", headers=h, json={"actionId": AID}).json()["removed"] is True

    c2, _ = make(admin=False)
    client2 = TestClient(create_app(pipeline=None, containment=c2))
    r = client2.post("/containment/block", headers=h, json={"actionId": AID, "ip": "192.168.56.101", "minutes": 5})
    assert r.status_code == 409 and "Administrator" in r.json()["detail"]
    assert client2.get("/health", headers=h).json()["containment"]["available"] is False
