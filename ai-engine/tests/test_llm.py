"""Milestone 8: evidence-grounded investigation (mock provider + grounding check)."""
import pytest
from fastapi.testclient import TestClient

from app.core.config import settings
from app.llm import grounding
from app.llm.providers import mock
from app.llm.schema import EvidenceItem, Hypothesis, NextStep, Report, Statement
from app.main import app
from conftest import TOKEN

client = TestClient(app)


def evidence(source="live", diagnostic=False):
    items = [
        {"id": "E1", "kind": "incident", "title": "Incident INC-0007", "source": source, "facts": {
            "ref": "INC-0007", "title": "Port scan from 192.168.56.20 against 192.168.56.101", "status": "open",
            "severity": "high", "severityReasons": ["Highest detection severity: medium", "+1 level: 212 detections (≥ 100)"],
            "detectionCount": 212, "firstSeen": "2026-12-19T10:00:00Z", "lastSeen": "2026-12-19T10:03:00Z",
            "primaryIp": "192.168.56.20", "targets": ["192.168.56.101"], "targetCount": 1, "labels": ["PortScan 212"]}},
        {"id": "E2", "kind": "detections", "title": "PortScan detections", "facts": {
            "label": "PortScan", "count": 212, "flowDetections": 212, "hostDetections": 0, "meanConfidencePct": 93,
            "topSignals": ["syn flag count 1 (typical 0)", "flow duration 41 (typical 120000)"], "ports": "1–212", "portCount": 212}},
        {"id": "E3", "kind": "traffic", "title": "Traffic from 192.168.56.20", "facts": {
            "ip": "192.168.56.20", "flowsOut": 230, "flowsIn": 4, "distinctDestinations": 1, "distinctDstPorts": 214,
            "topDestinations": ["192.168.56.101 (230 flows)"], "topDstPorts": ["22 (9 flows)", "80 (3 flows)", "1 (1 flows)"],
            "rejected": 205, "noResponse": 3, "established": 12, "failedPct": 90, "retained": True}},
        {"id": "E4", "kind": "host", "title": "Source host", "facts": {
            "ip": "192.168.56.20", "role": "source", "inInventory": True, "hostname": "kali-lab", "mac": "08:00:27:aa:bb:cc",
            "macRandomized": False, "isThisPc": False, "isGateway": False, "status": "online"}},
        {"id": "E5", "kind": "host", "title": "Target host", "facts": {"ip": "192.168.56.101", "role": "target", "inInventory": False}},
        {"id": "E6", "kind": "model", "title": "Models", "facts": {
            "flowClassifier": "trained", "flowLabTested": False, "hostBaseline": "trained", "baselineSource": "live", "minConfidencePct": 70}},
        {"id": "E7", "kind": "data_source", "title": "Data source", "facts": {"source": source, "note": ""}},
    ]
    if diagnostic:
        items.append({"id": "E8", "kind": "diagnostic", "title": "tcp 192.168.56.101", "facts": {
            "test": "tcp", "target": "192.168.56.101", "status": "pass", "observed": "port 22 is open (connect 1.8 ms)"}})
    return items


def post(path, body):
    return client.post(path, headers=TOKEN, json=body)


def test_mock_report_is_fully_grounded_and_labelled():
    r = post("/llm/investigate", {"evidence": evidence()})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["isMock"] is True and body["provider"] == "mock"
    assert body["validation"] == {"passed": True, "removed": 0, "issues": []}, body["validation"]
    rep = body["report"]
    assert rep["summary"]["text"].startswith("INC-0007 (high, open)")
    assert any("90% of its outgoing TCP attempts failed" in f["text"] for f in rep["findings"])
    scan = rep["hypotheses"][0]
    assert scan["likelihood"] == "high" and "port scan" in scan["text"] and scan["against"]
    assert any("password guessing" in h["text"] for h in rep["hypotheses"]), "port 22 + failures -> brute force hypothesis"
    tests = [s["diagnostic"] for s in rep["nextSteps"] if s["kind"] == "diagnostic"]
    assert {"test": "ping", "target": "192.168.56.20", "options": {}} in tests
    assert {"test": "tcp", "target": "192.168.56.101", "options": {"port": 22}} in tests
    assert any("not an AI model" in lim for lim in rep["limitations"])
    assert any("not been evaluated on traffic from this network" in lim for lim in rep["limitations"])


@pytest.mark.parametrize("source, why", [("simulation", "simulated traffic"), ("replay", "replayed recording")])
def test_only_live_incidents_get_diagnostics(source, why):
    rep = post("/llm/investigate", {"evidence": evidence(source=source)}).json()["report"]
    assert not [s for s in rep["nextSteps"] if s["kind"] in ("diagnostic", "containment")]
    assert any(why in lim for lim in rep["limitations"])


def test_grounding_removes_invented_content():
    ev = [EvidenceItem(**e) for e in evidence()]
    bad = Report(
        summary=Statement(text="INC-0007 shows 5000 detections.", evidence=["E1"]),            # invented number
        findings=[
            Statement(text="192.168.56.20 sent 230 flows.", evidence=["E3"]),                     # OK
            Statement(text="10.9.9.9 was also involved.", evidence=["E1"]),                       # unknown IP
            Statement(text="The scan came from a botnet.", evidence=[]),                         # no citation
            Statement(text="Ports were probed.", evidence=["E99"]),                               # missing evidence
            Statement(text="192.168.56.101 is reachable.", evidence=["E5"]),                       # test claim w/o diagnostic
            Statement(text="There were 230 flows and 205 rejections.", evidence=["E1"]),          # numbers from the WRONG item
        ],
        hypotheses=[Hypothesis(text="Port scan.", likelihood="high", evidence=["E2"], against=["Could be 3 scanners."])],
        nextSteps=[
            NextStep(text="Ping 192.168.56.20 and confirm it is reachable.", kind="diagnostic", evidence=["E4"],
                     diagnostic={"test": "ping", "target": "192.168.56.20"}),                     # proposing is fine
            NextStep(text="Ping the server.", kind="diagnostic", evidence=["E4"],
                     diagnostic={"test": "ping", "target": "evil.example.com"}),                  # target not in evidence
        ],
        limitations=["Accuracy is 99.9%."],                                                       # invented number
    )
    rep, v = grounding.ground(bad, ev)
    assert rep.summary is None
    assert [f.text for f in rep.findings] == ["192.168.56.20 sent 230 flows."]
    assert rep.hypotheses[0].against == []
    assert [s.diagnostic.target for s in rep.nextSteps] == ["192.168.56.20"]
    assert rep.limitations == []
    reasons = " | ".join(i["reason"] for i in v["issues"])
    for expected in ["number(s) 5000", "10.9.9.9", "cites no evidence", "does not exist: E99",
                     "test result without citing a diagnostic", "number(s) 205, 230", "evil.example.com", "99.9"]:
        assert expected in reasons, expected
    assert v["passed"] is False and v["removed"] == 9


def test_test_results_are_allowed_when_a_diagnostic_is_cited():
    ev = [EvidenceItem(**e) for e in evidence(diagnostic=True)]
    st = Statement(text="The tcp check shows port 22 is open on 192.168.56.101.", evidence=["E8"])
    assert grounding.check_statement(st, grounding.EvidenceIndex(ev)) is None
    rep = post("/llm/investigate", {"evidence": evidence(diagnostic=True)}).json()
    assert rep["validation"]["passed"]
    assert any(f["evidence"] == ["E8"] and "tcp test of 192.168.56.101: pass" in f["text"] for f in rep["report"]["findings"])


@pytest.mark.parametrize("question, expect, cites", [
    ("Did the ping work? Is it reachable?", "Run one of the proposed checks", "E1"),
    ("Which ports were targeted?", "22 (9 flows)", "E3"),
    ("Who owns the source device?", "kali-lab", "E4"),
    ("Why is the severity high?", "212 detections", "E1"),
    ("Could this be a false positive?", "What would argue against it", "E1"),
    ("What should I do next?", "Suggested next steps", "E4"),
    ("How reliable is the model?", "not yet tested on traffic from this network", "E6"),
    ("Tell me a joke", "I can only answer from the collected evidence", "E1"),
])
def test_follow_up_questions_answer_from_evidence(question, expect, cites):
    r = post("/llm/ask", {"evidence": evidence(), "question": question}).json()
    assert r["validation"]["passed"], r
    assert expect in r["answer"]["text"]
    assert cites in r["answer"]["evidence"]


def test_ask_about_tests_on_simulated_incident():
    r = post("/llm/ask", {"evidence": evidence(source="simulation"), "question": "did the ping work?"}).json()
    assert r["validation"]["passed"] and "only run for live incidents" in r["answer"]["text"]


def test_ask_uses_diagnostic_results_when_present():
    r = post("/llm/ask", {"evidence": evidence(diagnostic=True), "question": "is port 22 open?"}).json()
    assert r["answer"]["evidence"] == ["E8"] and "pass" in r["answer"]["text"]


def test_ungrounded_answer_is_replaced(monkeypatch):
    monkeypatch.setattr(mock, "ask", lambda ev, q: Statement(text="The attacker used 42 machines.", evidence=["E1"]))
    r = post("/llm/ask", {"evidence": evidence(), "question": "how many?"}).json()
    assert r["validation"]["passed"] is False
    assert "none is shown" in r["answer"]["text"] and "42" not in r["answer"]["text"]


def test_unimplemented_provider_is_reported_not_faked(monkeypatch):
    monkeypatch.setattr(settings, "llm_provider", "anthropic")
    st = client.get("/llm/status", headers=TOKEN).json()
    assert st["implemented"] is False and "not implemented" in st["description"]
    r = post("/llm/investigate", {"evidence": evidence()})
    assert r.status_code == 503 and "XENONET_LLM_PROVIDER=mock" in r.json()["detail"]


def test_llm_endpoints_require_token_and_validate_input():
    assert client.get("/llm/status").status_code in (401, 403)
    assert post("/llm/investigate", {"evidence": []}).status_code == 422
    too_many = {"id": "E1", "kind": "incident", "title": "x", "facts": {f"k{i}": i for i in range(60)}}
    assert post("/llm/investigate", {"evidence": [too_many]}).status_code == 422
