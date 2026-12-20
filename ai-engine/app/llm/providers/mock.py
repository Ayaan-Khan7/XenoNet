"""Mock provider: a deterministic, rule-based report writer. NOT an AI model.

It turns the evidence into sentences with fixed templates and fixed rules, and only
uses values that are present in the evidence it cites. It exists so the whole
investigation workflow (evidence, grounding, diagnostics, follow-up questions) can
be built and tested without an API key, and it is labelled as a mock everywhere.

Evidence contract (built by backend/src/services/investigations.js):
  incident     ref, title, status, severity, severityReasons[], detectionCount, firstSeen, lastSeen,
               primaryIp, targets[], targetCount, labels[] ("PortScan 200")
  detections   label, count, flowDetections, hostDetections, meanConfidencePct, topSignals[], ports, portCount
  host         ip, role (source|target), inInventory, hostname, label, mac, macRandomized, isThisPc, isGateway, status
  traffic      ip, flowsOut, flowsIn, distinctDestinations, distinctDstPorts, topDestinations[], topDstPorts[],
               rejected, noResponse, established, failedPct, retained
  host_windows ip, windows, peakUniqueDstPorts, peakFailedConnOut, peakFlowsOut, peakFlowsIn
  diagnostic   test, target, status, observed
  model        flowClassifier, flowLabTested, flowLabRecallPct, hostBaseline, baselineSource, minConfidencePct
  data_source  source, note
"""
import re

from app.llm.schema import (
    DiagnosticProposal, EvidenceItem, Hypothesis, NextStep, Report, Statement,
)

NAME = "mock"
DESCRIPTION = "Mock provider: fixed rules applied to the evidence, not an AI model"
LOGIN_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 3389: "RDP", 5900: "VNC"}


class _Ev:
    def __init__(self, evidence: list[EvidenceItem]) -> None:
        self.all = evidence

    def first(self, kind: str, **match) -> EvidenceItem | None:
        return next((e for e in self.all if e.kind == kind and all(e.facts.get(k) == v for k, v in match.items())), None)

    def every(self, kind: str) -> list[EvidenceItem]:
        return [e for e in self.all if e.kind == kind]


def _num(v, default=0):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else default


def _ports_from(top: list) -> list[int]:
    out = []
    for entry in top or []:
        m = re.match(r"\s*(\d+)", str(entry))
        if m:
            out.append(int(m.group(1)))
    return out


def investigate(evidence: list[EvidenceItem]) -> Report:
    ev = _Ev(evidence)
    inc = ev.first("incident")
    model = ev.first("model")
    data = ev.first("data_source")
    source = data.facts.get("source") if data else None
    simulated = source == "simulation"
    findings, hypotheses, steps, limits = [], [], [], []

    summary = None
    primary = None
    targets: list[str] = []
    labels: list[str] = []
    if inc:
        f = inc.facts
        primary = f.get("primaryIp")
        targets = [str(t) for t in f.get("targets") or []]
        labels = [str(lbl).split(" ")[0] for lbl in f.get("labels") or []]
        summary = Statement(
            text=f"{f.get('ref')} ({f.get('severity')}, {str(f.get('status')).replace('_', ' ')}): {f.get('title')}. "
                 f"{f.get('detectionCount')} detection(s) between {f.get('firstSeen')} and {f.get('lastSeen')}.",
            evidence=[inc.id],
        )
        if f.get("severityReasons"):
            findings.append(Statement(text="Severity rules applied: " + "; ".join(map(str, f["severityReasons"])) + ".", evidence=[inc.id]))

    for d in ev.every("detections"):
        f = d.facts
        parts = [f"{f.get('count')} {f.get('label')} detection(s)"]
        if f.get("aboutTargets"):
            parts.append(f"{f.get('aboutSource')} about the source and {f.get('aboutTargets')} about targets")
        if f.get("meanConfidencePct") is not None:
            parts.append(f"average model confidence {f.get('meanConfidencePct')}%")
        if f.get("topSignals"):
            who = " of the source" if f.get("aboutTargets") and f.get("aboutSource") else ""
            parts.append(f"strongest signals{who}: " + "; ".join(map(str, f["topSignals"][:3])))
        if f.get("ports"):
            parts.append(f"destination ports {f.get('ports')}")
        findings.append(Statement(text=", ".join(parts) + ".", evidence=[d.id]))

    traffic = ev.first("traffic", ip=primary) if primary else None
    if traffic:
        f = traffic.facts
        findings.append(Statement(
            text=f"{f.get('ip')} sent {f.get('flowsOut')} flow(s) to {f.get('distinctDestinations')} destination host(s) "
                 f"on {f.get('distinctDstPorts')} destination port(s) and received {f.get('flowsIn')} flow(s). "
                 f"{f.get('failedPct')}% of its outgoing TCP attempts failed "
                 f"(rejected {f.get('rejected')}, no response {f.get('noResponse')}, established {f.get('established')}).",
            evidence=[traffic.id],
        ))
        if f.get("topDestinations"):
            findings.append(Statement(text=f"Most-contacted hosts: {', '.join(map(str, f['topDestinations'][:5]))}.", evidence=[traffic.id]))
        if f.get("retained") is False:
            limits.append("Some flow records for this period have expired (flows are kept for a week), so traffic figures may be incomplete.")
    windows = ev.first("host_windows", ip=primary) if primary else None
    if windows:
        f = windows.facts
        findings.append(Statement(
            text=f"Across {f.get('windows')} one-minute window(s), {f.get('ip')} peaked at {f.get('peakUniqueDstPorts')} distinct "
                 f"destination ports, {f.get('peakFailedConnOut')} failed outgoing connections and {f.get('peakFlowsOut')} outgoing flows.",
            evidence=[windows.id],
        ))

    for h in ev.every("host"):
        f = h.facts
        if not f.get("inInventory"):
            findings.append(Statement(text=f"{f.get('ip')} ({f.get('role')}) is not in the device inventory.", evidence=[h.id]))
            continue
        bits = [b for b in [
            f.get("label") and f"named '{f.get('label')}'", f.get("hostname") and f"hostname {f.get('hostname')}",
            f.get("mac") and f"MAC {f.get('mac')}" + (" (randomized)" if f.get("macRandomized") else ""),
            f.get("isThisPc") and "this PC (where the agent runs)", f.get("isGateway") and "the default gateway",
            f.get("status") and f"currently {f.get('status')}",
        ] if b]
        findings.append(Statement(text=f"{f.get('ip')} ({f.get('role')}): " + (", ".join(bits) or "in the inventory, no further details") + ".", evidence=[h.id]))

    for dg in ev.every("diagnostic"):
        f = dg.facts
        findings.append(Statement(text=f"{f.get('test')} test of {f.get('target')}: {f.get('status')}. {f.get('observed') or ''}".strip(), evidence=[dg.id]))

    # ── hypotheses (rules) ──
    cite = [e.id for e in (inc, traffic, windows) if e]
    tf = traffic.facts if traffic else {}
    wf = windows.facts if windows else {}
    many_ports = _num(tf.get("distinctDstPorts")) >= 50 or _num(wf.get("peakUniqueDstPorts")) >= 50
    mostly_failed = _num(tf.get("failedPct")) >= 50 or _num(wf.get("peakFailedConnOut")) >= 50
    target_text = targets[0] if len(targets) == 1 else "other hosts"
    if primary and ("PortScan" in labels or (many_ports and mostly_failed)):
        hypotheses.append(Hypothesis(
            text=f"{primary} was probing many ports on {target_text}, consistent with a port scan (service discovery).",
            likelihood="high" if "PortScan" in labels and many_ports else "medium",
            evidence=cite,
            against=[f"An authorized vulnerability scanner or monitoring tool on {primary} would look the same: confirm with its owner."],
        ))
    login_ports = [p for p in _ports_from(tf.get("topDstPorts")) if p in LOGIN_PORTS]
    if primary and ("BruteForce" in labels or (login_ports and mostly_failed)):
        svc = ", ".join(LOGIN_PORTS[p] for p in login_ports) or "a login service"
        hypotheses.append(Hypothesis(
            text=f"{primary} made repeated connection attempts to {svc}, consistent with password guessing (brute force).",
            likelihood="high" if "BruteForce" in labels else "medium",
            evidence=cite,
            against=["A misconfigured client retrying with a wrong saved password produces a similar pattern."],
        ))
    if primary and ({"DoS", "DDoS"} & set(labels)):
        hypotheses.append(Hypothesis(
            text=f"Traffic from {primary} matches a denial-of-service pattern against {target_text}.",
            likelihood="medium", evidence=cite,
            against=["A load test or a legitimate traffic spike (backups, updates) can look similar."],
        ))
    if primary and labels and set(labels) <= {"Anomaly"} and not hypotheses:
        hypotheses.append(Hypothesis(
            text=f"{primary} behaved unusually compared with this network's baseline, but the pattern does not match a known attack type.",
            likelihood="low", evidence=cite,
            against=["The baseline period may not have included this kind of normal activity (e.g. updates or backups)."],
        ))
    this_pc = next((h for h in ev.every("host") if h.facts.get("isThisPc") and h.facts.get("role") == "source"), None)
    if this_pc:
        hypotheses.append(Hypothesis(
            text=f"The activity comes from this PC ({this_pc.facts.get('ip')}): it may be caused by a tool or program running here.",
            likelihood="medium", evidence=[this_pc.id],
            against=["Malware on this PC would also appear this way; check running programs."],
        ))

    # ── next steps ──
    src_host = ev.first("host", role="source")
    if primary and src_host:
        steps.append(NextStep(kind="review", evidence=[src_host.id],
                              text=f"Identify the owner of {primary} (inventory entry, MAC address, hostname) and ask whether the activity was expected."))
    if simulated:
        limits.append("This incident was built from simulated traffic; the hosts do not exist, so no diagnostics are proposed.")
    elif source == "replay":
        limits.append("This incident comes from a replayed recording; its hosts may not exist on this network, so no diagnostics are proposed.")
    elif primary and source == "live":
        steps.append(NextStep(kind="diagnostic", evidence=[e for e in [src_host.id if src_host else None, inc.id if inc else None] if e],
                              text=f"Ping {primary} to see whether it answers right now.",
                              diagnostic=DiagnosticProposal(test="ping", target=primary)))
        if traffic and len(targets) >= 1:
            for port in _ports_from(tf.get("topDstPorts"))[:2]:
                steps.append(NextStep(kind="diagnostic", evidence=[traffic.id],
                                      text=f"Check whether {targets[0]} accepts connections on port {port} (what the source was trying to reach).",
                                      diagnostic=DiagnosticProposal(test="tcp", target=targets[0], options={"port": port})))
    if inc and inc.facts.get("severity") in ("high", "critical") and primary and source == "live":
        steps.append(NextStep(kind="containment", evidence=[inc.id],
                              text=f"If the activity from {primary} is confirmed unwanted, contain it: isolating it is a manual action for now "
                                   "(approved, time-limited lab restrictions arrive with the Automation module)."))
    if inc and inc.facts.get("status") == "open":
        steps.append(NextStep(kind="review", evidence=[inc.id], text="Set the incident to 'investigating' and assign it, so others know it is being handled."))

    # ── limitations ──
    if model:
        f = model.facts
        if f.get("flowClassifier") != "trained":
            limits.append("The flow classifier is not trained, so attack types are not classified; detections come from the host baseline only.")
        elif not f.get("flowLabTested"):
            limits.append("The flow classifier has not been evaluated on traffic from this network yet (lab evaluation), so its labels are unverified here.")
        if f.get("hostBaseline") != "trained":
            limits.append("The host baseline is not trained, so unusual-behaviour detection is off.")
    if source == "live":
        limits.append("On a switched or Wi-Fi network this PC only sees its own traffic and broadcasts, so activity between other devices is invisible.")
    limits.append(DESCRIPTION + "; every statement cites evidence and passed the grounding check.")
    return Report(summary=summary, findings=findings, hypotheses=hypotheses, nextSteps=steps, limitations=limits)


# ── follow-up questions: keyword intents, answered only from evidence ──
INTENTS = [
    ("test", re.compile(r"ping|reach|\btest|diagnos|online|\bup\b|\bdown\b|\bopen\b", re.I)),
    ("ports", re.compile(r"\bports?\b|services?", re.I)),
    ("host", re.compile(r"\bwho\b|which (device|host|machine)|owner|device|hostname|mac\b", re.I)),
    ("severity", re.compile(r"severity|why .*(high|critical|medium|low)|serious|priority", re.I)),
    ("false_positive", re.compile(r"false positive|legit|benign|normal|expected|harmless", re.I)),
    ("next", re.compile(r"what (should|do|can)|next|recommend|action|fix|block|contain", re.I)),
    ("model", re.compile(r"model|accura|confiden|trust|reliab", re.I)),
]


def ask(evidence: list[EvidenceItem], question: str) -> Statement:
    ev = _Ev(evidence)
    intent = next((name for name, rx in INTENTS if rx.search(question)), None)
    inc = ev.first("incident")
    primary = inc.facts.get("primaryIp") if inc else None
    traffic = ev.first("traffic", ip=primary) if primary else None
    det = ev.every("detections")
    diags = ev.every("diagnostic")

    if intent == "test":
        if not diags:
            data = ev.first("data_source")
            live = bool(data and data.facts.get("source") == "live")
            hint = ("Run one of the proposed checks, then run the investigation again." if live
                    else "Diagnostics are only run for live incidents, so none will be available here.")
            return Statement(text="No diagnostic has been run for this investigation, so there are no test results to report. " + hint,
                             evidence=[e.id for e in (inc, data) if e] or [evidence[0].id])
        return Statement(text=" ".join(f"{d.facts.get('test')} test of {d.facts.get('target')}: {d.facts.get('status')}. {d.facts.get('observed') or ''}".strip()
                                       for d in diags), evidence=[d.id for d in diags])
    if intent == "ports":
        withports = [d for d in det if d.facts.get("ports")]
        if traffic and traffic.facts.get("topDstPorts"):
            return Statement(text=f"Most-used destination ports from {primary}: {', '.join(map(str, traffic.facts['topDstPorts']))}.", evidence=[traffic.id])
        if withports:
            return Statement(text="; ".join(f"{d.facts.get('label')}: ports {d.facts.get('ports')}" for d in withports) + ".", evidence=[d.id for d in withports])
    if intent == "host":
        hosts = ev.every("host")
        if hosts:
            return Statement(text=" ".join(
                f"{h.facts.get('ip')} ({h.facts.get('role')}): " + (
                    ", ".join(str(x) for x in [h.facts.get("label"), h.facts.get("hostname"), h.facts.get("mac") and f"MAC {h.facts.get('mac')}"] if x)
                    or ("in the inventory" if h.facts.get("inInventory") else "not in the device inventory")) + "."
                for h in hosts), evidence=[h.id for h in hosts])
    if intent == "severity" and inc and inc.facts.get("severityReasons"):
        return Statement(text=f"{inc.facts.get('ref')} is {inc.facts.get('severity')} because: " + "; ".join(map(str, inc.facts["severityReasons"])) + ".", evidence=[inc.id])
    if intent in ("false_positive", "next", "model"):
        rep = investigate(evidence)
        if intent == "false_positive" and rep.hypotheses:
            h = rep.hypotheses[0]
            return Statement(text=f"Possibly. Leading explanation: {h.text} What would argue against it: {' '.join(h.against) or 'nothing recorded'}", evidence=h.evidence)
        if intent == "next" and rep.nextSteps:
            return Statement(text="Suggested next steps: " + " ".join(s.text for s in rep.nextSteps[:4]),
                             evidence=sorted({e for s in rep.nextSteps[:4] for e in s.evidence}))
        model = ev.first("model")
        if intent == "model" and model:
            f = model.facts
            text = f"Flow classifier: {f.get('flowClassifier')}"
            if f.get("flowClassifier") == "trained":
                text += ", lab-tested on this network" if f.get("flowLabTested") else ", not yet tested on traffic from this network"
                if f.get("flowLabRecallPct") is not None:
                    text += f" (lab attack recall {f.get('flowLabRecallPct')}%)"
            text += f". Host baseline: {f.get('hostBaseline')}"
            if f.get("baselineSource"):
                text += f", trained on {f.get('baselineSource')} data"
            return Statement(text=text + ". Detections are model outputs for review, not confirmed attacks.", evidence=[model.id])
    topics = "ports, the hosts involved, why the severity is what it is, test results, whether it could be a false positive, next steps, or model reliability"
    return Statement(text=f"I can only answer from the collected evidence. Try asking about {topics}.", evidence=[inc.id] if inc else [evidence[0].id])
