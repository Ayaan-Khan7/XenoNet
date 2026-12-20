"""Grounding check: every statement must be supported by the evidence it cites.

Applied to the output of EVERY provider (mock or a real language model), so the
rules hold no matter what generated the text:

  1. Every statement cites at least one evidence id, and every cited id exists.
  2. Every number and every IP address in a statement appears in the evidence it cites.
     Derived figures (percentages, totals) must therefore be computed by the backend
     and included in the evidence, not by the writer.
  3. A statement that reports a TEST RESULT (ping, traceroute, DNS, reachability,
     an open/closed port...) must cite a diagnostic that was actually run.
     Next steps may PROPOSE tests; they don't claim results, so rule 3 doesn't apply.
  4. A proposed diagnostic may only target an address or hostname found in the evidence.

Statements that fail are removed and reported as issues, so the analyst sees
both the grounded report and what was dropped.
"""
import re

from app.llm.schema import EvidenceItem, Report, Statement

IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
NUMBER = re.compile(r"(?<![\w.])\d[\d,]*(?:\.\d+)?(?![\w])")
TEST_CLAIM = re.compile(  # wording that states a test OUTCOME (proposals like "ping X to see" don't match)
    r"\b(pinged|ping (?:succeeded|failed|worked|replied|timed out)|(?:is|was|are|were) (?:un)?reachable|unreachable|"
    r"packet loss|latency (?:of|was|is)|round[- ]trip time|timed out|responded|replied|resolv(?:es|ed) to|"
    r"dns (?:lookup|answer) (?:returned|failed|succeeded)|port \d+ (?:is|was) (?:open|closed|filtered)|"
    r"(?:is|was|are|were) (?:open|closed|listening))\b",
    re.IGNORECASE,
)


def _norm_number(tok: str) -> str:
    tok = tok.replace(",", "")
    if "." in tok:
        tok = tok.rstrip("0").rstrip(".")
    return tok


def _flatten(value) -> list[str]:
    if isinstance(value, list):
        return [s for v in value for s in _flatten(v)]
    if value is None:
        return []
    if isinstance(value, bool):
        return [str(value).lower()]
    if isinstance(value, float):
        return [repr(value), f"{value:g}", f"{value:.1f}", f"{value:.2f}", str(round(value))]
    return [str(value)]


class EvidenceIndex:
    def __init__(self, evidence: list[EvidenceItem]) -> None:
        self.items = {e.id: e for e in evidence}
        self._numbers: dict[str, set[str]] = {}
        self._ips: dict[str, set[str]] = {}
        self._text: dict[str, str] = {}
        for e in evidence:
            texts = [e.title, e.at or ""] + [t for v in e.facts.values() for t in _flatten(v)]
            joined = " ".join(texts)
            self._text[e.id] = joined.lower()
            self._ips[e.id] = set(IPV4.findall(joined))
            ips_removed = IPV4.sub(" ", joined)
            self._numbers[e.id] = {_norm_number(n) for n in NUMBER.findall(ips_removed)}

    def numbers(self, ids):
        return set().union(*(self._numbers.get(i, set()) for i in ids)) if ids else set()

    def ips(self, ids):
        return set().union(*(self._ips.get(i, set()) for i in ids)) if ids else set()

    def all_ips(self):
        return self.ips(list(self.items))

    def mentions(self, needle: str) -> bool:
        n = needle.lower()
        return any(n in t for t in self._text.values())


def check_statement(st: Statement, idx: EvidenceIndex, *, allow_test_claims: bool = False) -> str | None:
    """Return the reason a statement is NOT grounded, or None if it is."""
    if not st.evidence:
        return "cites no evidence"
    missing = [i for i in st.evidence if i not in idx.items]
    if missing:
        return f"cites evidence that does not exist: {', '.join(missing)}"
    ips = set(IPV4.findall(st.text))
    unknown_ips = ips - idx.ips(st.evidence)
    if unknown_ips:
        return f"mentions {', '.join(sorted(unknown_ips))}, which is not in the cited evidence"
    nums = {_norm_number(n) for n in NUMBER.findall(IPV4.sub(" ", st.text))}
    unknown = sorted(nums - idx.numbers(st.evidence), key=lambda x: (len(x), x))
    if unknown:
        return f"contains number(s) {', '.join(unknown)} not found in the cited evidence"
    if not allow_test_claims and TEST_CLAIM.search(st.text):
        if not any(idx.items[i].kind == "diagnostic" for i in st.evidence):
            return "reports a test result without citing a diagnostic that was run"
    return None


def ground(report: Report, evidence: list[EvidenceItem]) -> tuple[Report, dict]:
    idx = EvidenceIndex(evidence)
    issues = []

    def keep(section, items, **kw):
        out = []
        for i, st in enumerate(items):
            reason = check_statement(st, idx, **kw)
            if reason:
                issues.append({"section": section, "index": i, "text": st.text, "reason": reason})
            else:
                out.append(st)
        return out

    summary = report.summary
    if summary is not None:
        reason = check_statement(summary, idx)
        if reason:
            issues.append({"section": "summary", "index": 0, "text": summary.text, "reason": reason})
            summary = None

    steps = []
    for i, st in enumerate(keep("nextSteps", report.nextSteps, allow_test_claims=True)):
        if st.diagnostic:
            target = st.diagnostic.target.strip()
            known = target in idx.all_ips() or idx.mentions(target)
            if not target or not known:
                issues.append({"section": "nextSteps", "index": i, "text": st.text,
                               "reason": f"proposes a test against '{target}', which is not in the evidence"})
                continue
        steps.append(st)

    # Free-text parts: "against" points (checked against the hypothesis' evidence) and
    # limitations (checked against all evidence) may not introduce numbers or addresses either.
    hypotheses = []
    for h in keep("hypotheses", report.hypotheses):
        against = []
        for a in h.against:
            reason = check_statement(Statement(text=a, evidence=h.evidence), idx)
            if reason:
                issues.append({"section": "hypotheses.against", "index": 0, "text": a, "reason": reason})
            else:
                against.append(a)
        hypotheses.append(h.model_copy(update={"against": against}))
    limitations = []
    for i, text in enumerate(report.limitations):
        reason = check_statement(Statement(text=text, evidence=list(idx.items)), idx, allow_test_claims=True)
        if reason:
            issues.append({"section": "limitations", "index": i, "text": text, "reason": reason})
        else:
            limitations.append(text)

    grounded = Report(
        summary=summary,
        findings=keep("findings", report.findings),
        hypotheses=hypotheses,
        nextSteps=steps,
        limitations=limitations,
    )
    return grounded, {"passed": not issues, "removed": len(issues), "issues": issues}
