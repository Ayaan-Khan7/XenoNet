"""Investigation endpoints (Milestone 8): evidence in, GROUNDED report out.

The provider writes; the grounding check (app/llm/grounding.py) then removes
anything not supported by the evidence, for every provider.
"""
from fastapi import APIRouter, Depends, HTTPException, status

from app.core.config import settings
from app.core.security import require_internal_token
from app.llm.grounding import EvidenceIndex, check_statement, ground
from app.llm.providers import mock
from app.llm.schema import AskRequest, InvestigateRequest, Statement

router = APIRouter(prefix="/llm", dependencies=[Depends(require_internal_token)])
PROVIDERS = {"mock": mock}


def _provider():
    name = (settings.llm_provider or "mock").strip().lower()
    p = PROVIDERS.get(name)
    if not p:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE,
                            f"LLM provider '{name}' is not implemented in this version; set XENONET_LLM_PROVIDER=mock")
    return p


@router.get("/status")
def llm_status() -> dict:
    name = (settings.llm_provider or "mock").strip().lower()
    p = PROVIDERS.get(name)
    return {
        "provider": name,
        "implemented": p is not None,
        "isMock": name == "mock",
        "description": p.DESCRIPTION if p else f"'{name}' is not implemented; only 'mock' is available",
        "model": settings.llm_model or None,
        "available": sorted(PROVIDERS),
    }


@router.post("/investigate")
def investigate(req: InvestigateRequest) -> dict:
    p = _provider()
    raw = p.investigate(req.evidence)
    report, validation = ground(raw, req.evidence)
    return {"provider": p.NAME, "isMock": p.NAME == "mock", "report": report.model_dump(), "validation": validation}


@router.post("/ask")
def ask(req: AskRequest) -> dict:
    p = _provider()
    answer = p.ask(req.evidence, req.question)
    reason = check_statement(answer, EvidenceIndex(req.evidence))
    validation = {"passed": reason is None, "issues": [] if reason is None else [{"text": answer.text, "reason": reason}]}
    if reason:
        answer = Statement(text="I could not give an answer that is supported by the evidence, so none is shown.",
                           evidence=[req.evidence[0].id])
    return {"provider": p.NAME, "isMock": p.NAME == "mock", "answer": answer.model_dump(), "validation": validation}
