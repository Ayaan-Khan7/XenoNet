"""Shapes of the evidence a provider receives and the report it must return.

Evidence items are built by the backend from stored data only (incidents,
detections, device inventory, flows, diagnostics). Each has a short id (E1, E2…)
that statements must cite.
"""
from typing import Literal, Union

from pydantic import BaseModel, Field, field_validator

FactValue = Union[str, int, float, bool, None, list[Union[str, int, float]]]
Kind = Literal["incident", "detections", "host", "traffic", "host_windows", "diagnostic", "model", "data_source"]


class EvidenceItem(BaseModel):
    id: str = Field(pattern=r"^E\d{1,3}$")
    kind: Kind
    title: str = Field(max_length=200)
    facts: dict[str, FactValue] = Field(default_factory=dict)
    source: Literal["live", "replay", "simulation"] | None = None
    at: str | None = Field(default=None, max_length=40)

    @field_validator("facts")
    @classmethod
    def _limits(cls, v: dict) -> dict:
        if len(v) > 50:
            raise ValueError("at most 50 facts per evidence item")
        for key, val in v.items():
            if len(key) > 60:
                raise ValueError("fact names are at most 60 characters")
            if isinstance(val, str) and len(val) > 1000:
                raise ValueError(f"fact {key} is longer than 1000 characters")
            if isinstance(val, list) and len(val) > 60:
                raise ValueError(f"fact {key} has more than 60 entries")
        return v


class Statement(BaseModel):
    text: str = Field(max_length=1000)
    evidence: list[str] = Field(default_factory=list)


class Hypothesis(Statement):
    likelihood: Literal["low", "medium", "high"]
    against: list[str] = Field(default_factory=list)  # what would argue against it / how to rule it out


class DiagnosticProposal(BaseModel):
    test: Literal["ping", "traceroute", "dns", "http", "tcp"]
    target: str = Field(max_length=300)
    options: dict[str, Union[int, str, bool]] = Field(default_factory=dict)


class NextStep(Statement):
    kind: Literal["diagnostic", "review", "containment"]
    diagnostic: DiagnosticProposal | None = None


class Report(BaseModel):
    summary: Statement | None
    findings: list[Statement] = Field(default_factory=list)
    hypotheses: list[Hypothesis] = Field(default_factory=list)
    nextSteps: list[NextStep] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)


class InvestigateRequest(BaseModel):
    evidence: list[EvidenceItem] = Field(min_length=1, max_length=80)


class ChatTurn(BaseModel):
    role: Literal["analyst", "assistant"]
    text: str = Field(max_length=2000)


class AskRequest(BaseModel):
    evidence: list[EvidenceItem] = Field(min_length=1, max_length=80)
    question: str = Field(min_length=1, max_length=1000)
    history: list[ChatTurn] = Field(default_factory=list, max_length=20)
