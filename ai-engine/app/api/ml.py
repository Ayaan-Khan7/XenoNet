"""ML endpoints. Only the backend calls these (internal token required).

Plain `def` handlers: FastAPI runs them in a worker thread, so CPU-heavy model
work never blocks the event loop (e.g. /health stays responsive while training).
"""
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field, field_validator

from app.core.security import require_internal_token
from app.ml import models

router = APIRouter(dependencies=[Depends(require_internal_token)])

Features = dict[str, float]


def _check_features(v: Features) -> Features:
    if len(v) > 100:
        raise ValueError("too many features")
    if any(len(k) > 40 for k in v):
        raise ValueError("feature name too long")
    return v


class FlowIn(BaseModel):
    id: str = Field(..., max_length=64)
    features: Features
    _f = field_validator("features")(_check_features)


class WindowIn(BaseModel):
    id: str = Field(..., max_length=64)
    hostIp: str | None = Field(None, max_length=45)
    features: Features
    _f = field_validator("features")(_check_features)


class FlowsRequest(BaseModel):
    flows: list[FlowIn] = Field(..., max_length=5000)


class WindowsRequest(BaseModel):
    windows: list[WindowIn] = Field(..., max_length=5000)


class BaselineRequest(BaseModel):
    windows: list[WindowIn] = Field(..., max_length=200_000)
    source: str = Field(..., pattern="^(live|replay|simulation|mixed)$")
    periodStart: str = Field(..., max_length=40)
    periodEnd: str = Field(..., max_length=40)
    requestedBy: str = Field("", max_length=254)
    percentile: float = Field(99.5, ge=90, le=99.99)


@router.get("/models")
def model_status() -> dict:
    return models.registry.status()


@router.post("/predict/flows")
def predict_flows(req: FlowsRequest) -> dict:
    try:
        results = models.predict_flows([f.model_dump() for f in req.flows])
        return {"results": results, "modelTrainedAt": models.registry.get(models.FLOW_RF)["meta"]["trainedAt"]}
    except models.ModelUnavailable as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc


@router.post("/predict/host-windows")
def predict_windows(req: WindowsRequest) -> dict:
    try:
        results = models.score_windows([w.model_dump() for w in req.windows])
        return {"results": results, "modelTrainedAt": models.registry.get(models.HOST_IFOREST)["meta"]["trainedAt"]}
    except models.ModelUnavailable as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc


@router.post("/models/host-baseline/train")
def train_baseline(req: BaselineRequest) -> dict:
    try:
        meta = models.train_baseline(
            [w.model_dump() for w in req.windows],
            {"source": req.source, "periodStart": req.periodStart, "periodEnd": req.periodEnd, "requestedBy": req.requestedBy},
            percentile=req.percentile,
        )
    except ValueError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    return {"model": meta}
