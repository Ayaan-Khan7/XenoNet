import platform
import sys
import time

from fastapi import APIRouter, Depends

from app.core.config import settings
from app.core.security import require_internal_token
from app.ml.models import registry

router = APIRouter()
_started = time.time()


@router.get("/health", dependencies=[Depends(require_internal_token)])
def health() -> dict:
    models = sorted(p.name for p in settings.models_dir.glob("*.joblib"))
    return {
        "service": "ai-engine",
        "status": "ok",
        "uptime_sec": round(time.time() - _started),
        "python": sys.version.split()[0],
        "platform": platform.system(),
        "models_loaded": models,
        "feature_spec_present": settings.feature_spec_path.exists(),
        "models": {k: {"available": v["available"], "trainedAt": v.get("trainedAt")} for k, v in registry.status().items()},
    }
