"""Control API of the agent.

SECURITY: the agent may run with administrator rights, so this API is kept
deliberately tiny:
  * it listens on 127.0.0.1 only (unreachable from the network),
  * every request needs the shared internal token,
  * it exposes a FIXED list of actions – there is no "run a command" endpoint.
Later milestones add: diagnostics (M3) and guarded lab restrictions (M9).
"""
import hmac
import platform
import time
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Header, HTTPException, status

from xenonet_agent import __version__, system_info
from xenonet_agent.config import settings
from xenonet_agent.pipeline import Pipeline


def require_internal_token(x_xenonet_internal_token: str | None = Header(default=None)) -> None:
    if not x_xenonet_internal_token or not hmac.compare_digest(
        x_xenonet_internal_token, settings.internal_token
    ):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid internal token")


def create_app(pipeline: Pipeline | None) -> FastAPI:
    started = time.time()

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if pipeline:
            pipeline.start()
        yield
        if pipeline:
            pipeline.stop()  # flush open flows and send (or buffer) them

    app = FastAPI(
        title="XenoNet Agent Control API",
        version=__version__,
        lifespan=lifespan,
        dependencies=[Depends(require_internal_token)],
        docs_url=None,  # no interactive docs on a privileged service
        redoc_url=None,
        openapi_url=None,
    )

    @app.get("/health")
    def health() -> dict:
        admin = system_info.is_admin()
        npcap = system_info.npcap_installed()
        capture_ok, capture_reason = system_info.can_capture()
        snap = pipeline.snapshot() if pipeline else None
        source_error = snap["source"]["error"] if snap else None
        return {
            "service": "agent",
            "version": __version__,
            "status": "degraded" if source_error else "ok",
            "mode": settings.mode,
            "agent_id": settings.agent_id,
            "uptime_sec": round(time.time() - started),
            "platform": platform.system(),
            "is_admin": admin,
            "npcap_installed": npcap,
            "npcap_admin_only": system_info.npcap_admin_only(),
            "live_capture_ready": capture_ok,
            "live_capture_blocker": capture_reason,
            "lab_cidrs": [str(n) for n in settings.lab_networks],
            "interfaces": system_info.interfaces(),
            "pipeline": snap,
        }

    return app
