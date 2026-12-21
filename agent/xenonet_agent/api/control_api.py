"""Control API of the agent.

SECURITY: the agent may run with administrator rights, so this API is kept
deliberately tiny:
  * it listens on 127.0.0.1 only (unreachable from the network),
  * every request needs the shared internal token,
  * it exposes a FIXED list of actions – there is no "run a command" endpoint.
Diagnostics (M3) and time-limited lab containment (M9) are the only actions
that do anything beyond reading.
"""
import hmac
import platform
import time
from contextlib import asynccontextmanager

from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException, status
from pydantic import BaseModel, Field

from xenonet_agent import __version__, system_info
from xenonet_agent.config import settings
from xenonet_agent.pipeline import Pipeline
from xenonet_agent.validation import InvalidTarget


def require_internal_token(x_xenonet_internal_token: str | None = Header(default=None)) -> None:
    if not x_xenonet_internal_token or not hmac.compare_digest(
        x_xenonet_internal_token, settings.internal_token
    ):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid internal token")


def create_app(pipeline: Pipeline | None, containment=None) -> FastAPI:
    started = time.time()
    from xenonet_agent.containment.firewall import Containment, ContainmentError, NotElevated

    if containment is None and pipeline is not None:  # the real agent; tests pass their own
        containment = Containment(settings.lab_networks, settings.containment_state)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if pipeline:
            pipeline.start()
        if containment and pipeline:
            containment.start()  # lifts expired/unknown blocks, then checks expiry every 15 s
        yield
        if containment:
            containment.stop()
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
            "sweep_cidrs": [str(n) for n in settings.sweep_networks],
            "containment": _containment_status(),
        }

    @app.post("/shutdown", status_code=status.HTTP_202_ACCEPTED)
    def shutdown() -> dict:
        """Clean stop (flush flows, stop the expiry thread). Lets scripts/stop.ps1 stop an
        agent that runs as Administrator without needing admin rights itself."""
        stop = getattr(app.state, "request_shutdown", None)
        if stop is None:
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "shutdown is not available in this process")
        stop()
        return {"stopping": True}

    def _containment_status() -> dict:
        if not containment:
            return {"available": False, "reason": "containment is not enabled in this process"}
        ok, why = containment.ready()
        return {"available": ok, "reason": why, "active": len(containment.active())}

    # ── Lab containment (Milestone 9): block ONE lab address, time-limited ──
    def _need_containment():
        if not containment:
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "containment is not enabled")
        return containment

    @app.post("/containment/block")
    def block(req: BlockRequest) -> dict:
        c = _need_containment()
        try:
            return c.block(req.actionId, req.ip, req.minutes)
        except NotElevated as exc:
            raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
        except ContainmentError as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc

    @app.post("/containment/unblock")
    def unblock(req: UnblockRequest) -> dict:
        c = _need_containment()
        try:
            return c.unblock(req.actionId, req.reason)
        except NotElevated as exc:
            raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
        except ContainmentError as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc

    @app.get("/containment/blocks")
    def blocks() -> dict:
        c = _need_containment()
        ok, why = c.ready()
        return {"available": ok, "reason": why, "blocks": c.active()}

    # ── Diagnostics (Milestone 3): fixed set of tests, validated targets ──
    @app.post("/diagnostics/run")
    def run_diagnostic(req: DiagnosticRequest) -> dict:
        # Plain `def`: FastAPI runs it in a worker thread, so a slow traceroute
        # never blocks other requests such as /health.
        started = time.time()
        try:
            result = _dispatch(req)
        except InvalidTarget as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
        except (TypeError, ValueError) as exc:  # e.g. options.count = "abc"
            raise HTTPException(status.HTTP_400_BAD_REQUEST, f"invalid option: {exc}") from exc
        result["durationMs"] = round((time.time() - started) * 1000)
        return result

    # ── Discovery ──
    @app.get("/discovery/devices")
    def current_devices() -> dict:
        from xenonet_agent.discovery.inventory import collect_devices

        return {"devices": collect_devices()}

    @app.post("/discovery/sweep")
    def sweep(req: SweepRequest) -> dict:
        from xenonet_agent.discovery.arp_sweep import SweepNotAllowed, arp_sweep

        try:
            return {**arp_sweep(req.cidr, settings.sweep_networks), "agentId": settings.agent_id}
        except SweepNotAllowed as exc:
            raise HTTPException(status.HTTP_403_FORBIDDEN, str(exc)) from exc

    return app


class DiagnosticRequest(BaseModel):
    test: Literal["ping", "traceroute", "dns", "http", "tcp", "interfaces", "connectivity"]
    target: str = Field("", max_length=300)
    options: dict = Field(default_factory=dict)


class BlockRequest(BaseModel):
    actionId: str = Field(..., pattern=r"^[a-f0-9]{24}$")
    ip: str = Field(..., max_length=15)
    minutes: int = Field(..., ge=1, le=24 * 60)


class UnblockRequest(BaseModel):
    actionId: str = Field(..., pattern=r"^[a-f0-9]{24}$")
    reason: Literal["expired", "rolled_back", "reconcile"] = "rolled_back"


class SweepRequest(BaseModel):
    cidr: str = Field(..., max_length=43)


def _dispatch(req: DiagnosticRequest) -> dict:
    from xenonet_agent.diagnostics import connectivity, dns_check, http_check, interfaces, ping, tcp_check, traceroute

    o = req.options
    match req.test:
        case "ping":
            return ping.ping(req.target, count=o.get("count", 4), timeout_ms=o.get("timeoutMs", 1000))
        case "traceroute":
            return traceroute.traceroute(req.target, max_hops=o.get("maxHops", 20))
        case "dns":
            return dns_check.dns_check(req.target, record=str(o.get("record", "A")), compare=bool(o.get("compare", True)))
        case "http":
            return http_check.http_check(req.target)
        case "tcp":
            if "port" not in o:
                raise InvalidTarget("tcp test needs options.port")
            return tcp_check.tcp_check(req.target, o["port"])
        case "interfaces":
            return interfaces.interface_report()
        case "connectivity":
            return connectivity.connectivity_check(name=req.target or connectivity.DEFAULT_NAME)
    raise InvalidTarget("unknown test")
