"""POST /shutdown: lets scripts/stop.ps1 stop an elevated agent cleanly."""
from fastapi.testclient import TestClient

from xenonet_agent.api.control_api import create_app
from xenonet_agent.config import settings

H = {"x-xenonet-internal-token": settings.internal_token}


def test_shutdown_needs_the_internal_token():
    app = create_app(pipeline=None)
    called = []
    app.state.request_shutdown = lambda: called.append(1)
    client = TestClient(app)
    assert client.post("/shutdown").status_code == 401
    assert client.post("/shutdown", headers={"x-xenonet-internal-token": "wrong-token-value"}).status_code == 401
    assert called == []


def test_shutdown_calls_the_server_stop():
    app = create_app(pipeline=None)
    called = []
    app.state.request_shutdown = lambda: called.append(1)
    r = TestClient(app).post("/shutdown", headers=H)
    assert r.status_code == 202 and r.json() == {"stopping": True}
    assert called == [1]


def test_shutdown_unavailable_without_a_server():
    r = TestClient(create_app(pipeline=None)).post("/shutdown", headers=H)
    assert r.status_code == 503
