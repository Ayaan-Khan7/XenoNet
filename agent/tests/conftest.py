"""Test setup: fixed settings so tests never depend on your real .env."""
import os
import sys
from pathlib import Path

os.environ.update({
    "XENONET_INTERNAL_TOKEN": "test-internal-token-123456",
    "XENONET_AGENT_INGEST_KEY": "test-ingest-key-123456",
    "XENONET_AGENT_MODE": "simulation",
    "XENONET_AGENT_ID": "agent-test",
})
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest  # noqa: E402

from xenonet_agent.capture.packet import PROTO_TCP, PROTO_UDP, PacketInfo  # noqa: E402

CLIENT, SERVER = "192.168.1.10", "93.184.216.34"


def tcp(ts, src, sport, dst, dport, flags, payload=0, window=64240):
    return PacketInfo(ts, src, dst, sport, dport, PROTO_TCP, 40 + payload, payload, flags, window)


def udp(ts, src, sport, dst, dport, payload):
    return PacketInfo(ts, src, dst, sport, dport, PROTO_UDP, 28 + payload, payload)


class FakeClient:
    """Stands in for the backend. Set `fail=True` to simulate an outage."""

    def __init__(self):
        self.batches = []
        self.fail = False

    def send(self, batch):
        from xenonet_agent.transport.backend_client import IngestError

        if self.fail:
            raise IngestError("backend unreachable: ConnectError", retryable=True)
        self.batches.append(batch)
        return {"ok": True}

    def close(self):
        pass


@pytest.fixture
def test_settings(tmp_path):
    from xenonet_agent.config import settings

    return settings.model_copy(update={"buffer_dir": tmp_path / "buffer"})
