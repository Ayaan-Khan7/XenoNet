"""Sends batches to the backend's ingestion API.

Each request carries the agent key (X-XenoNet-Agent-Key). The backend
ignores flows it already has (same flowId), so re-sending a buffered batch
after a timeout is safe.
"""
import logging

import httpx

log = logging.getLogger("agent.transport")


class IngestError(Exception):
    def __init__(self, message: str, retryable: bool) -> None:
        super().__init__(message)
        self.retryable = retryable


class BackendClient:
    def __init__(self, base_url: str, ingest_key: str, timeout: float = 5.0) -> None:
        self._client = httpx.Client(
            base_url=base_url,
            timeout=timeout,
            headers={"x-xenonet-agent-key": ingest_key, "user-agent": "xenonet-agent"},
        )

    def send(self, batch: dict) -> dict:
        try:
            res = self._client.post("/api/ingest/batch", json=batch)
        except httpx.HTTPError as exc:
            raise IngestError(f"backend unreachable: {exc.__class__.__name__}", retryable=True) from exc

        if res.status_code == 200:
            return res.json()
        detail = res.text[:300]
        # 4xx (except 408/429) means the batch itself is bad – retrying won't help.
        retryable = res.status_code >= 500 or res.status_code in (408, 429)
        if res.status_code == 401:
            detail = "agent key rejected – XENONET_AGENT_INGEST_KEY differs between agent and backend"
        raise IngestError(f"HTTP {res.status_code}: {detail}", retryable=retryable)

    def close(self) -> None:
        self._client.close()
