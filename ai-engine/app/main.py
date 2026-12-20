"""XenoNet AI engine – stateless ML inference service.

Run (from the ai-engine folder, with the virtual environment active):
    python -m app.main
"""
import uvicorn
from fastapi import FastAPI

from app.api import health, llm, ml
from app.core.config import settings

app = FastAPI(title="XenoNet AI Engine", version="0.8.0")
app.include_router(health.router)
app.include_router(ml.router)
app.include_router(llm.router)

if __name__ == "__main__":
    # 127.0.0.1 = only reachable from this computer, never from the network.
    uvicorn.run("app.main:app", host="127.0.0.1", port=settings.port)
