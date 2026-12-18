"""XenoNet monitoring agent – entry point.

Run (from the agent folder, with the virtual environment active):
    python -m xenonet_agent.main

Milestone 1 starts only the control API. Capture, flow building and
ingestion are added in Milestone 2.
"""
import logging

import uvicorn

from xenonet_agent.config import settings

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s agent: %(message)s")


def main() -> None:
    logging.info("Starting XenoNet agent in %s mode", settings.mode.upper())
    uvicorn.run("xenonet_agent.api.control_api:app", host="127.0.0.1", port=settings.port, log_level="info")


if __name__ == "__main__":
    main()
