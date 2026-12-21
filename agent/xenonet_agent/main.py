"""XenoNet monitoring agent – entry point.

Run (from the agent folder):
    .\\.venv\\Scripts\\python.exe -m xenonet_agent.main

Mode comes from XENONET_AGENT_MODE in .env (simulation | live | replay).
Live mode needs an ADMINISTRATOR terminal and Npcap.
"""
import logging

import uvicorn

from xenonet_agent.api.control_api import create_app
from xenonet_agent.config import settings
from xenonet_agent.pipeline import Pipeline

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")
logging.getLogger("httpx").setLevel(logging.WARNING)  # one line per batch is too noisy


def main() -> None:
    banner = {"simulation": "SIMULATION (synthetic traffic)", "live": "LIVE CAPTURE", "replay": "PCAP REPLAY"}
    logging.info("Starting XenoNet agent %s in %s mode", settings.agent_id, banner[settings.mode])
    app = create_app(Pipeline(settings))
    # 127.0.0.1 only: the control API is never reachable from the network.
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=settings.port, log_level="warning"))

    def request_shutdown() -> None:  # used by POST /shutdown (scripts/stop.ps1)
        logging.info("Shutdown requested through the control API")
        server.should_exit = True

    app.state.request_shutdown = request_shutdown
    server.run()


if __name__ == "__main__":
    main()
