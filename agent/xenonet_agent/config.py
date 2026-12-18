"""Agent settings, read from the shared ../.env file."""
import ipaddress
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT_DIR = Path(__file__).resolve().parents[2]  # repository root


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=ROOT_DIR / ".env", extra="ignore")

    port: int = Field(8100, alias="XENONET_AGENT_PORT")
    mode: Literal["simulation", "live", "replay"] = Field("simulation", alias="XENONET_AGENT_MODE")
    internal_token: str = Field(..., alias="XENONET_INTERNAL_TOKEN", min_length=16)
    ingest_key: str = Field(..., alias="XENONET_AGENT_INGEST_KEY", min_length=16)
    backend_url: str = Field("http://127.0.0.1:5000", alias="XENONET_BACKEND_URL")
    # Stored as text, parsed into networks by lab_networks below.
    lab_cidrs: str = Field("192.168.56.0/24", alias="XENONET_LAB_CIDRS")

    @field_validator("lab_cidrs")
    @classmethod
    def _validate_cidrs(cls, value: str) -> str:
        # Fail at startup (not during an incident) if a CIDR is malformed.
        for part in value.split(","):
            if part.strip():
                ipaddress.ip_network(part.strip(), strict=True)
        return value

    @property
    def lab_networks(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        return [ipaddress.ip_network(p.strip()) for p in self.lab_cidrs.split(",") if p.strip()]


settings = Settings()
