"""Settings for the AI engine, read from the shared ../.env file."""
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

SERVICE_DIR = Path(__file__).resolve().parents[2]  # .../ai-engine
ROOT_DIR = SERVICE_DIR.parent  # repository root


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=ROOT_DIR / ".env", extra="ignore")

    port: int = Field(8000, alias="XENONET_AI_ENGINE_PORT")
    internal_token: str = Field(..., alias="XENONET_INTERNAL_TOKEN", min_length=16)

    models_dir: Path = SERVICE_DIR / "models"
    reports_dir: Path = SERVICE_DIR / "reports"
    feature_spec_path: Path = ROOT_DIR / "shared" / "feature_spec.json"


settings = Settings()
