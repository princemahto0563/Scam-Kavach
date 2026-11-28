from functools import lru_cache
from pathlib import Path
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


BACKEND_ROOT = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(BACKEND_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "SCAM KAVACH API"
    app_version: str = "0.2.0"
    app_env: str = "development"
    app_host: str = "127.0.0.1"
    app_port: int = 8000
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    cors_origin_regex: str = r"^chrome-extension://[a-p]{32}$"
    sqlite_db_path: str = "data/scam_kavach_history.db"
    ml_artifacts_dir: str = "ml/artifacts"
    min_input_chars: int = 4
    max_input_chars: int = 2000
    threat_intel_enabled: bool = False
    google_safe_browsing_api_key: str | None = Field(default=None, repr=False)
    virustotal_api_key: str | None = Field(default=None, repr=False)
    openphish_cache_path: str | None = None
    polygon_amoy_chain_id: int = 80002
    polygon_amoy_rpc_url: str | None = Field(default=None, repr=False)
    polygon_amoy_contract_address: str | None = None
    polygon_amoy_signer_private_key: str | None = Field(default=None, repr=False)
    polygon_amoy_explorer_base_url: str = "https://amoy.polygonscan.com"
    admin_history_token: str | None = Field(default=None, repr=False)

    @property
    def cors_origin_list(self) -> list[str]:
        return [item.strip() for item in self.cors_origins.split(",") if item.strip()]

    @property
    def resolved_db_path(self) -> Path:
        raw = Path(self.sqlite_db_path)
        return raw if raw.is_absolute() else BACKEND_ROOT / raw

    @property
    def resolved_ml_artifacts_dir(self) -> Path:
        raw = Path(self.ml_artifacts_dir)
        return raw if raw.is_absolute() else BACKEND_ROOT / raw


@lru_cache
def get_settings() -> Settings:
    return Settings()
