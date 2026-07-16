from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="REDACT_DESK_",
        env_file=".env",
        extra="ignore",
    )

    env: str = "development"
    database_path: str = "./data/redact-desk.db"
    storage_root: str = "./data/files"
    max_upload_mb: int = Field(default=50, ge=1, le=500)
    render_scale: float = Field(default=2.0, ge=1.0, le=4.0)
    log_level: str = "INFO"

    @property
    def originals_dir(self) -> Path:
        return Path(self.storage_root) / "originals"

    @property
    def releases_dir(self) -> Path:
        return Path(self.storage_root) / "releases"

    @property
    def manifests_dir(self) -> Path:
        return Path(self.storage_root) / "manifests"

    def ensure_directories(self) -> None:
        for directory in (
            Path(self.database_path).parent,
            self.originals_dir,
            self.releases_dir,
            self.manifests_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> Settings:
    return Settings()
