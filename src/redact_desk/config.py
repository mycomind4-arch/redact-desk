import os
from functools import lru_cache
from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

from .models import AuthMode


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
    max_pages: int = Field(default=250, ge=1, le=2000)
    max_render_pixels: int = Field(default=100_000_000, ge=1_000_000, le=2_000_000_000)
    log_level: str = "INFO"
    auth_mode: AuthMode = AuthMode.LOCAL
    api_key_pepper: SecretStr | None = None

    @property
    def originals_dir(self) -> Path:
        return Path(self.storage_root) / "originals"

    @property
    def releases_dir(self) -> Path:
        return Path(self.storage_root) / "releases"

    @property
    def manifests_dir(self) -> Path:
        return Path(self.storage_root) / "manifests"

    def validate_security_boundary(self) -> None:
        normalized_env = self.env.strip().lower()
        if normalized_env not in {"development", "test"} and self.auth_mode is not AuthMode.API_KEY:
            raise ValueError("Non-development environments require auth_mode=api_key.")

        pepper = self.api_key_pepper.get_secret_value().strip() if self.api_key_pepper else ""
        if self.auth_mode is AuthMode.API_KEY and not pepper:
            raise ValueError(
                "API-key mode requires a configured pepper in REDACT_DESK_API_KEY_PEPPER."
            )

        if normalized_env not in {"development", "test"}:
            if Path(self.database_path) == Path("./data/redact-desk.db"):
                raise ValueError("Production must configure an explicit database path.")
            if Path(self.storage_root) == Path("./data/files"):
                raise ValueError("Production must configure an explicit storage root.")

    def ensure_directories(self) -> None:
        for directory in (
            Path(self.database_path).parent,
            self.originals_dir,
            self.releases_dir,
            self.manifests_dir,
        ):
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            if os.name == "posix" and directory not in {Path("."), Path("/"), Path("/tmp"), Path("/var/tmp")} :
                os.chmod(directory, 0o700)


@lru_cache
def get_settings() -> Settings:
    return Settings()
