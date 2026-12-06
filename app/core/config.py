"""Application configuration loaded from environment variables."""

from functools import lru_cache
from typing import Literal

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Typed application settings loaded from environment / .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "Tamper-Evident Audit Log Service"
    app_env: Literal["development", "test", "production"] = "development"
    log_level: str = "INFO"

    database_url: str = "sqlite+aiosqlite:///./audit_dev.db"

    max_request_body_bytes: int = 262_144
    rate_limit_requests_per_minute: int = 120

    retention_days: int = 90
    default_sensitive_fields: str = "accountNumber,ssn,taxId,email,ipAddress"

    jwt_secret_key: str = ""
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 60

    field_encryption_key: str = ""
    checkpoint_signing_private_key: str = ""
    checkpoint_signing_public_key: str = ""
    checkpoint_key_id: str = "ed25519-key-v1"

    cors_origins: str = "http://localhost:5173,http://localhost:3000"

    @field_validator("retention_days")
    @classmethod
    def validate_retention_days(cls, v: int) -> int:
        if v < 1:
            raise ValueError("RETENTION_DAYS must be at least 1")
        return v

    @field_validator("max_request_body_bytes")
    @classmethod
    def validate_max_body(cls, v: int) -> int:
        if v < 1024:
            raise ValueError("MAX_REQUEST_BODY_BYTES must be at least 1024")
        return v

    @property
    def sensitive_field_names(self) -> list[str]:
        return [item.strip() for item in self.default_sensitive_fields.split(",") if item.strip()]

    @property
    def cors_origin_list(self) -> list[str]:
        return [item.strip() for item in self.cors_origins.split(",") if item.strip()]

    def validate_runtime_secrets(self) -> None:
        """Fail fast in non-test environments if critical cryptographic secrets are missing."""
        if self.app_env == "test":
            return
        missing: list[str] = []
        for field_name in (
            "jwt_secret_key",
            "field_encryption_key",
            "checkpoint_signing_private_key",
            "checkpoint_signing_public_key",
        ):
            val = getattr(self, field_name)
            if not val or val.startswith("CHANGE_ME"):
                missing.append(field_name.upper())
        if missing:
            raise RuntimeError(
                f"Missing or placeholder cryptographic configuration for: {', '.join(missing)}"
            )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
