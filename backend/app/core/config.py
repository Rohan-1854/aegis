"""Application settings, loaded from environment variables (prefix AEGIS_).

Secrets are never hard-coded: in production they come from the environment,
which is populated from a secrets manager (HashiCorp Vault / cloud KMS).
"""
from functools import lru_cache

from pydantic import Field, PositiveInt, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AEGIS_", env_file=".env", extra="ignore")

    env: str = "development"  # development | production
    database_url: str = "sqlite:///./aegis-dev.db"

    # WebAuthn relying party. rp_id must be the site's registrable domain.
    rp_id: str = "localhost"
    rp_name: str = "Aegis"
    # Origins allowed to call the API and to perform WebAuthn ceremonies.
    allowed_origins: list[str] = Field(default_factory=lambda: ["http://localhost:3000"])

    session_ttl_minutes: int = 60 * 12
    session_idle_minutes: int = 60
    cookie_name: str = "aegis_session"

    # Rate limits (requests per window, per client key)
    redis_host: str = ""
    redis_port: int = Field(default=6379, ge=1, le=65535)
    redis_password: SecretStr = SecretStr("")
    rate_limit_auth: PositiveInt = 10
    rate_limit_scan: PositiveInt = 30
    # Per-website budget shared by every account and the weekly rescan (Site Scan layer A), so
    # many accounts can't add up against one third-party site. Policy values, not measurements.
    site_host_scans_per_hour: PositiveInt = 6
    site_host_verifies_per_hour: PositiveInt = 20
    rate_limit_breach: PositiveInt = 300  # one lookup per password; a vault check makes many
    rate_limit_window_seconds: PositiveInt = 60

    # Max size of a pasted message/email for Scam Check (bytes)
    scamcheck_max_input: int = 100_000

    # Encrypted vault files: only ciphertext is ever written. Local disk in dev, S3-compatible later.
    storage_dir: str = "./storage"
    vault_file_max_bytes: int = 25 * 1024 * 1024  # per file (plaintext)
    vault_quota_bytes: int = 1024 * 1024 * 1024   # per vault owner (stored ciphertext)

    # Isolated scanner worker that performs online lookups (empty = offline only)
    scanner_url: str = "http://127.0.0.1:8100"
    # Internal CA that signed the scanner's certificate; required for an https scanner_url and
    # the only CA trusted for it (app/core/scanner_client.py). Outside development https is required.
    scanner_ca_file: str = ""
    scanner_token: str = ""
    scanner_timeout_seconds: float = 8.0

    # Alerts. The worker thread delivers alerts, polls Telegram and rescans sites weekly.
    alerts_worker: bool = True
    app_url: str = "http://localhost:3000"  # used in links inside emails / Telegram messages
    # Email (SMTP). Empty host: in development, emails are written to outbox_dir instead.
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = "Aegis <alerts@localhost>"
    smtp_starttls: bool = True
    outbox_dir: str = "./outbox"
    # Telegram bot (create one with @BotFather). Empty: Telegram alerts are unavailable.
    telegram_bot_token: str = ""
    telegram_bot_username: str = ""
    # Web Push VAPID key: PEM text or a file path. Empty: dev key generated in storage_dir.
    vapid_private_key: str = ""
    vapid_subject: str = "mailto:security@localhost"

    @property
    def effective_scanner_token(self) -> str:
        if self.scanner_token:
            return self.scanner_token
        return "dev-only-scanner-token" if self.env == "development" else ""

    @property
    def is_production(self) -> bool:
        return self.env == "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()
