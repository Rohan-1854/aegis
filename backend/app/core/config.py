"""Application settings, loaded from environment variables (prefix AEGIS_).

Secrets are never hard-coded: in production they come from the environment,
which is populated from a secrets manager (HashiCorp Vault / cloud KMS).
"""
from functools import lru_cache
from pathlib import Path

from pydantic import Field, PositiveInt, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AEGIS_", env_file=".env", env_file_encoding="utf-8",
                                      secrets_dir="/run/secrets", extra="ignore",
                                      hide_input_in_errors=True)

    @classmethod
    def settings_customise_sources(cls, settings_cls, init_settings, env_settings,
                                   dotenv_settings, file_secret_settings):
        """Alert credentials use explicit *_FILE paths, not implicit same-name secret files.

        Filtering these three fields lets validation distinguish inline values from file-backed
        values, while retaining the secrets directory source for every other setting.
        """
        private_alert_fields = {"smtp_password", "telegram_bot_token", "vapid_private_key"}

        def filtered_file_secrets():
            secrets = file_secret_settings()
            return {key: value for key, value in secrets.items() if key not in private_alert_fields}

        return init_settings, env_settings, dotenv_settings, filtered_file_secrets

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
    rate_limit_write: PositiveInt = 120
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

    # Worker-initiated alert delivery to the isolated notifier (provider egress boundary).
    notifier_url: str = "http://127.0.0.1:8200"
    notifier_ca_file: str = ""
    notifier_token: str = ""
    notifier_token_file: str = ""

    # Alerts. The worker thread delivers alerts, polls Telegram and rescans sites weekly.
    alerts_worker: bool = True
    app_url: str = "http://localhost:3000"  # used in links inside emails / Telegram messages
    # Email (SMTP). Empty host: in development, emails are written to outbox_dir instead.
    alerts_email_enabled: bool = False
    email_quota_key_file: str = ""
    email_quota_previous_key_file: str = ""
    telegram_binding_key_file: str = ""
    alerts_telegram_enabled: bool = False
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_password_file: str = ""
    smtp_from: str = "Aegis <alerts@localhost>"
    smtp_starttls: bool = True
    outbox_dir: str = "./outbox"
    # Telegram bot (create one with @BotFather). Empty: Telegram alerts are unavailable.
    telegram_bot_token: str = ""
    telegram_bot_token_file: str = ""
    telegram_bot_username: str = ""
    # Private VAPID key: worker-only PEM text or a file path; dev processes may generate one locally.
    vapid_private_key: str = ""
    vapid_private_key_file: str = ""
    # Public portion can be sent to browsers; the private key stays in the worker.
    vapid_public_key: str = ""
    vapid_subject: str = "mailto:security@localhost"

    @model_validator(mode="after")
    def load_private_credential_files(self):
        """Load alert credentials from mounted files, never from inline env values."""
        private_files = (
            ("smtp_password", "smtp_password_file"),
            ("telegram_bot_token", "telegram_bot_token_file"),
            ("vapid_private_key", "vapid_private_key_file"),
            ("notifier_token", "notifier_token_file"),
        )
        # Inline values are checked before any file is read into the same field. Messages name
        # fields only, never values.
        inline = [field for field, _ in private_files if getattr(self, field)]
        if self.alerts_worker and self.is_production and inline:
                raise ValueError("Production worker takes private alert credentials from files only: "
                             + ", ".join(sorted(inline)))
        if not self.alerts_worker:
            mounted = [name for name, _ in private_files
                       if (Path("/run/secrets") / name).exists()]
            configured = [field for _, field in private_files if getattr(self, field)] + inline
            if mounted or configured:
                fields = sorted(set(mounted + configured))
                raise ValueError(
                    "API must not receive private alert credentials or files: " + ", ".join(fields)
                )
        for field, file_field in private_files:
            secret_path = getattr(self, file_field)
            if secret_path:
                value = Path(secret_path).read_text(encoding="utf-8").strip()
                setattr(self, field, value)
        return self

    @property
    def effective_scanner_token(self) -> str:
        if self.scanner_token:
            return self.scanner_token
        return "dev-only-scanner-token" if self.env == "development" else ""

    @property
    def is_production(self) -> bool:
        return self.env == "production"

    @property
    def secure_cookies(self) -> bool:
        """HTTPS-only session cookie: always in production, and wherever every allowed origin is HTTPS."""
        return self.is_production or (
            bool(self.allowed_origins) and all(o.startswith("https://") for o in self.allowed_origins))


@lru_cache
def get_settings() -> Settings:
    return Settings()
