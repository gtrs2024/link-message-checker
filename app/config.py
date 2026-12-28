"""All settings, read from environment variables (or a local .env file).

Everything has a safe default for local development. In production the app
refuses to start with the default secret key.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parent.parent
DEV_SECRET = "local-development-only"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=ROOT / ".env", extra="ignore")

    environment: str = "development"          # "production" on the live site
    secret_key: str = DEV_SECRET              # signs cookies and reports
    database_url: str = f"sqlite:///{ROOT / 'local.db'}"
    public_url: str = "http://localhost:8000"
    contact: str = ""                         # shown on the Privacy page, e.g. an email address
    # How to find the visitor's own address behind the host's proxies. A header is
    # only believed if the host always overwrites it, as Vercel does with its own.
    client_ip_header: str = ""
    trusted_proxies: int = 0                  # or: how many proxies add to X-Forwarded-For

    # Vercel sets the first two by itself. The secret lets it, and nobody else, start the daily job.
    vercel: str = ""
    vercel_project_production_url: str = ""
    cron_secret: str = ""

    # Outside lookups. Each one is off, or uses no key, until you set it up.
    rdap_enabled: bool = True
    safe_browsing_key: str = ""
    phishtank_enabled: bool = True            # downloads their public list once a day, no key needed
    lookup_timeout: float = 4.0

    # Accounts (Google sign-in) and admin
    google_client_id: str = ""
    google_client_secret: str = ""
    admin_emails: str = ""                    # comma-separated

    # Gmail stays off until Google has approved the app
    gmail_enabled: bool = False

    # Limits
    scans_per_minute: int = 30                # per connection; a college or mobile network may share one
    scans_per_day: int = 1000
    api_per_minute: int = 30
    api_per_day: int = 500
    max_url_length: int = 2048
    max_email_bytes: int = 1_000_000
    max_upload_bytes: int = 4_000_000
    max_bulk: int = 50
    max_links_per_email: int = 10
    report_minutes: int = 60
    report_keep_days: int = 90                # wrong-result reports

    @model_validator(mode="after")
    def fill_in_for_vercel(self):
        if self.vercel:
            self.environment = "production"
            self.client_ip_header = self.client_ip_header or "x-vercel-forwarded-for"
            if self.vercel_project_production_url and not self.public_url.startswith("https://"):
                self.public_url = "https://" + self.vercel_project_production_url
        return self

    @property
    def production(self) -> bool:
        return self.environment == "production"

    @property
    def accounts_enabled(self) -> bool:
        return bool(self.google_client_id and self.google_client_secret)

    @property
    def gmail_ready(self) -> bool:
        return self.gmail_enabled and self.accounts_enabled

    @property
    def admin_list(self) -> set[str]:
        return {e.strip().lower() for e in self.admin_emails.split(",") if e.strip()}

    @property
    def sqlalchemy_url(self) -> str:
        # Hosts hand out postgres:// addresses; SQLAlchemy wants the driver named.
        for prefix in ("postgres://", "postgresql://"):
            if self.database_url.startswith(prefix):
                return "postgresql+psycopg://" + self.database_url[len(prefix):]
        return self.database_url

    def check(self) -> None:
        if self.production:
            if self.secret_key == DEV_SECRET or len(self.secret_key) < 32:
                raise RuntimeError("Set SECRET_KEY to a random value of 32+ characters in production.")
            if not self.public_url.startswith("https://"):
                raise RuntimeError("PUBLIC_URL must start with https:// in production.")
        if self.vercel:                       # its disk is wiped all the time, so SQLite would lose everything
            if self.database_url.startswith("sqlite"):
                raise RuntimeError("Set DATABASE_URL to a PostgreSQL address on Vercel.")
            if len(self.cron_secret) < 16:
                raise RuntimeError("Set CRON_SECRET to a random value of 16+ characters on Vercel.")


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    settings.check()
    return settings
