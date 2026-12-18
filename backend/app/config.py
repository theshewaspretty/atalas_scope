"""Application settings.

Every value can be overridden with an ``INFRA_`` prefixed environment variable
or a ``backend/.env`` file (see ``.env.example``).
"""
from __future__ import annotations

import secrets
from functools import lru_cache
from pathlib import Path

from cryptography.fernet import Fernet
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent  # backend/
PROJECT_DIR = BASE_DIR.parent
DATA_DIR = BASE_DIR / "data"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="INFRA_", env_file=str(BASE_DIR / ".env"), extra="ignore"
    )

    # --- storage -----------------------------------------------------------
    # SQLite is the zero-install default. For production use PostgreSQL:
    #   INFRA_DATABASE_URL=postgresql+psycopg://user:pass@host:5432/infra_inventory
    database_url: str = f"sqlite:///{(DATA_DIR / 'infra_inventory.db').as_posix()}"

    # --- secrets (generated into backend/data/ on first start when empty) ---
    secret_key: str = ""  # JWT signing key
    encryption_key: str = ""  # Fernet key protecting stored agent secrets

    # --- web auth ----------------------------------------------------------
    access_token_minutes: int = 480
    initial_admin_username: str = "admin"
    initial_admin_password: str = ""  # empty -> random, written to data/initial_admin_password.txt

    # --- agents ------------------------------------------------------------
    agent_default_interval_sec: int = 3600
    agent_clock_skew_sec: int = 300
    agent_offline_factor: float = 2.5  # offline when silent for interval * factor
    require_https_for_agents: bool = False  # set True in production
    max_payload_mb: int = 64
    snapshot_retention: int = 30  # raw snapshots kept per server

    # --- vulnerability / EOL feeds ------------------------------------------
    nvd_api_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    nvd_api_key: str = ""
    kev_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    kisa_rss_url: str = "https://www.boho.or.kr/kr/rss.do?bbsId=B0000133"
    eol_api_url: str = "https://endoflife.date/api"
    http_timeout_sec: int = 60
    # Outbound TLS trust: empty -> OS trust store; or a PEM bundle path (e.g. corporate proxy CA).
    # Certificate verification is never disabled.
    ca_bundle: str = ""
    eol_soon_days: int = 180
    link_retention_days: int = 30

    # --- runtime -----------------------------------------------------------
    scheduler_enabled: bool = True
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    frontend_dist: str = str(PROJECT_DIR / "frontend" / "dist")


def _load_or_create(path: Path, factory) -> str:
    if path.exists():
        return path.read_text(encoding="utf-8").strip()
    path.parent.mkdir(parents=True, exist_ok=True)
    value = factory()
    path.write_text(value, encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return value


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if not s.secret_key:
        s.secret_key = _load_or_create(DATA_DIR / "secret.key", lambda: secrets.token_urlsafe(48))
    if not s.encryption_key:
        s.encryption_key = _load_or_create(
            DATA_DIR / "encryption.key", lambda: Fernet.generate_key().decode()
        )
    return s
