from __future__ import annotations

import os
import re
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BASE_DIR.parent

load_dotenv(BASE_DIR / ".env")

DATA_DIR = BASE_DIR / "data"
DB_PATH = DATA_DIR / "aegis.db"
QUARANTINE_DIR = DATA_DIR / "quarantine"
UPLOADS_DIR = DATA_DIR / "uploads"
SAMPLES_DIR = BASE_DIR / "samples"

for _directory in (DATA_DIR, QUARANTINE_DIR, UPLOADS_DIR, SAMPLES_DIR):
    _directory.mkdir(parents=True, exist_ok=True)


def get_default_watch_dirs() -> list[str]:
    configured = os.getenv("AEGIS_WATCH_DIR", "").strip()
    if configured:
        return [configured]
    candidates: list[str] = []
    for name in ("Downloads", "Desktop", "Documents"):
        p = Path.home() / name
        if p.exists():
            candidates.append(str(p))
    if not candidates:
        candidates.append(str(SAMPLES_DIR))
    return candidates


def get_default_watch_dir() -> str:
    return get_default_watch_dirs()[0]


class Settings:
    AI_PROVIDER: str = os.getenv("AI_PROVIDER", "auto").strip().lower()

    ADAPTION_API_KEY: str = os.getenv("ADAPTION_API_KEY", "").strip()
    ADAPTION_BASE_URL: str = os.getenv("ADAPTION_BASE_URL", "").strip()
    ADAPTION_MODEL: str = os.getenv("ADAPTION_MODEL", "").strip()

    AI_API_KEY: str = os.getenv("AI_API_KEY", "").strip()
    AI_BASE_URL: str = os.getenv("AI_BASE_URL", "").strip()
    AI_MODEL: str = os.getenv("AI_MODEL", "").strip()

    CORS_ORIGINS: list[str] = [
        origin.strip()
        for origin in os.getenv(
            "AEGIS_CORS_ORIGINS",
            "http://localhost:5173,http://127.0.0.1:5173",
        ).split(",")
        if origin.strip()
    ]

    MAX_UPLOAD_BYTES: int = 25 * 1024 * 1024  # 25 MB MVP safety limit
    MAX_UPLOAD_STORAGE_BYTES: int = int(os.getenv("AEGIS_MAX_UPLOAD_STORAGE_BYTES", str(100 * 1024 * 1024)))
    UPLOAD_RETENTION_SECONDS: int = int(os.getenv("AEGIS_UPLOAD_RETENTION_SECONDS", "3600"))
    UPLOAD_RATE_LIMIT: int = int(os.getenv("AEGIS_UPLOAD_RATE_LIMIT", "10"))
    UPLOAD_RATE_WINDOW_SECONDS: int = int(os.getenv("AEGIS_UPLOAD_RATE_WINDOW_SECONDS", "3600"))
    WATCH_DIR: str = get_default_watch_dir()
    WATCH_DIRS: list[str] = get_default_watch_dirs()

    # Public cloud demo hardening (automatically enabled on Render or via AEGIS_PUBLIC_DEMO=true)
    IS_PUBLIC_DEMO: bool = (
        os.getenv("AEGIS_PUBLIC_DEMO", "").strip().lower() in ("1", "true", "yes")
        or os.getenv("RENDER", "").strip().lower() == "true"
    )
    ADMIN_TOKEN: str = os.getenv("AEGIS_ADMIN_TOKEN", "").strip()
    EXTENSION_ID: str = os.getenv("AEGIS_EXTENSION_ID", "").strip()

    @property
    def extension_origin_regex(self) -> str | None:
        if self.EXTENSION_ID:
            return rf"^chrome-extension://{re.escape(self.EXTENSION_ID)}$"
        return None

    @property
    def active_provider(self) -> str:
        if self.AI_PROVIDER == "rule_fallback":
            return "rule_fallback"
        if self.AI_PROVIDER == "adaption" and self.ADAPTION_API_KEY and self.ADAPTION_BASE_URL:
            return "adaption"
        if self.AI_PROVIDER == "openai_compat" and self.AI_API_KEY and self.AI_BASE_URL:
            return "openai_compat"
        if self.AI_PROVIDER == "auto":
            if self.ADAPTION_API_KEY and self.ADAPTION_BASE_URL:
                return "adaption"
            if self.AI_API_KEY and self.AI_BASE_URL:
                return "openai_compat"
        return "rule_fallback"


settings = Settings()
