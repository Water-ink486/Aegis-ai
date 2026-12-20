from __future__ import annotations

from fastapi import APIRouter, Header, HTTPException

from app.config import settings
from app.db import get_setting, set_setting
from app.schemas import SettingsUpdateRequest
from app.services.brain import test_ai_connection
from app.services.watcher import watcher_manager

router = APIRouter(prefix="/api/settings", tags=["settings"])


@router.get("")
def get_settings() -> dict:
    return {
        "watch_dir": get_setting("watch_dir", watcher_manager.watch_dir),
        "allowlisted_domains": get_setting("allowlisted_domains", []),
        "auto_scan_downloads": get_setting("auto_scan_downloads", False),
        "active_ai_provider": settings.active_provider,
        "adaption_configured": bool(settings.ADAPTION_API_KEY and settings.ADAPTION_BASE_URL),
        "public_demo_mode": settings.IS_PUBLIC_DEMO,
    }


@router.put("")
def update_settings(
    payload: SettingsUpdateRequest,
    x_admin_token: str | None = Header(default=None),
) -> dict:
    if payload.watch_dir is not None and payload.watch_dir.strip():
        if settings.IS_PUBLIC_DEMO and (
            not settings.ADMIN_TOKEN or x_admin_token != settings.ADMIN_TOKEN
        ):
            raise HTTPException(
                status_code=403,
                detail="公開展示模式不允許變更伺服器監控資料夾路徑。",
            )
        clean_dir = payload.watch_dir.strip()
        watcher_manager.set_watch_dir(clean_dir)
        set_setting("watch_dir", watcher_manager.watch_dir)
    if payload.allowlisted_domains is not None:
        cleaned = sorted({d.strip().lower() for d in payload.allowlisted_domains if d.strip()})
        set_setting("allowlisted_domains", cleaned)
    if payload.auto_scan_downloads is not None:
        set_setting("auto_scan_downloads", bool(payload.auto_scan_downloads))
    return get_settings()


@router.post("/test-ai")
def test_ai() -> dict:
    return test_ai_connection()
