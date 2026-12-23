from __future__ import annotations

import tempfile
from pathlib import Path

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel

from app.config import settings
from app.db import get_setting, set_setting
from app.schemas import SettingsUpdateRequest
from app.services.autostart import is_autostart_enabled, set_autostart
from app.services.brain import test_ai_connection
from app.services.watcher import watcher_manager

router = APIRouter(prefix="/api/settings", tags=["settings"])


def _preset_folders() -> dict[str, str]:
    home = Path.home()
    return {
        "Downloads": str((home / "Downloads").resolve()),
        "Desktop": str((home / "Desktop").resolve()),
        "Documents": str((home / "Documents").resolve()),
        "Temp": str(Path(tempfile.gettempdir()).resolve()),
    }


@router.get("")
def get_settings() -> dict:
    watch_folders = get_setting("watch_folders", watcher_manager.watch_dirs)
    cloud_consent = bool(get_setting("cloud_ai_consent", False))
    return {
        "watch_dir": get_setting("watch_dir", watcher_manager.watch_dir),
        "watch_folders": watch_folders,
        "preset_folders": _preset_folders(),
        "allowlisted_domains": get_setting("allowlisted_domains", []),
        "auto_scan_downloads": get_setting("auto_scan_downloads", True),
        "cloud_ai_consent": cloud_consent,
        "cloud_ai_disclosure": [
            "同意雲端 AI 後，檔案掃描最多送出 8,000 字元的代表性文字節錄；常見信箱、電話、本機路徑與網址參數會先遮罩",
            "可疑網域與頁面結構摘要（不含使用者輸入的密碼內容）",
            "確定性規則證據明細（未經同意絕不送出任何資料至雲端）",
        ],
        "response_mode": get_setting("response_mode", "notify"),
        "notify_high_risk_only": bool(get_setting("notify_high_risk_only", False)),
        "clipboard_monitor_enabled": bool(get_setting("clipboard_monitor_enabled", False)),
        "usb_monitor_enabled": bool(get_setting("usb_monitor_enabled", False)),
        "autostart_enabled": is_autostart_enabled(),
        "active_ai_provider": settings.active_provider if cloud_consent else "rule_fallback",
        "adaption_configured": bool(settings.ADAPTION_API_KEY and settings.ADAPTION_BASE_URL),
        "public_demo_mode": settings.IS_PUBLIC_DEMO,
    }


@router.put("")
def update_settings(
    payload: SettingsUpdateRequest,
    x_admin_token: str | None = Header(default=None),
) -> dict:
    if settings.IS_PUBLIC_DEMO and (
        not settings.ADMIN_TOKEN or x_admin_token != settings.ADMIN_TOKEN
    ):
        raise HTTPException(
            status_code=403,
            detail="公開展示模式不允許修改伺服器設定（僅本機模式或帶管理金鑰可用）。",
        )
    if payload.watch_folders is not None:
        watcher_manager.set_watch_dirs(payload.watch_folders)
        set_setting("watch_folders", watcher_manager.watch_dirs)
        set_setting("watch_dir", watcher_manager.watch_dir)
    elif payload.watch_dir is not None and payload.watch_dir.strip():
        clean_dir = payload.watch_dir.strip()
        watcher_manager.set_watch_dir(clean_dir)
        set_setting("watch_folders", watcher_manager.watch_dirs)
        set_setting("watch_dir", watcher_manager.watch_dir)

    if payload.allowlisted_domains is not None:
        cleaned = sorted({d.strip().lower() for d in payload.allowlisted_domains if d.strip()})
        set_setting("allowlisted_domains", cleaned)
    if payload.auto_scan_downloads is not None:
        set_setting("auto_scan_downloads", bool(payload.auto_scan_downloads))
    if payload.cloud_ai_consent is not None:
        set_setting("cloud_ai_consent", bool(payload.cloud_ai_consent))
    if payload.response_mode is not None:
        set_setting("response_mode", payload.response_mode)
    if payload.notify_high_risk_only is not None:
        set_setting("notify_high_risk_only", bool(payload.notify_high_risk_only))
    if payload.clipboard_monitor_enabled is not None:
        set_setting("clipboard_monitor_enabled", bool(payload.clipboard_monitor_enabled))
    if payload.usb_monitor_enabled is not None:
        set_setting("usb_monitor_enabled", bool(payload.usb_monitor_enabled))
    return get_settings()


class AutostartRequest(BaseModel):
    enabled: bool
    consent: bool = False


@router.post("/autostart")
def update_autostart(payload: AutostartRequest) -> dict:
    if settings.IS_PUBLIC_DEMO:
        raise HTTPException(status_code=403, detail="公開展示模式不支援修改開機啟動項。")
    enabled, msg = set_autostart(payload.enabled, consent=payload.consent)
    if payload.enabled and not payload.consent:
        raise HTTPException(status_code=400, detail=msg)
    return {"ok": True, "autostart_enabled": enabled, "message": msg}


@router.post("/test-ai")
def test_ai() -> dict:
    return test_ai_connection()
