from __future__ import annotations

import threading
import time
from urllib.parse import urlparse

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel

from app.config import settings
from app.db import get_setting, set_setting
from app.services.incident_service import run_incident_pipeline
from app.services.notifier import notify_threat
from app.services.policy import score_to_risk_level
from app.services.scanner.url_scanner import scan_url
from app.services.watcher import watcher_manager

router = APIRouter(prefix="/api/guard", tags=["guard"])

_state_lock = threading.Lock()
_recent_alerts: dict[str, float] = {}
_checked_count = 0
_blocked_count = 0


class GuardUrlRequest(BaseModel):
    url: str


class TrustDomainRequest(BaseModel):
    domain: str


def _is_internal_url(url: str) -> bool:
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https"):
        return True
    host = (parsed.hostname or "").lower()
    return host in ("localhost", "127.0.0.1", "0.0.0.0", "::1", "")


@router.get("/status")
def guard_status() -> dict:
    with _state_lock:
        checked = _checked_count
        blocked = _blocked_count
    return {
        "active": True,
        "checked_urls": checked,
        "blocked_urls": blocked,
        "download_guard_running": watcher_manager.is_running,
        "watch_dir": watcher_manager.watch_dir,
    }


@router.post("/url")
def check_opened_url(payload: GuardUrlRequest) -> dict:
    """Fast real-time check called by the AEGIS Browser Extension when opening any webpage."""
    global _checked_count, _blocked_count
    raw_url = payload.url.strip()
    if not raw_url:
        raise HTTPException(status_code=400, detail="URL cannot be empty")

    if _is_internal_url(raw_url):
        return {
            "url": raw_url,
            "host": urlparse(raw_url).hostname or "",
            "score": 0,
            "risk_level": "safe",
            "blocked": False,
            "allowlisted": True,
            "summary": "Local or browser internal page — skipped.",
            "reasons": [],
            "incident_id": None,
        }

    allowlist = get_setting("allowlisted_domains", [])
    scan = scan_url(raw_url, allowlisted_domains=allowlist)
    host = str(scan.metadata.get("host") or "")
    allowlisted = any(e.rule_id == "URL_ALLOWLISTED" for e in scan.evidence)
    score = scan.rule_score
    risk_level = score_to_risk_level(score)
    blocked = score >= 65
    non_info = [e for e in scan.evidence if e.severity != "info"]
    reasons = [e.title for e in non_info[:4]]

    with _state_lock:
        _checked_count += 1
        if blocked:
            _blocked_count += 1

    incident_id: str | None = None
    # Only persist suspicious sites (medium/high/critical) so normal browsing never spams History!
    if score >= 40:
        now = time.monotonic()
        should_record = False
        with _state_lock:
            last = _recent_alerts.get(raw_url)
            if last is None or (now - last) > 300.0:  # 5-minute dedupe window
                _recent_alerts[raw_url] = now
                should_record = True
        if should_record:
            inc = run_incident_pipeline(scan, source="browser_guard")
            incident_id = inc.id
            watcher_manager.broadcast_incident(inc.model_dump())
            if blocked:
                notify_threat(
                    "AEGIS AI 已攔截高風險網頁",
                    f"{host or raw_url[:60]}（風險 {inc.final_score}/100）",
                )

    summary = (
        f"偵測到高風險網址特徵（{score}/100），已建議攔截並返回安全頁面。"
        if blocked
        else f"此網址存在中度可疑訊號（{score}/100），請留意勿輸入帳密。"
        if score >= 40
        else "已加入信任白名單。"
        if allowlisted
        else "未發現明顯釣魚網址特徵。"
    )

    return {
        "url": scan.target_label,
        "host": host,
        "score": score,
        "risk_level": risk_level,
        "blocked": blocked,
        "allowlisted": allowlisted,
        "summary": summary,
        "reasons": reasons,
        "incident_id": incident_id,
    }


@router.post("/trust")
def trust_domain(
    payload: TrustDomainRequest,
    x_admin_token: str | None = Header(default=None),
) -> dict:
    """Allow the user to trust a domain directly from the browser extension warning page/popup."""
    if settings.IS_PUBLIC_DEMO and (not settings.ADMIN_TOKEN or x_admin_token != settings.ADMIN_TOKEN):
        raise HTTPException(
            status_code=403,
            detail="公開展示模式已保護信任白名單（僅本機模式或帶管理金鑰可修改）。",
        )
    raw = payload.domain.strip().lower()
    if "://" in raw:
        raw = (urlparse(raw).hostname or "").lower()
    if not raw or "." not in raw:
        raise HTTPException(status_code=400, detail="無效的網域名稱")

    current = set(get_setting("allowlisted_domains", []))
    current.add(raw)
    updated = sorted(current)
    set_setting("allowlisted_domains", updated)
    return {"ok": True, "domain": raw, "allowlisted_domains": updated}
