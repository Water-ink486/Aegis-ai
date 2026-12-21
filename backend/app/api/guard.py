from __future__ import annotations

import ipaddress
from pathlib import Path
import threading
import time
from urllib.parse import urlparse

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, Field

from app.config import settings
from app.db import get_setting, set_setting
from app.schemas import EvidenceItem, ScanResultEvidence
from app.services.incident_service import run_incident_pipeline
from app.services.notifier import notify_threat
from app.services.policy import score_to_risk_level
from app.services.scanner.email_scanner import scan_email
from app.services.scanner.file_scanner import scan_file_path
from app.services.scanner.url_scanner import scan_url
from app.services.watcher import watcher_manager

router = APIRouter(prefix="/api/guard", tags=["guard"])

_state_lock = threading.Lock()
_recent_alerts: dict[str, float] = {}
_checked_count = 0
_blocked_count = 0


class GuardUrlRequest(BaseModel):
    url: str


class GuardDownloadRequest(BaseModel):
    filename: str
    file_path: str = ""
    url: str = ""
    referrer: str = ""


class GuardPageStructureRequest(BaseModel):
    url: str
    host: str = ""
    title: str = ""
    password_count: int = 0
    form_action_hosts: list[str] = Field(default_factory=list)
    has_urgency_text: bool = False


class TrustDomainRequest(BaseModel):
    domain: str


SECOND_LEVEL_TLDS = {
    "com.tw", "org.tw", "net.tw", "edu.tw", "gov.tw",
    "co.uk", "org.uk", "ac.uk", "co.jp", "ne.jp", "or.jp",
    "com.au", "com.cn", "com.hk", "co.kr", "com.sg",
}


def _base_domain(host: str) -> str:
    clean = host.strip().lower().rstrip(".")
    parts = [p for p in clean.split(".") if p]
    if len(parts) <= 2:
        return clean
    tail2 = ".".join(parts[-2:])
    if tail2 in SECOND_LEVEL_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return tail2


def _is_private_or_local_host(host: str) -> bool:
    clean = host.strip().lower()
    if not clean or clean in ("localhost",) or clean.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(clean)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return False


def _is_internal_url(url: str) -> bool:
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https"):
        return True
    host = (parsed.hostname or "").lower()
    return _is_private_or_local_host(host)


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


@router.post("/download")
def guard_completed_download(payload: GuardDownloadRequest) -> dict:
    """Called by browser extension chrome.downloads.onChanged when a download completes."""
    allowlist = get_setting("allowlisted_domains", [])
    source_url = (payload.url or payload.referrer or "").strip()
    url_evidence: list[EvidenceItem] = []
    url_score = 0
    if source_url and not _is_internal_url(source_url):
        url_scan = scan_url(source_url, allowlisted_domains=allowlist)
        url_score = url_scan.rule_score
        if url_score >= 25:
            url_evidence.append(
                EvidenceItem(
                    rule_id="DOWNLOAD_SOURCE_URL_RISK",
                    category="download_source",
                    severity="high" if url_score >= 60 else "medium",
                    weight=min(40, max(18, url_score // 2)),
                    title="下載來源網址存在風險特徵",
                    detail=f"來源：{source_url[:120]}（網址風險 {url_score}/100）",
                )
            )

    target_path = Path(payload.file_path).expanduser().resolve() if payload.file_path else None
    if target_path and target_path.exists() and target_path.is_file() and target_path.stat().st_size <= settings.MAX_UPLOAD_BYTES:
        file_scan = scan_file_path(target_path)
        combined_ev = file_scan.evidence + url_evidence
        combined_score = min(100, file_scan.rule_score + sum(e.weight for e in url_evidence))
        merged = ScanResultEvidence(
            target_type="file",
            target_label=file_scan.target_label,
            target_path=file_scan.target_path,
            sha256=file_scan.sha256,
            rule_score=combined_score,
            prompt_injection=file_scan.prompt_injection,
            evidence=combined_ev,
            excerpt=file_scan.excerpt,
            metadata={**file_scan.metadata, "source_url": source_url},
        )
    else:
        merged = ScanResultEvidence(
            target_type="file",
            target_label=payload.filename,
            target_path=payload.file_path or None,
            rule_score=url_score,
            prompt_injection=False,
            evidence=url_evidence or [
                EvidenceItem(
                    rule_id="DOWNLOAD_COMPLETED_OK",
                    category="download",
                    severity="info",
                    weight=0,
                    title="瀏覽器下載已完成並通過來源檢查",
                    detail=f"檔案：{payload.filename}",
                )
            ],
            metadata={"source_url": source_url},
        )

    inc = run_incident_pipeline(merged, source="browser_download", source_url=source_url)
    watcher_manager.broadcast_incident(inc.model_dump())
    return inc.model_dump()


@router.post("/page-structure")
def guard_page_structure(payload: GuardPageStructureRequest) -> dict:
    """Analyze webpage structure when password fields exist (never collects actual typed passwords)."""
    parsed_host = (payload.host or urlparse(payload.url).hostname or "").lower()
    if payload.password_count <= 0 or _is_internal_url(payload.url) or _is_private_or_local_host(parsed_host):
        return {"flagged": False, "score": 0}

    allowlist = get_setting("allowlisted_domains", [])
    url_scan = scan_url(payload.url, allowlisted_domains=allowlist)
    host = (payload.host or str(url_scan.metadata.get("host") or "")).lower()
    if any(e.rule_id == "URL_ALLOWLISTED" for e in url_scan.evidence):
        return {"flagged": False, "score": 0, "allowlisted": True}

    evidence = list(url_scan.evidence)
    if payload.url.lower().startswith("http://"):
        evidence.append(
            EvidenceItem(
                rule_id="PAGE_PASSWORD_OVER_HTTP",
                category="page_structure",
                severity="critical",
                weight=55,
                title="未加密 HTTP 頁面包含密碼輸入欄",
                detail="在此輸入密碼可能遭網路監聽竊取，請立即離開。",
            )
        )

    page_base = _base_domain(host)
    cross_hosts = [
        h.lower() for h in payload.form_action_hosts
        if h and not _is_private_or_local_host(h) and _base_domain(h) != page_base
    ]
    if cross_hosts:
        evidence.append(
            EvidenceItem(
                rule_id="PAGE_CROSS_ORIGIN_FORM",
                category="page_structure",
                severity="high",
                weight=40,
                title="登入表單將密碼送往不同主網域",
                detail=f"目前主網域為 {page_base}，但表單提交目的地為 {', '.join(cross_hosts[:3])}。",
            )
        )

    if payload.has_urgency_text:
        evidence.append(
            EvidenceItem(
                rule_id="PAGE_LOGIN_URGENCY",
                category="page_structure",
                severity="medium",
                weight=20,
                title="登入頁面出現高風險催促或停權話術",
                detail="結合密碼輸入欄與帳號停權／限時警告為常見釣魚頁面結構。",
            )
        )

    score = min(100, sum(e.weight for e in evidence))
    if score < 40:
        return {"flagged": False, "score": score}

    scan = ScanResultEvidence(
        target_type="url",
        target_label=payload.url,
        sha256=url_scan.sha256,
        rule_score=score,
        prompt_injection=False,
        evidence=evidence,
        excerpt=f"Title: {payload.title[:120]} | Password fields: {payload.password_count}",
        metadata={
            "host": host,
            "page_structure": {
                "password_count": payload.password_count,
                "form_action_hosts": payload.form_action_hosts[:5],
                "has_urgency_text": payload.has_urgency_text,
            },
        },
    )
    inc = run_incident_pipeline(scan, source="page_structure")
    watcher_manager.broadcast_incident(inc.model_dump())
    return {
        "flagged": True,
        "score": inc.final_score,
        "risk_level": inc.risk_level,
        "summary": inc.ai_summary,
        "incident_id": inc.id,
        "host": host,
    }


class GuardWebmailRequest(BaseModel):
    subject: str = ""
    sender: str = ""
    body: str


@router.post("/webmail")
def guard_webmail(payload: GuardWebmailRequest) -> dict:
    """Scan opened Gmail/Outlook webmail and only persist to History if suspicious (score >= 40)."""
    if not payload.body.strip():
        return {"flagged": False, "score": 0}
    allowlist = get_setting("allowlisted_domains", [])
    scan = scan_email(
        subject=payload.subject,
        sender=payload.sender,
        body=payload.body,
        allowlisted_domains=allowlist,
    )
    if scan.rule_score < 40 and not scan.prompt_injection:
        return {"flagged": False, "score": scan.rule_score}
    inc = run_incident_pipeline(scan, source="webmail_guard")
    watcher_manager.broadcast_incident(inc.model_dump())
    return {"flagged": True, "incident": inc.model_dump()}
