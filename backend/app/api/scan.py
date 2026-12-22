from __future__ import annotations

import uuid
import time
import threading
from collections import defaultdict, deque
from pathlib import Path

from fastapi import APIRouter, File, HTTPException, Request, UploadFile

from app.config import SAMPLES_DIR, UPLOADS_DIR, settings
from app.db import get_setting
from app.schemas import (
    IncidentResponse,
    ScanEmailRequest,
    ScanFilePathRequest,
    ScanUrlRequest,
)
from app.services.incident_service import run_incident_pipeline
from app.services.scanner.email_scanner import parse_eml_bytes, scan_email
from app.services.scanner.file_scanner import scan_file_path
from app.services.scanner.url_scanner import scan_url

router = APIRouter(prefix="/api/scan", tags=["scan"])


def _request_language(request: Request) -> str:
    return "en" if request.headers.get("x-aegis-language", "").lower().startswith("en") else "zh"

_upload_attempts: dict[str, deque[float]] = defaultdict(deque)
_upload_lock = threading.Lock()
_last_attempts_cleanup = 0.0


def _check_upload_rate(ip: str) -> None:
    global _last_attempts_cleanup
    now = time.monotonic()
    with _upload_lock:
        if now - _last_attempts_cleanup >= min(60.0, settings.UPLOAD_RATE_WINDOW_SECONDS):
            cutoff = now - settings.UPLOAD_RATE_WINDOW_SECONDS
            for old_ip, old_attempts in list(_upload_attempts.items()):
                while old_attempts and old_attempts[0] <= cutoff:
                    old_attempts.popleft()
                if not old_attempts:
                    del _upload_attempts[old_ip]
            _last_attempts_cleanup = now
        attempts = _upload_attempts[ip]
        while attempts and now - attempts[0] >= settings.UPLOAD_RATE_WINDOW_SECONDS:
            attempts.popleft()
        if len(attempts) >= settings.UPLOAD_RATE_LIMIT:
            raise HTTPException(status_code=429, detail="上傳次數過多，請稍後再試。")
        attempts.append(now)


def _cleanup_uploads() -> None:
    """Remove expired uploads, then evict oldest files until storage is under its cap."""
    UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
    now = time.time()
    files = sorted((p for p in UPLOADS_DIR.iterdir() if p.is_file()), key=lambda p: p.stat().st_mtime)
    for path in files:
        try:
            if now - path.stat().st_mtime > settings.UPLOAD_RETENTION_SECONDS:
                path.unlink()
        except OSError:
            continue
    files = sorted((p for p in UPLOADS_DIR.iterdir() if p.is_file()), key=lambda p: p.stat().st_mtime)
    total = sum(p.stat().st_size for p in files)
    for path in files:
        if total <= settings.MAX_UPLOAD_STORAGE_BYTES:
            break
        try:
            size = path.stat().st_size
            path.unlink()
            total -= size
        except OSError:
            continue


@router.post("/file", response_model=IncidentResponse)
async def scan_uploaded_file(request: Request, file: UploadFile = File(...)) -> IncidentResponse:
    _check_upload_rate(request.client.host if request.client else "unknown")
    filename = Path(file.filename or "unnamed_upload.bin").name
    if filename.lower().endswith(".eml"):
        data = await file.read(settings.MAX_UPLOAD_BYTES + 1)
        if len(data) > settings.MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="檔案超過 25MB MVP 掃描上限")
        allowlist = get_setting("allowlisted_domains", [])
        subj, sender, body, hdrs = parse_eml_bytes(data)
        scan = scan_email(
            subject=subj or filename,
            sender=sender,
            body=body,
            allowlisted_domains=allowlist,
            headers=hdrs,
        )
        return run_incident_pipeline(scan, source="scan_eml", language=_request_language(request))

    # Stream to disk in bounded chunks; file scanner then hashes it incrementally.
    _cleanup_uploads()
    safe_name = f"{uuid.uuid4().hex[:8]}_{filename}"
    saved_path = (UPLOADS_DIR / safe_name).resolve()
    total = 0
    try:
        with saved_path.open("wb") as output:
            while chunk := await file.read(1024 * 1024):
                total += len(chunk)
                if total > settings.MAX_UPLOAD_BYTES:
                    raise HTTPException(status_code=413, detail="檔案超過 25MB MVP 掃描上限")
                if total > settings.MAX_UPLOAD_STORAGE_BYTES:
                    raise HTTPException(status_code=413, detail="檔案超過上傳儲存空間上限")
                output.write(chunk)
        _cleanup_uploads()
        scan = scan_file_path(saved_path)
    except Exception:
        saved_path.unlink(missing_ok=True)
        raise
    return run_incident_pipeline(scan, source="scan_file", language=_request_language(request))


@router.post("/file-path", response_model=IncidentResponse)
def scan_local_file(payload: ScanFilePathRequest, request: Request) -> IncidentResponse:
    path = Path(payload.path).expanduser().resolve()
    if settings.IS_PUBLIC_DEMO:
        samples_root = SAMPLES_DIR.resolve()
        if samples_root not in path.parents:
            raise HTTPException(
                status_code=403,
                detail="公開展示模式僅允許掃描內建 samples/ 測試樣本或使用檔案上傳。",
            )
    if not path.exists() or not path.is_file():
        raise HTTPException(status_code=404, detail=f"找不到檔案：{path}")
    if path.stat().st_size > settings.MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="檔案超過 25MB MVP 掃描上限")
    scan = scan_file_path(path)
    return run_incident_pipeline(scan, source="scan_file", language=_request_language(request))


@router.post("/url", response_model=IncidentResponse)
def scan_url_endpoint(payload: ScanUrlRequest, request: Request) -> IncidentResponse:
    if not payload.url.strip():
        raise HTTPException(status_code=400, detail="請輸入要掃描的網址")
    allowlist = get_setting("allowlisted_domains", [])
    scan = scan_url(payload.url, allowlisted_domains=allowlist, network_check=True)
    return run_incident_pipeline(scan, source="scan_url", language=_request_language(request))


@router.post("/email", response_model=IncidentResponse)
def scan_email_endpoint(payload: ScanEmailRequest, request: Request) -> IncidentResponse:
    if not payload.body.strip():
        raise HTTPException(status_code=400, detail="請輸入要分析的郵件內容")
    allowlist = get_setting("allowlisted_domains", [])
    scan = scan_email(
        subject=payload.subject,
        sender=payload.sender,
        body=payload.body,
        allowlisted_domains=allowlist,
    )
    return run_incident_pipeline(scan, source="scan_email", language=_request_language(request))


@router.get("/samples")
def list_demo_samples() -> list[dict[str, str]]:
    """List harmless built-in sample files for quick one-click demos."""
    items: list[dict[str, str]] = []
    if SAMPLES_DIR.exists():
        for p in sorted(SAMPLES_DIR.iterdir()):
            if p.is_file():
                items.append({"name": p.name, "path": str(p.resolve()), "size": str(p.stat().st_size)})
    return items
