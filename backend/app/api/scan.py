from __future__ import annotations

import uuid
from pathlib import Path

from fastapi import APIRouter, File, HTTPException, UploadFile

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
from app.services.scanner.file_scanner import scan_file_bytes, scan_file_path
from app.services.scanner.url_scanner import scan_url

router = APIRouter(prefix="/api/scan", tags=["scan"])


@router.post("/file", response_model=IncidentResponse)
async def scan_uploaded_file(file: UploadFile = File(...)) -> IncidentResponse:
    filename = Path(file.filename or "unnamed_upload.bin").name
    data = await file.read()
    if len(data) > settings.MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="檔案超過 25MB MVP 掃描上限")

    if filename.lower().endswith(".eml"):
        allowlist = get_setting("allowlisted_domains", [])
        subj, sender, body, hdrs = parse_eml_bytes(data)
        scan = scan_email(
            subject=subj or filename,
            sender=sender,
            body=body,
            allowlisted_domains=allowlist,
            headers=hdrs,
        )
        return run_incident_pipeline(scan, source="scan_eml")

    # Save uploaded copy inside controlled uploads/ directory so user can demo quarantine & restore safely
    safe_name = f"{uuid.uuid4().hex[:8]}_{filename}"
    saved_path = (UPLOADS_DIR / safe_name).resolve()
    saved_path.write_bytes(data)

    scan = scan_file_bytes(filename, data, file_path=str(saved_path))
    return run_incident_pipeline(scan, source="scan_file")


@router.post("/file-path", response_model=IncidentResponse)
def scan_local_file(payload: ScanFilePathRequest) -> IncidentResponse:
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
    return run_incident_pipeline(scan, source="scan_file")


@router.post("/url", response_model=IncidentResponse)
def scan_url_endpoint(payload: ScanUrlRequest) -> IncidentResponse:
    if not payload.url.strip():
        raise HTTPException(status_code=400, detail="請輸入要掃描的網址")
    allowlist = get_setting("allowlisted_domains", [])
    scan = scan_url(payload.url, allowlisted_domains=allowlist, network_check=True)
    return run_incident_pipeline(scan, source="scan_url")


@router.post("/email", response_model=IncidentResponse)
def scan_email_endpoint(payload: ScanEmailRequest) -> IncidentResponse:
    if not payload.body.strip():
        raise HTTPException(status_code=400, detail="請輸入要分析的郵件內容")
    allowlist = get_setting("allowlisted_domains", [])
    scan = scan_email(
        subject=payload.subject,
        sender=payload.sender,
        body=payload.body,
        allowlisted_domains=allowlist,
    )
    return run_incident_pipeline(scan, source="scan_email")


@router.get("/samples")
def list_demo_samples() -> list[dict[str, str]]:
    """List harmless built-in sample files for quick one-click demos."""
    items: list[dict[str, str]] = []
    if SAMPLES_DIR.exists():
        for p in sorted(SAMPLES_DIR.iterdir()):
            if p.is_file():
                items.append({"name": p.name, "path": str(p.resolve()), "size": str(p.stat().st_size)})
    return items
