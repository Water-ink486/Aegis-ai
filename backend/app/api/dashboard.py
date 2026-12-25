from __future__ import annotations

import logging
import threading
import time
import uuid
from pathlib import Path

from fastapi import APIRouter, BackgroundTasks, HTTPException

from app.config import QUARANTINE_DIR, settings
from app.db import get_conn
from app.schemas import DashboardResponse
from app.services.incident_service import list_incidents, run_incident_pipeline
from app.services.scanner.file_scanner import scan_file_path
from app.services.system_check import collect_windows_posture, get_latest_posture
from app.services.watcher import IGNORED_SUFFIXES, watcher_manager

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])
logger = logging.getLogger(__name__)
_quick_scan_jobs: dict[str, dict] = {}
_quick_scan_lock = threading.Lock()
_QUICK_SCAN_LIMIT = 5
_QUICK_SCAN_RETENTION_SECONDS = 900


def _build_dashboard(refresh_posture: bool = False) -> DashboardResponse:
    if refresh_posture:
        posture_score, checks, checked_at = collect_windows_posture()
    else:
        posture_score, checks, checked_at = get_latest_posture()

    with get_conn() as conn:
        rows = conn.execute(
            "SELECT risk_level, COUNT(*) AS cnt FROM incidents GROUP BY risk_level"
        ).fetchall()
        risk_counts = {level: 0 for level in ("safe", "low", "medium", "high", "critical")}
        for r in rows:
            risk_counts[r["risk_level"]] = int(r["cnt"])

        total_incidents = sum(risk_counts.values())
        open_high_risk = int(
            conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE status = 'open' AND risk_level IN ('high', 'critical')"
            ).fetchone()[0]
        )
        quarantine_count = int(
            conn.execute(
                "SELECT COUNT(*) FROM quarantine_items WHERE status = 'quarantined'"
            ).fetchone()[0]
        )
        injection_blocked = int(
            conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE prompt_injection = 1"
            ).fetchone()[0]
        )

    # Active open high-risk items reduce dashboard health score visibly (recovers immediately on quarantine!)
    adjusted_score = max(0, min(100, posture_score - min(45, open_high_risk * 12)))
    recent = list_incidents(limit=8)

    return DashboardResponse(
        health_score=adjusted_score,
        risk_counts=risk_counts,
        total_incidents=total_incidents,
        open_high_risk=open_high_risk,
        quarantine_count=quarantine_count,
        injection_blocked_count=injection_blocked,
        ai_provider=settings.active_provider,
        monitor_running=watcher_manager.is_running,
        watch_dir=watcher_manager.watch_dir,
        public_demo_mode=settings.IS_PUBLIC_DEMO,
        posture_checks=checks,
        recent_incidents=recent,
        last_checked_at=checked_at,
    )


@router.get("", response_model=DashboardResponse)
def get_dashboard() -> DashboardResponse:
    return _build_dashboard(refresh_posture=False)


@router.post("/refresh", response_model=DashboardResponse)
def refresh_dashboard() -> DashboardResponse:
    return _build_dashboard(refresh_posture=True)


def _update_quick_scan_job(job_id: str, **updates: object) -> None:
    with _quick_scan_lock:
        job = _quick_scan_jobs.get(job_id)
        if job is not None:
            job.update(updates)
            job["_updated_at"] = time.monotonic()


def _quick_scan_snapshot(job_id: str) -> dict:
    with _quick_scan_lock:
        job = _quick_scan_jobs.get(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="Quick check job not found or expired.")
        snapshot = {key: value for key, value in job.items() if not key.startswith("_")}
        started_at = job.get("_started_at")
        snapshot["elapsed_seconds"] = round(time.monotonic() - started_at, 1) if started_at else 0
        return snapshot


def _run_quick_scan_job(job_id: str) -> None:
    started_at = time.monotonic()
    _update_quick_scan_job(
        job_id,
        status="running",
        phase="discovering",
        _started_at=started_at,
    )
    try:
        watch_path = Path(watcher_manager.watch_dir)
        vault_root = QUARANTINE_DIR.resolve()
        candidates: list[Path] = []
        if watch_path.exists() and watch_path.is_dir():
            for entry in watch_path.iterdir():
                if not entry.is_file():
                    continue
                if entry.suffix.lower() in IGNORED_SUFFIXES:
                    continue
                if entry.name.startswith("~$") or entry.name.startswith("."):
                    continue
                if vault_root in entry.resolve().parents:
                    continue
                if entry.stat().st_size > settings.MAX_UPLOAD_BYTES:
                    continue
                candidates.append(entry)

        candidates.sort(key=lambda p: p.stat().st_mtime, reverse=True)
        candidates = candidates[:_QUICK_SCAN_LIMIT]
        _update_quick_scan_job(
            job_id,
            phase="scanning" if candidates else "posture",
            total_files=len(candidates),
        )

        scanned = 0
        threats = 0
        errors: list[str] = []
        for index, path in enumerate(candidates, start=1):
            _update_quick_scan_job(job_id, current_file=path.name)
            try:
                evidence = scan_file_path(path)
                incident = run_incident_pipeline(evidence, source="quick_scan")
                scanned += 1
                if incident.risk_level in ("medium", "high", "critical"):
                    threats += 1
            except Exception as exc:
                logger.exception("Quick scan failed for %s", path.name)
                errors.append(f"{path.name}: {type(exc).__name__}")
            _update_quick_scan_job(
                job_id,
                completed_files=index,
                scanned_files=scanned,
                threats_found=threats,
                error_count=len(errors),
                errors=errors[-5:],
            )

        _update_quick_scan_job(job_id, phase="posture", current_file="")
        _build_dashboard(refresh_posture=True)
        _update_quick_scan_job(job_id, status="completed", phase="complete")
    except Exception as exc:
        logger.exception("Quick scan job failed")
        _update_quick_scan_job(
            job_id,
            status="failed",
            phase="failed",
            error=f"System check failed ({type(exc).__name__}). Review server logs for details.",
            current_file="",
        )


@router.post("/quick-scan")
def quick_scan_watch_dir(background_tasks: BackgroundTasks) -> dict:
    """Start a quick check and return a job ID that can be polled for progress."""
    now = time.monotonic()
    with _quick_scan_lock:
        expired = [
            job_id for job_id, job in _quick_scan_jobs.items()
            if job.get("status") in ("completed", "failed")
            and now - job.get("_updated_at", now) > _QUICK_SCAN_RETENTION_SECONDS
        ]
        for job_id in expired:
            del _quick_scan_jobs[job_id]
        if any(job.get("status") in ("queued", "running") for job in _quick_scan_jobs.values()):
            raise HTTPException(status_code=409, detail="A quick check is already running.")

        job_id = uuid.uuid4().hex
        _quick_scan_jobs[job_id] = {
            "job_id": job_id,
            "status": "queued",
            "phase": "queued",
            "total_files": 0,
            "completed_files": 0,
            "scanned_files": 0,
            "threats_found": 0,
            "error_count": 0,
            "errors": [],
            "current_file": "",
            "error": "",
            "_started_at": 0,
            "_updated_at": now,
        }

    background_tasks.add_task(_run_quick_scan_job, job_id)
    return _quick_scan_snapshot(job_id)


@router.get("/quick-scan/{job_id}")
def get_quick_scan_status(job_id: str) -> dict:
    return _quick_scan_snapshot(job_id)
