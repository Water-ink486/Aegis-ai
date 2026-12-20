from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter

from app.config import QUARANTINE_DIR, settings
from app.db import get_conn
from app.schemas import DashboardResponse
from app.services.incident_service import list_incidents, run_incident_pipeline
from app.services.scanner.file_scanner import scan_file_path
from app.services.system_check import collect_windows_posture, get_latest_posture
from app.services.watcher import IGNORED_SUFFIXES, watcher_manager

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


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


@router.post("/quick-scan")
def quick_scan_watch_dir() -> dict:
    """Refresh host posture and scan up to 5 newest files in the watched folder."""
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
    scanned = 0
    threats = 0
    for p in candidates[:5]:
        try:
            ev = scan_file_path(p)
            inc = run_incident_pipeline(ev, source="quick_scan")
            scanned += 1
            if inc.risk_level in ("medium", "high", "critical"):
                threats += 1
        except Exception:
            pass

    dash = _build_dashboard(refresh_posture=True)
    return {
        "scanned_files": scanned,
        "threats_found": threats,
        "watch_dir": str(watch_path),
        "dashboard": dash.model_dump(),
    }
