from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.api import dashboard, guard, incidents, monitor, quarantine, review, scan, settings as settings_api
from app.config import SAMPLES_DIR, settings
from app.db import get_conn, get_setting, init_db, set_setting
from app.services.input_monitors import optional_input_monitor
from app.services.watcher import watcher_manager

STATIC_DIR = Path(__file__).resolve().parent / "static"


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    watcher_manager.attach_loop(asyncio.get_running_loop())
    saved_watch_folders = get_setting("watch_folders")
    saved_watch_dir = get_setting("watch_dir")
    if saved_watch_folders:
        try:
            watcher_manager.set_watch_dirs(saved_watch_folders)
        except Exception:
            pass
    elif saved_watch_dir:
        try:
            watcher_manager.set_watch_dir(saved_watch_dir)
        except Exception:
            pass
    # Auto-start Download/Folder Guard by default
    auto_watch = get_setting("auto_scan_downloads", True)
    if auto_watch:
        try:
            watcher_manager.start()
        except Exception:
            pass
    optional_input_monitor.start()
    yield
    optional_input_monitor.stop()
    watcher_manager.stop()


app = FastAPI(
    title="AEGIS AI — Autonomous AI Security System",
    description="Dual-layer Evidence Engine + bounded AI Brain + Prompt Injection defense + reversible Quarantine.",
    version="0.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_origin_regex=settings.extension_origin_regex,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def remember_ui_language(request: Request, call_next):
    requested_language = request.headers.get("x-aegis-language", "").lower()
    language = "en" if requested_language.startswith("en") else "zh" if requested_language.startswith("zh") else ""
    if language and request.url.path.startswith("/api/") and get_setting("ui_language") != language:
        set_setting("ui_language", language)
    return await call_next(request)


app.include_router(dashboard.router)
app.include_router(guard.router)
app.include_router(review.router)
app.include_router(scan.router)
app.include_router(incidents.router)
app.include_router(quarantine.router)
app.include_router(monitor.router)
app.include_router(settings_api.router)


@app.get("/api/health")
def health_check() -> dict:
    consent = bool(get_setting("cloud_ai_consent", False))
    db_ready = True
    try:
        with get_conn() as conn:
            conn.execute("SELECT 1").fetchone()
    except Exception:
        db_ready = False
    sample_count = len([p for p in SAMPLES_DIR.iterdir() if p.is_file()]) if SAMPLES_DIR.exists() else 0
    cloud_configured = settings.active_provider in ("adaption", "openai_compat")
    checks = {
        "backend": True,
        "database": db_ready,
        "watcher": watcher_manager.is_running,
        "deterministic_scanner": True,
        "demo_samples": sample_count > 0,
        "cloud_ai": bool(consent and cloud_configured),
    }
    return {
        "status": "ok",
        "service": "AEGIS AI",
        "cloud_ai_consent": consent,
        "ai_provider": settings.active_provider if consent else "rule_fallback",
        "monitor_running": watcher_manager.is_running,
        "public_demo_mode": settings.IS_PUBLIC_DEMO,
        "readiness": {
            "ready": db_ready and sample_count > 0 and checks["deterministic_scanner"],
            "checks": checks,
            "cloud_mode": "remote_ready" if consent and cloud_configured else "local_fallback",
        },
    }


if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    def serve_console():
        return FileResponse(str(STATIC_DIR / "index.html"))
