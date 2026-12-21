from __future__ import annotations

import asyncio
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from app.config import QUARANTINE_DIR, settings
from app.services.incident_service import run_incident_pipeline
from app.services.scanner.file_scanner import scan_file_path

IGNORED_SUFFIXES = {
    ".tmp", ".part", ".crdownload", ".opdownload", ".download", ".quarantined",
}
TEMP_EXECUTABLE_AND_ARCHIVE_EXTS = {
    ".exe", ".dll", ".msi", ".bat", ".cmd", ".ps1", ".js", ".jse",
    ".vbs", ".vbe", ".hta", ".lnk", ".scr", ".zip", ".rar", ".7z",
}


def _wait_until_stable(path: Path, retries: int = 6, interval: float = 0.25) -> bool:
    """Wait until a newly downloaded file stops changing size and is non-empty."""
    last_size = -1
    for _ in range(retries):
        if not path.exists() or not path.is_file():
            return False
        try:
            size = path.stat().st_size
        except OSError:
            time.sleep(interval)
            continue
        if size > 0 and size == last_size:
            return True
        last_size = size
        time.sleep(interval)
    return path.exists() and path.is_file() and last_size > 0


class _DownloadEventHandler(FileSystemEventHandler):
    def __init__(self, on_event, temp_root: Path):
        super().__init__()
        self._on_event = on_event
        self._temp_root = temp_root
        self._recent: dict[str, float] = {}
        self._lock = threading.Lock()

    def _should_handle(self, path: Path) -> bool:
        if not path.exists() or not path.is_file():
            return False
        suffix = path.suffix.lower()
        if suffix in IGNORED_SUFFIXES:
            return False
        if path.name.startswith("~$") or path.name.startswith("."):
            return False
        resolved = path.resolve()
        vault_root = QUARANTINE_DIR.resolve()
        if vault_root in resolved.parents:
            return False

        # Performance rule: inside Temp, only scan newly created executables and archives
        if self._temp_root in resolved.parents or self._temp_root == resolved.parent:
            if suffix not in TEMP_EXECUTABLE_AND_ARCHIVE_EXTS:
                return False

        now = time.monotonic()
        key = str(resolved)
        with self._lock:
            last = self._recent.get(key)
            if last is not None and (now - last) < 4.0:
                return False
            self._recent[key] = now
        return True

    def _process(self, event_path: str) -> None:
        path = Path(event_path)
        if not self._should_handle(path):
            return
        try:
            if not _wait_until_stable(path):
                return
            scan = scan_file_path(path)
            incident = run_incident_pipeline(scan, source="watchdog")
            self._on_event(incident.model_dump())
        except Exception:
            pass

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            threading.Thread(target=self._process, args=(event.src_path,), daemon=True).start()

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory and getattr(event, "dest_path", None):
            threading.Thread(target=self._process, args=(event.dest_path,), daemon=True).start()


class FolderWatcherManager:
    def __init__(self) -> None:
        self._observer: Observer | None = None
        self._watch_dirs: list[str] = list(settings.WATCH_DIRS)
        self._loop: asyncio.AbstractEventLoop | None = None
        self._subscribers: set[asyncio.Queue[dict[str, Any]]] = set()
        self._lock = threading.Lock()

    def attach_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    @property
    def is_running(self) -> bool:
        return self._observer is not None and self._observer.is_alive()

    @property
    def watch_dir(self) -> str:
        return self._watch_dirs[0] if self._watch_dirs else settings.WATCH_DIR

    @property
    def watch_dirs(self) -> list[str]:
        return list(self._watch_dirs)

    def set_watch_dir(self, path_str: str) -> None:
        self.set_watch_dirs([path_str])

    def set_watch_dirs(self, paths: list[str]) -> None:
        cleaned: list[str] = []
        for p in paths:
            s = p.strip()
            if not s:
                continue
            target = Path(s).expanduser().resolve()
            target.mkdir(parents=True, exist_ok=True)
            if str(target) not in cleaned:
                cleaned.append(str(target))
        if not cleaned:
            return
        was_running = self.is_running
        if was_running:
            self.stop()
        self._watch_dirs = cleaned
        if was_running:
            self.start()

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=50)
        with self._lock:
            self._subscribers.add(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue[dict[str, Any]]) -> None:
        with self._lock:
            self._subscribers.discard(queue)

    def broadcast_incident(self, payload: dict[str, Any]) -> None:
        """Broadcast any real-time incident (Download Guard or Browser Guard) over SSE."""
        loop = self._loop
        if loop is None or loop.is_closed():
            return
        with self._lock:
            targets = list(self._subscribers)
        for q in targets:
            loop.call_soon_threadsafe(self._safe_put, q, payload)

    @staticmethod
    def _safe_put(queue: asyncio.Queue[dict[str, Any]], payload: dict[str, Any]) -> None:
        try:
            queue.put_nowait(payload)
        except asyncio.QueueFull:
            pass

    def start(self) -> bool:
        if self.is_running:
            return True
        temp_root = Path(tempfile.gettempdir()).resolve()
        handler = _DownloadEventHandler(self.broadcast_incident, temp_root=temp_root)
        observer = Observer()
        for folder in self._watch_dirs:
            target = Path(folder)
            target.mkdir(parents=True, exist_ok=True)
            observer.schedule(handler, str(target), recursive=True)
        observer.daemon = True
        observer.start()
        self._observer = observer
        return True

    def stop(self) -> None:
        if self._observer is not None:
            self._observer.stop()
            self._observer.join(timeout=3)
            self._observer = None


watcher_manager = FolderWatcherManager()
