from __future__ import annotations

import hashlib
import platform
import re
import subprocess
import threading
import time
from pathlib import Path

from app.db import get_setting
from app.schemas import EvidenceItem, ScanResultEvidence
from app.services.incident_service import run_incident_pipeline
from app.services.scanner.file_scanner import EXECUTABLE_EXTENSIONS, scan_file_path
from app.services.scanner.url_scanner import SHORTENERS, scan_url
from app.services.watcher import watcher_manager

CLIPBOARD_SUSPICIOUS_RE = re.compile(
    r"(?i)(?:powershell(?:\.exe)?\s+.*(?:-enc|frombase64string|iex|invoke-expression|irm\s+http)|certutil\s+-urlcache|bitsadmin|mshta\s+http)"
)
URL_IN_TEXT_RE = re.compile(r"https?://[^\s<>\")']+", flags=re.IGNORECASE)


def _run_ps(command: str, timeout: int = 4) -> str:
    if platform.system().lower() != "windows":
        return ""
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", command],
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
        )
        return res.stdout.strip() if res.returncode == 0 else ""
    except Exception:
        return ""


class OptionalInputMonitor:
    """Opt-in Clipboard & USB removable-drive monitor (both default OFF; require explicit user toggle)."""

    def __init__(self) -> None:
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_clip_hash: str = ""
        self._known_usb_drives: set[str] = set()

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._known_usb_drives = self._list_usb_drives()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None

    @staticmethod
    def _list_usb_drives() -> set[str]:
        out = _run_ps(
            "Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=2' | Select-Object -ExpandProperty DeviceID"
        )
        return {line.strip() for line in out.splitlines() if line.strip()}

    def _check_clipboard(self) -> None:
        if not bool(get_setting("clipboard_monitor_enabled", False)):
            return
        text = _run_ps("Get-Clipboard -Raw")
        if not text or len(text) > 4000:
            return
        digest = hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()
        if digest == self._last_clip_hash:
            return
        self._last_clip_hash = digest

        if CLIPBOARD_SUSPICIOUS_RE.search(text):
            scan = ScanResultEvidence(
                target_type="file",
                target_label="Clipboard Command Snippet",
                sha256=digest,
                rule_score=78,
                prompt_injection=False,
                evidence=[
                    EvidenceItem(
                        rule_id="CLIPBOARD_SUSPICIOUS_CMD",
                        category="clipboard",
                        severity="high",
                        weight=78,
                        title="剪貼簿偵測到高風險系統執行指令",
                        detail="偵測到常見於「假驗證 / ClickFix」誘騙貼上執行的 PowerShell / Certutil 指令。",
                    )
                ],
                excerpt=text[:300],
            )
            inc = run_incident_pipeline(scan, source="clipboard_guard")
            watcher_manager.broadcast_incident(inc.model_dump())
            return

        for url in URL_IN_TEXT_RE.findall(text)[:2]:
            res = scan_url(url)
            host = str(res.metadata.get("host") or "")
            if host in SHORTENERS or res.rule_score >= 40:
                inc = run_incident_pipeline(res, source="clipboard_guard")
                watcher_manager.broadcast_incident(inc.model_dump())
                break

    def _check_usb(self) -> None:
        if not bool(get_setting("usb_monitor_enabled", False)):
            return
        current = self._list_usb_drives()
        added = current - self._known_usb_drives
        self._known_usb_drives = current
        for drive in added:
            root = Path(f"{drive}\\")
            if not root.exists():
                continue
            scanned = 0
            try:
                for entry in root.iterdir():
                    if scanned >= 10:
                        break
                    if entry.is_file() and entry.suffix.lower() in EXECUTABLE_EXTENSIONS:
                        if entry.stat().st_size <= 25 * 1024 * 1024:
                            scan = scan_file_path(entry)
                            inc = run_incident_pipeline(scan, source="usb_guard")
                            watcher_manager.broadcast_incident(inc.model_dump())
                            scanned += 1
            except Exception:
                continue

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self._check_clipboard()
                self._check_usb()
            except Exception:
                pass
            self._stop_event.wait(3.0)


optional_input_monitor = OptionalInputMonitor()
