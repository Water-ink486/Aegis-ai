from __future__ import annotations

import platform
import subprocess
import threading
import time

from app.db import get_setting

_notif_lock = threading.Lock()
_recent_notifs: dict[str, float] = {}
DEDUPE_WINDOW_SECONDS = 600.0  # 10 minutes per domain/target


def _show_windows_toast(title: str, message: str) -> None:
    safe_title = title.replace("'", "''")[:80]
    safe_msg = message.replace("'", "''")[:220]
    script = (
        "Add-Type -AssemblyName System.Windows.Forms; "
        "Add-Type -AssemblyName System.Drawing; "
        "$n = New-Object System.Windows.Forms.NotifyIcon; "
        "$n.Icon = [System.Drawing.SystemIcons]::Shield; "
        f"$n.BalloonTipTitle = '{safe_title}'; "
        f"$n.BalloonTipText = '{safe_msg}'; "
        "$n.BalloonTipIcon = 'Warning'; "
        "$n.Visible = $true; "
        "$n.ShowBalloonTip(5000); "
        "Start-Sleep -Seconds 6; "
        "$n.Dispose()"
    )
    try:
        subprocess.run(
            ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", script],
            capture_output=True,
            timeout=12,
        )
    except Exception:
        pass


def notify_threat(
    title: str,
    message: str,
    *,
    risk_level: str = "high",
    dedupe_key: str | None = None,
) -> bool:
    """
    Send a deduplicated, focus-mode-aware local desktop alert.
    Returns True if dispatched, False if suppressed by observe/focus/dedupe.
    """
    response_mode = str(get_setting("response_mode", "notify"))
    if response_mode == "observe":
        return False

    high_only = bool(get_setting("notify_high_risk_only", False))
    if high_only and risk_level not in ("high", "critical"):
        return False

    key = (dedupe_key or title).strip().lower()
    now = time.monotonic()
    with _notif_lock:
        last = _recent_notifs.get(key)
        if last is not None and (now - last) < DEDUPE_WINDOW_SECONDS:
            return False
        _recent_notifs[key] = now

    if platform.system().lower() != "windows":
        return False
    threading.Thread(target=_show_windows_toast, args=(title, message), daemon=True).start()
    return True
