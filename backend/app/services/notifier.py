from __future__ import annotations

import platform
import subprocess
import threading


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


def notify_threat(title: str, message: str) -> None:
    """Send a non-blocking local desktop alert for medium/high/critical findings."""
    if platform.system().lower() != "windows":
        return
    threading.Thread(target=_show_windows_toast, args=(title, message), daemon=True).start()
