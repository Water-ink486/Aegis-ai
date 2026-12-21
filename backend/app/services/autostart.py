from __future__ import annotations

import platform
import subprocess
from pathlib import Path

from app.config import PROJECT_ROOT

RUN_REG_PATH = r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
RUN_VALUE_NAME = "AEGIS_AI"


def is_autostart_enabled() -> bool:
    if platform.system().lower() != "windows":
        return False
    cmd = (
        f"try {{ $v = Get-ItemPropertyValue -Path '{RUN_REG_PATH}' -Name '{RUN_VALUE_NAME}' -ErrorAction Stop; "
        "if ($v) { '1' } else { '0' } } catch { '0' }"
    )
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return res.stdout.strip() == "1"
    except Exception:
        return False


def set_autostart(enabled: bool, *, consent: bool = False) -> tuple[bool, str]:
    """Only writes to Windows Run registry when the user explicitly consents."""
    if platform.system().lower() != "windows":
        return False, "僅 Windows 支援開機自動啟動工作列常駐。"

    if enabled:
        if not consent:
            return False, "必須先取得使用者同意 (consent=true) 才能寫入開機啟動項。"
        tray_ps1 = (PROJECT_ROOT / "tray.ps1").resolve()
        value = f'powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{tray_ps1}"'
        escaped = value.replace("'", "''")
        cmd = f"Set-ItemProperty -Path '{RUN_REG_PATH}' -Name '{RUN_VALUE_NAME}' -Value '{escaped}'"
        msg = "已啟用開機自動啟動並常駐系統匣。"
    else:
        cmd = f"Remove-ItemProperty -Path '{RUN_REG_PATH}' -Name '{RUN_VALUE_NAME}' -ErrorAction SilentlyContinue"
        msg = "已移除開機自動啟動項目。"

    try:
        subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd],
            capture_output=True,
            timeout=5,
            check=False,
        )
        return is_autostart_enabled(), msg
    except Exception as exc:
        return is_autostart_enabled(), f"設定啟動項失敗：{exc}"
