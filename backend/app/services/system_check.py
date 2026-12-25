from __future__ import annotations

import json
import platform
import subprocess
from typing import Any

from app.db import get_conn, utc_now_iso
from app.schemas import PostureCheckItem


def _run_ps(command: str, timeout: int = 8) -> tuple[bool, str]:
    try:
        completed = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", command],
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
        )
        if completed.returncode != 0:
            return False, (completed.stderr or completed.stdout).strip()
        return True, completed.stdout.strip()
    except Exception as exc:
        return False, str(exc)


def collect_windows_posture() -> tuple[int, list[PostureCheckItem], str]:
    """Read-only host posture inspection. Never modifies OS settings."""
    checks: list[PostureCheckItem] = []
    score = 100
    is_windows = platform.system().lower() == "windows"

    if not is_windows:
        checks.append(
            PostureCheckItem(
                id="os_platform",
                label="作業系統相容性",
                status="unavailable",
                detail=f"目前系統為 {platform.system()}，Windows 專屬安全檢查已略過。",
                score_impact=0,
            )
        )
        now = utc_now_iso()
        return score, checks, now

    # 1. Windows Defender Real-Time Protection (read-only)
    ok, out = _run_ps(
        "try { $s = Get-MpComputerStatus; "
        "@{RealTime=$s.RealTimeProtectionEnabled; Antivirus=$s.AntivirusEnabled; SigAge=$s.AntivirusSignatureAge} | ConvertTo-Json -Compress "
        "} catch { 'UNAVAILABLE' }"
    )
    if ok and out and out != "UNAVAILABLE":
        try:
            data = json.loads(out)
            rt = bool(data.get("RealTime"))
            av = bool(data.get("Antivirus"))
            sig_age = int(data.get("SigAge") or 0)
            if rt and av:
                detail = f"即時防護與防毒引擎已啟用（病毒碼更新：{sig_age} 天前）。"
                status = "ok" if sig_age <= 7 else "warning"
                impact = 0 if sig_age <= 7 else -8
                if sig_age > 7:
                    detail += " 建議更新病毒碼。"
            else:
                av_ok, av_out = _run_ps(
                    "try { @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct "
                    "-ErrorAction Stop | Select-Object -ExpandProperty displayName) | ConvertTo-Json -Compress "
                    "} catch { 'UNAVAILABLE' }"
                )
                registered_products: list[str] = []
                if av_ok and av_out and av_out != "UNAVAILABLE":
                    try:
                        parsed_products = json.loads(av_out)
                        if isinstance(parsed_products, str):
                            registered_products = [parsed_products]
                        elif isinstance(parsed_products, list):
                            registered_products = parsed_products
                    except (TypeError, json.JSONDecodeError):
                        registered_products = []
                third_party = [
                    str(name) for name in registered_products
                    if isinstance(name, str) and "defender" not in name.lower()
                ]
                if third_party:
                    detail = (
                        f"Windows Defender 即時防護未啟用；安全中心已登記第三方防毒："
                        f"{', '.join(third_party)}。AEGIS 無法驗證其即時防護狀態。"
                    )
                    status, impact = "warning", 0
                else:
                    detail = "Windows Defender 即時防護或防毒引擎處於關閉狀態！"
                    status, impact = "critical", -30
            score += impact
            checks.append(
                PostureCheckItem(
                    id="windows_defender",
                    label="Windows Defender 即時防護",
                    status=status,
                    detail=detail,
                    score_impact=impact,
                )
            )
        except Exception:
            checks.append(
                PostureCheckItem(
                    id="windows_defender",
                    label="Windows Defender 即時防護",
                    status="unavailable",
                    detail="無法解析 Defender 狀態資訊。",
                    score_impact=0,
                )
            )
    else:
        checks.append(
            PostureCheckItem(
                id="windows_defender",
                label="Windows Defender 即時防護",
                status="unavailable",
                detail="未取得權限或目前使用其他防毒軟體。",
                score_impact=0,
            )
        )

    # 2. Windows Firewall profiles (read-only)
    ok, out = _run_ps(
        "try { Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Json -Compress } catch { 'UNAVAILABLE' }"
    )
    if ok and out and out != "UNAVAILABLE":
        try:
            parsed = json.loads(out)
            profiles = parsed if isinstance(parsed, list) else [parsed]
            enabled_list = [p["Name"] for p in profiles if p.get("Enabled")]
            disabled_list = [p["Name"] for p in profiles if not p.get("Enabled")]
            if not disabled_list:
                status, impact = "ok", 0
                detail = f"所有防火牆設定檔均已啟用（{', '.join(enabled_list)}）。"
            elif len(disabled_list) < len(profiles):
                status, impact = "warning", -12
                detail = f"部分防火牆未啟用：{', '.join(disabled_list)}。"
            else:
                status, impact = "critical", -25
                detail = "Windows 防火牆全部關閉，建議立即檢查！"
            score += impact
            checks.append(
                PostureCheckItem(
                    id="windows_firewall",
                    label="Windows 防火牆狀態",
                    status=status,
                    detail=detail,
                    score_impact=impact,
                )
            )
        except Exception:
            checks.append(
                PostureCheckItem(
                    id="windows_firewall",
                    label="Windows 防火牆狀態",
                    status="unavailable",
                    detail="無法解析防火牆設定。",
                    score_impact=0,
                )
            )
    else:
        checks.append(
            PostureCheckItem(
                id="windows_firewall",
                label="Windows 防火牆狀態",
                status="unavailable",
                detail="無法讀取防火牆狀態。",
                score_impact=0,
            )
        )

    # 3. Current-user Startup Registry entries count (read-only)
    ok, out = _run_ps(
        "try { "
        "$items = Get-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -ErrorAction SilentlyContinue; "
        "if ($null -eq $items) { 0 } else { ($items.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }).Count } "
        "} catch { -1 }"
    )
    if ok and out.lstrip("-").isdigit():
        count = int(out)
        if count >= 0:
            if count <= 10:
                status, impact = "ok", 0
                detail = f"目前使用者開機啟動項共 {count} 個，數量正常。"
            elif count <= 18:
                status, impact = "warning", -6
                detail = f"開機啟動項達 {count} 個，建議檢視是否有不需要的常駐程式。"
            else:
                status, impact = "warning", -12
                detail = f"開機啟動項偏多（{count} 個），可能藏有可疑常駐程式。"
            score += impact
            checks.append(
                PostureCheckItem(
                    id="startup_items",
                    label="開機啟動項目檢查",
                    status=status,
                    detail=detail,
                    score_impact=impact,
                )
            )

    # 4. OS summary
    checks.append(
        PostureCheckItem(
            id="os_version",
            label="系統環境資訊",
            status="ok",
            detail=f"{platform.system()} {platform.release()}（唯讀安全檢查模式）",
            score_impact=0,
        )
    )

    score = max(0, min(100, score))
    now = utc_now_iso()

    with get_conn() as conn:
        conn.execute(
            "INSERT INTO posture_snapshots (health_score, checks_json, created_at) VALUES (?, ?, ?)",
            (score, json.dumps([c.model_dump() for c in checks], ensure_ascii=False), now),
        )
        conn.commit()

    return score, checks, now


def get_latest_posture() -> tuple[int, list[PostureCheckItem], str | None]:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT health_score, checks_json, created_at FROM posture_snapshots ORDER BY id DESC LIMIT 1"
        ).fetchone()
    if row is None:
        return collect_windows_posture()
    raw_checks: list[dict[str, Any]] = json.loads(row["checks_json"])
    return int(row["health_score"]), [PostureCheckItem(**c) for c in raw_checks], row["created_at"]
