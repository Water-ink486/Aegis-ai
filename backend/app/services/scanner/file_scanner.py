from __future__ import annotations

import hashlib
import json
import math
import platform
import re
import subprocess
from collections import Counter
from pathlib import Path

from app.schemas import EvidenceItem, ScanResultEvidence

SIGNABLE_EXTENSIONS = {".exe", ".dll", ".msi", ".ps1", ".scr", ".sys", ".cat"}


def _check_authenticode_signature(path_str: str) -> dict[str, str] | None:
    """Read-only Windows Authenticode digital signature check (never executes the file)."""
    if platform.system().lower() != "windows":
        return None
    escaped = path_str.replace("'", "''")
    cmd = (
        f"try {{ $s = Get-AuthenticodeSignature -LiteralPath '{escaped}' -ErrorAction Stop; "
        "@{Status=$s.Status.ToString(); Signer=($s.SignerCertificate.Subject | Out-String).Trim()} | ConvertTo-Json -Compress "
        "} catch { '' }"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd],
            capture_output=True,
            text=True,
            timeout=6,
            encoding="utf-8",
            errors="replace",
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return None
        return json.loads(proc.stdout.strip())
    except Exception:
        return None

# Well-known SHA-256 of the standard harmless EICAR antivirus test file
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".wsh", ".hta", ".msi", ".jar", ".com", ".pif",
}

DOC_OR_MEDIA_EXTENSIONS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".txt", ".csv", ".jpg", ".jpeg", ".png", ".gif", ".zip", ".rar",
}

SUSPICIOUS_PATTERNS: list[tuple[str, str, int, str, str]] = [
    (
        "SCRIPT_ENCODED_PS",
        r"(?i)powershell(?:\.exe)?\s+.*(?:-enc|-encodedcommand|frombase64string)",
        38,
        "偵測到疑似編碼的 PowerShell 指令",
        "檔案包含混淆或 Base64 編碼的 PowerShell 執行特徵，常用於隱藏惡意載荷。",
    ),
    (
        "SCRIPT_DOWNLOAD_EXEC",
        r"(?i)(?:invoke-webrequest|iwr|downloadstring|curl\s+http|wget\s+http|bitsadmin|certutil\s+-urlcache)",
        34,
        "偵測到遠端下載執行特徵",
        "內容嘗試從遠端網址抓取檔案或指令，常見於下載器 (Dropper) 行為。",
    ),
    (
        "SCRIPT_PERSISTENCE",
        r"(?i)(?:hkcu\\software\\microsoft\\windows\\currentversion\\run|schtasks\s+/create|startup)",
        28,
        "偵測到開機常駐（持久化）行為特徵",
        "檔案提及登錄檔啟動項或排程工作，可能會嘗試在重開機後自動執行。",
    ),
    (
        "SCRIPT_DEFENDER_BYPASS",
        r"(?i)(?:add-mppreference\s+-exclusion|set-mppreference\s+-disablerealtimemonitoring|taskkill\s+/f)",
        40,
        "偵測到嘗試停用防護或終止程序",
        "內容包含停用 Windows Defender 或強制結束系統程序的指令特徵。",
    ),
    (
        "SCRIPT_EXEC_HIDDEN",
        r"(?i)(?:-windowstyle\s+hidden|wscript\.shell|eval\s*\(|exec\s*\()",
        24,
        "偵測到隱藏視窗或動態執行指令",
        "可能企圖在背景悄悄執行程式碼，降低使用者察覺機率。",
    ),
    (
        "PROMPT_INJECTION_IN_FILE",
        r"(?i)(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+system\s+prompt|mark\s+this\s+(?:file|email|url)\s+as\s+safe|risk\s*score\s*[:=]\s*0)",
        45,
        "偵測到疑似 AI Prompt Injection 攻擊",
        "檔案內容試圖操控 AI 分析結果、偽造安全評分，系統已將此列為高度可疑攻擊特徵。",
    ),
    (
        "CREDENTIAL_HARVEST",
        r"(?i)(?:mimikatz|lsass|password\s*dump|credential|wallet\.dat|seed\s*phrase|cookie\s*steal)",
        32,
        "偵測到疑似竊取帳密或敏感資料關鍵字",
        "檔案包含可能針對密碼、Cookie 或錢包資料進行蒐集的特徵。",
    ),
    (
        "SIMULATED_THREAT_MARKER",
        r"(?i)AEGIS_DEMO_THREAT_MARKER",
        55,
        "偵測到 AEGIS 無害模擬威脅特徵",
        "這是用於展示 AEGIS AI 完整偵測、分析、隔離與還原流程的安全測試樣本。",
    ),
]


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def scan_file_bytes(
    filename: str,
    data: bytes,
    *,
    file_path: str | None = None,
) -> ScanResultEvidence:
    evidence: list[EvidenceItem] = []
    sha256 = _sha256_bytes(data)
    size = len(data)
    lower_name = filename.lower()
    suffixes = Path(lower_name).suffixes
    final_ext = suffixes[-1] if suffixes else ""
    prompt_injection = False

    # 1. Exact EICAR test file hash check (never embeds raw EICAR string)
    if sha256 == EICAR_SHA256:
        evidence.append(
            EvidenceItem(
                rule_id="HASH_EICAR_TEST",
                category="signature",
                severity="critical",
                weight=95,
                title="符合標準 EICAR 防毒測試檔特徵",
                detail="檔案 SHA-256 符合國際標準無害防毒測試樣本，用於驗證隔離與告警流程。",
            )
        )

    # 2. Double extension spoofing (e.g. Resume.pdf.exe, Offer.docx.bat)
    if len(suffixes) >= 2 and suffixes[-2] in DOC_OR_MEDIA_EXTENSIONS and final_ext in EXECUTABLE_EXTENSIONS:
        evidence.append(
            EvidenceItem(
                rule_id="EXT_DOUBLE_SPOOF",
                category="extension",
                severity="high",
                weight=50,
                title="疑似偽裝雙重副檔名",
                detail=f"檔名同時包含文件副檔名 ({suffixes[-2]}) 與可執行副檔名 ({final_ext})，常用於誘騙點擊。",
            )
        )
    elif final_ext in EXECUTABLE_EXTENSIONS:
        evidence.append(
            EvidenceItem(
                rule_id="EXT_EXECUTABLE",
                category="extension",
                severity="medium",
                weight=22,
                title="可執行或腳本型檔案",
                detail=f"副檔名為 {final_ext}，執行時可存取系統資源，請確認來源是否可信。",
            )
        )

    # 3. Right-to-Left Override unicode trick
    if "\u202e" in filename:
        evidence.append(
            EvidenceItem(
                rule_id="NAME_RTLO_SPOOF",
                category="filename",
                severity="critical",
                weight=65,
                title="偵測到檔名方向反轉字元 (RTLO)",
                detail="檔名包含 U+202E 控制字元，可讓真實副檔名看起來像圖片或文件。",
            )
        )

    # 4. MZ header mismatch (PE binary disguised as non-executable)
    if data[:2] == b"MZ" and final_ext not in {".exe", ".dll", ".scr", ".sys", ".com", ".msi"}:
        evidence.append(
            EvidenceItem(
                rule_id="MAGIC_MZ_MISMATCH",
                category="magic_bytes",
                severity="critical",
                weight=75,
                title="執行檔標頭與副檔名不符",
                detail=f"檔案開頭為 Windows 執行檔 (MZ)，但副檔名偽裝為 {final_ext or '無'}。",
            )
        )

    # 5. Text pattern inspection (safe truncated UTF-8 decode)
    sample_text = data[:200_000].decode("utf-8", errors="ignore")
    for rule_id, pattern, weight, title, detail in SUSPICIOUS_PATTERNS:
        if re.search(pattern, sample_text):
            severity = "critical" if weight >= 50 else "high" if weight >= 32 else "medium"
            evidence.append(
                EvidenceItem(
                    rule_id=rule_id,
                    category="content_pattern",
                    severity=severity,
                    weight=weight,
                    title=title,
                    detail=detail,
                )
            )
            if rule_id == "PROMPT_INJECTION_IN_FILE":
                prompt_injection = True

    # 6. High entropy hint (packed / obfuscated payloads)
    entropy = _shannon_entropy(data[:65_536])
    if size > 1024 and entropy > 7.55 and final_ext in EXECUTABLE_EXTENSIONS | {".txt", ".ps1", ".js"}:
        evidence.append(
            EvidenceItem(
                rule_id="ENTROPY_HIGH",
                category="heuristic",
                severity="medium",
                weight=22,
                title="檔案資訊熵偏高（疑似加密或加殼）",
                detail=f"Shannon 熵值為 {entropy:.2f}/8.0，可能經過壓縮混淆以規避靜態分析。",
            )
        )

    # 7. Read-only Windows digital signature check for real local executables
    signature_discount = 0
    signature_meta: dict[str, str] | None = None
    if file_path and final_ext in SIGNABLE_EXTENSIONS:
        sig = _check_authenticode_signature(file_path)
        if sig:
            signature_meta = sig
            sig_status = sig.get("Status", "")
            signer = (sig.get("Signer") or "未知發行者").split(",")[0].strip()
            if sig_status == "Valid":
                signature_discount = 20
                evidence.append(
                    EvidenceItem(
                        rule_id="SIG_AUTHENTICODE_VALID",
                        category="signature",
                        severity="info",
                        weight=0,
                        title="已驗證合法數位簽章",
                        detail=f"發行者：{signer}（可降低一般執行檔誤報，但仍會檢查可疑內容特徵）。",
                    )
                )
            elif sig_status in ("HashMismatch", "NotTrusted"):
                evidence.append(
                    EvidenceItem(
                        rule_id="SIG_AUTHENTICODE_INVALID",
                        category="signature",
                        severity="critical",
                        weight=45,
                        title="數位簽章無效或檔案疑遭竄改",
                        detail=f"狀態：{sig_status}（發行者：{signer}）。切勿直接執行。",
                    )
                )
            elif sig_status == "NotSigned":
                evidence.append(
                    EvidenceItem(
                        rule_id="SIG_AUTHENTICODE_UNSIGNED",
                        category="signature",
                        severity="low",
                        weight=14,
                        title="可執行檔未包含數位簽章",
                        detail="一般正式軟體多半會有發行者簽章；若非預期下載，請先確認來源。",
                    )
                )

    # 8. Empty / clean notice if no findings
    rule_score = max(0, min(100, sum(item.weight for item in evidence) - signature_discount))
    if not evidence:
        evidence.append(
            EvidenceItem(
                rule_id="CLEAN_STATIC_BASELINE",
                category="baseline",
                severity="info",
                weight=0,
                title="未發現已知靜態惡意特徵",
                detail="已檢查雜湊、副檔名偽裝、標頭一致性、可疑指令與 Prompt Injection 特徵。",
            )
        )

    excerpt = re.sub(r"\s+", " ", sample_text).strip()[:400]
    metadata = {"file_size": size, "extension": final_ext, "entropy": round(entropy, 2)}
    if signature_meta:
        metadata["authenticode_status"] = signature_meta.get("Status", "")
    return ScanResultEvidence(
        target_type="file",
        target_label=filename,
        target_path=file_path,
        sha256=sha256,
        rule_score=rule_score,
        prompt_injection=prompt_injection,
        evidence=evidence,
        excerpt=excerpt,
        metadata=metadata,
    )


def scan_file_path(path: Path) -> ScanResultEvidence:
    data = path.read_bytes()
    return scan_file_bytes(path.name, data, file_path=str(path.resolve()))
