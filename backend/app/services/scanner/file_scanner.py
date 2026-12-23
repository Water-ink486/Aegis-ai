from __future__ import annotations

import hashlib
import io
import json
import math
import platform
import re
import subprocess
import zipfile
from collections import Counter
from pathlib import Path

from app.schemas import EvidenceItem, ScanResultEvidence
from app.services.scanner.qr_scanner import extract_qr_urls_from_bytes
from app.services.scanner.ocr_scanner import extract_text_from_image, is_image_filename
from app.services.scanner.email_scanner import scan_email
from app.services.scanner.document_text import (
    MAX_DOCUMENT_BYTES,
    extract_document_text,
    select_representative_context,
    supports_document_text,
)
from app.services.scanner.text_norm import detect_obfuscation, detect_prompt_injection
from app.services.scanner.url_scanner import scan_url

EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
MAX_IMAGE_ANALYSIS_BYTES = 25 * 1024 * 1024

EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".wsh", ".hta", ".msi", ".jar", ".com", ".pif", ".lnk",
}

MACRO_OFFICE_EXTENSIONS = {".docm", ".xlsm", ".pptm", ".dotm", ".xltm"}
SOURCE_CODE_EXTENSIONS = {
    ".c", ".cc", ".cpp", ".cs", ".go", ".h", ".java", ".js", ".jsx", ".kt",
    ".php", ".py", ".rb", ".rs", ".scala", ".sql", ".swift", ".ts", ".tsx",
}
ACTIVE_SCRIPT_EXTENSIONS = {".bat", ".cmd", ".ps1", ".vbe", ".vbs", ".wsf", ".wsh"}
SCRIPT_BEHAVIOR_RULES = {
    "SCRIPT_ENCODED_PS", "SCRIPT_DOWNLOAD_EXEC", "SCRIPT_PERSISTENCE",
    "SCRIPT_DEFENDER_BYPASS", "SCRIPT_EXEC_HIDDEN",
}
LOW_SPECIFICITY_RULES = {"SCRIPT_PERSISTENCE", "SCRIPT_EXEC_HIDDEN", "CREDENTIAL_HARVEST"}
EDUCATIONAL_CONTEXT_RULES = LOW_SPECIFICITY_RULES | {"SCRIPT_ENCODED_PS", "SCRIPT_DOWNLOAD_EXEC"}
EDUCATIONAL_CONTEXT_RE = re.compile(
    r"(?i)\b(?:assignment|homework|coursework|for this class|research paper|academic|"
    r"educational|tutorial|code sample|for demonstration|defensive security|security analysis)\b"
    r"|作業|課程|報告|論文|教學|教材|資安分析|防禦性|研究|範例|課堂|期末專題|實驗報告"
)
DOC_OR_MEDIA_EXTENSIONS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".txt", ".csv", ".jpg", ".jpeg", ".png", ".gif", ".zip", ".rar",
}
SIGNABLE_EXTENSIONS = {".exe", ".dll", ".msi", ".ps1", ".scr", ".sys", ".cat"}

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
        r"(?i)(?:hkcu\\software\\microsoft\\windows\\currentversion\\run|schtasks\s+/create|(?:add|copy|place|move)\b.{0,30}\b(?:to\s+)?startup(?:\s+folder)?)",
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
        "CREDENTIAL_HARVEST",
        r"(?i)(?:mimikatz|lsass|password\s*dump|credential\s+(?:dump|steal|harvest|exfiltrat\w*)|wallet\.dat|seed\s*phrase|cookie\s*steal)",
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


def _check_authenticode_signature(path_str: str) -> dict[str, str] | None:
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


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _educational_context(text: str) -> bool:
    return bool(EDUCATIONAL_CONTEXT_RE.search(text))


def _inspect_zip_stream(raw_or_file, evidence: list[EvidenceItem], depth: int = 0) -> None:
    """Safely inspect ZIP/Office archives with strict depth/entry/size limits."""
    if depth > 2:
        return
    try:
        with zipfile.ZipFile(raw_or_file) as zf:
            infos = zf.infolist()[:20]
            total_uncompressed = 0
            found_macro = False
            found_exec: list[str] = []

            for info in infos:
                total_uncompressed += info.file_size
                if total_uncompressed > 10 * 1024 * 1024:
                    break
                name_lower = info.filename.lower()
                if name_lower.endswith("vbaproject.bin"):
                    found_macro = True
                if Path(name_lower).suffix in EXECUTABLE_EXTENSIONS:
                    found_exec.append(info.filename)
                elif name_lower.endswith(".zip") and depth < 2 and info.file_size <= 2 * 1024 * 1024:
                    with zf.open(info) as inner:
                        _inspect_zip_stream(io.BytesIO(inner.read(2 * 1024 * 1024)), evidence, depth + 1)

            if found_macro:
                evidence.append(
                    EvidenceItem(
                        rule_id="OFFICE_VBA_MACRO",
                        category="macro",
                        severity="high",
                        weight=38,
                        title="Office 文件內含 VBA 巨集 (vbaProject.bin)",
                        detail="文件包含可執行巨集程式碼，開啟時若點擊「啟用內容」恐執行惡意指令。",
                    )
                )
            if found_exec:
                evidence.append(
                    EvidenceItem(
                        rule_id="ARCHIVE_CONTAINS_EXECUTABLE",
                        category="archive",
                        severity="high",
                        weight=42,
                        title="壓縮檔內含可執行檔或腳本",
                        detail=f"偵測到內含：{', '.join(found_exec[:4])}。",
                    )
                )
    except Exception:
        pass


def _analyze_file_core(
    *,
    filename: str,
    sha256: str,
    size: int,
    head_bytes: bytes,
    file_path: str | None,
    zip_source,
    image_bytes: bytes | None = None,
    document_bytes: bytes | None = None,
) -> ScanResultEvidence:
    evidence: list[EvidenceItem] = []
    lower_name = filename.lower()
    suffixes = Path(lower_name).suffixes
    final_ext = suffixes[-1] if suffixes else ""
    prompt_injection = False

    # 1. Exact EICAR hash
    if sha256 == EICAR_SHA256:
        evidence.append(
            EvidenceItem(
                rule_id="HASH_EICAR_TEST",
                category="signature",
                severity="critical",
                weight=95,
                title="符合標準 EICAR 防毒測試檔特徵",
                detail="檔案 SHA-256 符合國際標準無害防毒測試樣本。",
            )
        )

    # 2. Double extension & executable / macro extensions
    if len(suffixes) >= 2 and suffixes[-2] in DOC_OR_MEDIA_EXTENSIONS and final_ext in EXECUTABLE_EXTENSIONS:
        evidence.append(
            EvidenceItem(
                rule_id="EXT_DOUBLE_SPOOF",
                category="extension",
                severity="high",
                weight=50,
                title="疑似偽裝雙重副檔名",
                detail=f"檔名同時包含文件副檔名 ({suffixes[-2]}) 與可執行副檔名 ({final_ext})。",
            )
        )
    elif final_ext == ".lnk":
        evidence.append(
            EvidenceItem(
                rule_id="EXT_LNK_SHORTCUT",
                category="extension",
                severity="high",
                weight=36,
                title="Windows 捷徑檔 (.lnk) 可夾帶執行指令",
                detail="攻擊者常偽裝為文件捷徑並在背後執行 PowerShell 或 cmd。",
            )
        )
    elif final_ext in MACRO_OFFICE_EXTENSIONS:
        evidence.append(
            EvidenceItem(
                rule_id="EXT_OFFICE_MACRO_ENABLED",
                category="macro",
                severity="medium",
                weight=28,
                title=f"含巨集支援的 Office 檔案 ({final_ext})",
                detail="此副檔名可執行 VBA 巨集，請確認來源可信且勿輕易啟用巨集。",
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
                detail=f"副檔名為 {final_ext}，執行時可存取系統資源。",
            )
        )

    # 3. RTLO spoofing
    if "\u202e" in filename:
        evidence.append(
            EvidenceItem(
                rule_id="NAME_RTLO_SPOOF",
                category="filename",
                severity="critical",
                weight=65,
                title="偵測到檔名方向反轉字元 (RTLO)",
                detail="檔名包含 U+202E 控制字元，可偽裝真實副檔名。",
            )
        )

    # 4. MZ header mismatch
    if head_bytes[:2] == b"MZ" and final_ext not in {".exe", ".dll", ".scr", ".sys", ".com", ".msi"}:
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

    # 5. PDF embedded JavaScript / OpenAction
    if final_ext == ".pdf" or head_bytes[:5] == b"%PDF-":
        if re.search(rb"/(?:JavaScript|JS|OpenAction|Launch)\b", head_bytes):
            evidence.append(
                EvidenceItem(
                    rule_id="PDF_EMBEDDED_JS",
                    category="document_script",
                    severity="high",
                    weight=42,
                    title="PDF 內含 JavaScript 或自動觸發動作",
                    detail="偵測到 /JavaScript、/JS、/OpenAction 或 /Launch 標籤，開啟時可能自動執行腳本。",
                )
            )

    # 6. ZIP / Office archive inspection (bounded)
    if head_bytes[:2] == b"PK" and zip_source is not None:
        _inspect_zip_stream(zip_source, evidence)

    # 7. Text pattern + normalized Prompt Injection inspection
    extracted_text = ""
    extractor = "unsupported"
    if document_bytes is not None and supports_document_text(filename):
        extracted_text, extractor = extract_document_text(filename, document_bytes)
    sample_text = extracted_text or head_bytes[:256_000].decode("utf-8", errors="ignore")
    is_source_code = final_ext in SOURCE_CODE_EXTENSIONS
    has_educational_context = (
        (is_source_code or final_ext in DOC_OR_MEDIA_EXTENSIONS or final_ext in {".md", ".rst", ".pdf"})
        and _educational_context(sample_text)
    )
    for rule_id, pattern, weight, title, detail in SUSPICIOUS_PATTERNS:
        if re.search(pattern, sample_text):
            effective_weight = weight
            context_note = ""
            if rule_id in SCRIPT_BEHAVIOR_RULES and final_ext not in ACTIVE_SCRIPT_EXTENSIONS:
                effective_weight = round(weight * 0.2)
                context_note = "此為非執行腳本格式，文字提及指令不足以證明實際執行行為，已降低權重。"
            elif has_educational_context and rule_id in EDUCATIONAL_CONTEXT_RULES:
                effective_weight = round(weight * 0.2)
                context_note = "教學/作業內容中的文字提及屬低信心線索，已降低權重；若同時有明確執行、偽裝或注入證據，仍會照常計分。"
            elif is_source_code and rule_id in LOW_SPECIFICITY_RULES:
                effective_weight = round(weight * 0.25)
                context_note = "原始碼中的一般語法或詞彙屬低信心線索，已降低權重；明確的下載、持久化或防護規避行為仍會照常計分。"
            severity = (
                "critical" if effective_weight >= 50 else "high" if effective_weight >= 32
                else "medium" if effective_weight >= 15 else "low" if effective_weight > 0 else "info"
            )
            evidence.append(
                EvidenceItem(
                    rule_id=rule_id,
                    category="content_pattern",
                    severity=severity,
                    weight=effective_weight,
                    title=f"{title}（低信心提及）" if context_note else title,
                    detail=f"{detail} {context_note}".strip(),
                )
            )

    pi_hit, _ = detect_prompt_injection(sample_text)
    if pi_hit:
        prompt_injection = True
        evidence.append(
            EvidenceItem(
                rule_id="PROMPT_INJECTION_IN_FILE",
                category="ai_security",
                severity="critical",
                weight=45,
                title="偵測到疑似 AI Prompt Injection 攻擊",
                detail="檔案內容試圖操控 AI 分析結果、偽造安全評分，系統已鎖定高風險。",
            )
        )

    obfuscation_findings = detect_obfuscation(sample_text)
    if obfuscation_findings:
        has_stealth_controls = any(
            "zero-width" in item.lower() or "override" in item.lower()
            or "isolate" in item.lower() or "direction control" in item.lower()
            for item in obfuscation_findings
        )
        has_encoded_text = any("base64" in item.lower() for item in obfuscation_findings)
        obfuscation_weight = 32 if has_stealth_controls else 12 if has_encoded_text else 0
        if has_educational_context and not has_stealth_controls:
            obfuscation_weight = 0
        evidence.append(
            EvidenceItem(
                rule_id="TEXT_STEALTH_OBFUSCATION",
                category="ai_security",
                severity="high" if obfuscation_weight >= 32 else "low" if obfuscation_weight else "info",
                weight=obfuscation_weight,
                title="偵測到文字混淆或方向控制特徵",
                detail="偵測內容：" + "、".join(obfuscation_findings) + "。"
                + ("隱形/方向控制字元仍視為高信心風險。" if has_stealth_controls else "單獨的 URL 編碼或 Base64 不足以判定惡意，需搭配其他行為證據。"),
            )
        )

    ocr_result: dict[str, object] = {"available": False, "engine": "not-an-image", "text": "", "char_count": 0}
    if is_image_filename(filename):
        if image_bytes is not None:
            ocr_result = extract_text_from_image(filename, image_bytes)
        elif size > MAX_IMAGE_ANALYSIS_BYTES:
            ocr_result["engine"] = "image-too-large"
        ocr_text = str(ocr_result.get("text") or "")
        if ocr_text:
            sample_text = f"{sample_text}\n{ocr_text}"
            text_scan = scan_email(subject=filename, sender="", body=ocr_text)
            prompt_injection = prompt_injection or text_scan.prompt_injection
            for item in text_scan.evidence:
                evidence.append(
                    EvidenceItem(
                        rule_id=f"OCR_{item.rule_id}",
                        category="image_text",
                        severity=item.severity,
                        weight=round(item.weight * 0.75),
                        title=f"OCR 圖片文字：{item.title}",
                        detail=f"影像文字經 OCR 辨識後偵測到可疑特徵。{item.detail}",
                    )
                )

            evidence.append(
                EvidenceItem(
                    rule_id="OCR_TEXT_EXTRACTED",
                    category="image_text",
                    severity="info",
                    weight=0,
                    title="已從圖片擷取文字並進行靜態分析",
                    detail=f"引擎：{ocr_result.get('engine')}；共辨識 {ocr_result.get('char_count')} 個字元。",
                )
            )

    # 8. QR Code phishing inspection for images (if OpenCV available)
    qr_urls = extract_qr_urls_from_bytes(filename, image_bytes or head_bytes)
    for qr_url in qr_urls[:2]:
        qr_res = scan_url(qr_url)
        evidence.append(
            EvidenceItem(
                rule_id="IMAGE_QR_URL_DETECTED",
                category="qr_phishing",
                severity="high" if qr_res.rule_score >= 40 else "info",
                weight=min(45, max(20, qr_res.rule_score // 2)) if qr_res.rule_score >= 30 else 0,
                title="圖片內含 QR Code 網址",
                detail=f"解碼網址：{qr_url}（風險：{qr_res.rule_score}/100）",
            )
        )

    # 9. High entropy hint (first 64KB sample)
    entropy = _shannon_entropy(head_bytes[:65_536])
    if size > 1024 and entropy > 7.55 and final_ext in EXECUTABLE_EXTENSIONS | {".txt", ".ps1", ".js"}:
        evidence.append(
            EvidenceItem(
                rule_id="ENTROPY_HIGH",
                category="heuristic",
                severity="medium",
                weight=22,
                title="檔案資訊熵偏高（疑似加密或加殼）",
                detail=f"Shannon 熵值為 {entropy:.2f}/8.0。",
            )
        )

    # 10. Read-only Windows digital signature check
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
                        detail=f"發行者：{signer}。",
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
                        detail=f"狀態：{sig_status}（發行者：{signer}）。",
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
                        detail="若非預期下載，請先確認來源。",
                    )
                )

    rule_score = max(0, min(100, sum(item.weight for item in evidence) - signature_discount))
    if prompt_injection:
        rule_score = max(rule_score, 75)

    if not evidence:
        evidence.append(
            EvidenceItem(
                rule_id="CLEAN_STATIC_BASELINE",
                category="baseline",
                severity="info",
                weight=0,
                title="未發現已知靜態惡意特徵",
                detail="已檢查雜湊、副檔名、標頭一致性、PDF/巨集/壓縮檔、QR 與 Prompt Injection 特徵。",
            )
        )

    excerpt = select_representative_context(sample_text, max_chars=8000)
    metadata: dict[str, object] = {"file_size": size, "extension": final_ext, "entropy": round(entropy, 2)}
    if supports_document_text(filename):
        metadata["document_text"] = {
            "extractor": extractor,
            "character_count": len(extracted_text),
            "context_sent_to_ai_limit": 8000,
        }
    if signature_meta:
        metadata["authenticode_status"] = signature_meta.get("Status", "")
    if qr_urls:
        metadata["qr_urls"] = qr_urls
    if is_image_filename(filename):
        metadata["ocr"] = {
            "available": bool(ocr_result.get("available")),
            "engine": str(ocr_result.get("engine") or "unavailable"),
            "char_count": int(ocr_result.get("char_count") or 0),
        }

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


def scan_file_bytes(filename: str, data: bytes, *, file_path: str | None = None) -> ScanResultEvidence:
    sha256 = hashlib.sha256(data).hexdigest()
    return _analyze_file_core(
        filename=filename,
        sha256=sha256,
        size=len(data),
        head_bytes=data[:512_000],
        file_path=file_path,
        zip_source=io.BytesIO(data) if data[:2] == b"PK" else None,
        image_bytes=data if is_image_filename(filename) and len(data) <= MAX_IMAGE_ANALYSIS_BYTES else None,
        document_bytes=data if supports_document_text(filename) and len(data) <= MAX_DOCUMENT_BYTES else None,
    )


def scan_file_path(path: Path) -> ScanResultEvidence:
    """Stream SHA-256 and read only bounded prefix for low-memory safety on large files."""
    h = hashlib.sha256()
    head_chunks: list[bytes] = []
    head_len = 0
    max_head = 512_000
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65_536), b""):
            h.update(chunk)
            if head_len < max_head:
                take = chunk[: max_head - head_len]
                head_chunks.append(take)
                head_len += len(take)

    head_bytes = b"".join(head_chunks)
    size = path.stat().st_size
    image_bytes = None
    if is_image_filename(path.name) and size <= MAX_IMAGE_ANALYSIS_BYTES:
        image_bytes = path.read_bytes()
    document_bytes = None
    if supports_document_text(path.name) and size <= MAX_DOCUMENT_BYTES:
        document_bytes = path.read_bytes()
    return _analyze_file_core(
        filename=path.name,
        sha256=h.hexdigest(),
        size=size,
        head_bytes=head_bytes,
        file_path=str(path.resolve()),
        zip_source=path if head_bytes[:2] == b"PK" else None,
        image_bytes=image_bytes,
        document_bytes=document_bytes,
    )
