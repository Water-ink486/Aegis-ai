from __future__ import annotations

import email
import hashlib
import re
from email import policy as email_policy
from email.utils import parseaddr
from urllib.parse import urlparse

from app.schemas import EvidenceItem, ScanResultEvidence
from app.services.scanner.text_norm import detect_obfuscation, detect_prompt_injection
from app.services.custom_rules import active_email_rules
from app.services.scanner.url_scanner import scan_url

URL_REGEX = re.compile(r"https?://[^\s<>\")']+", flags=re.IGNORECASE)
ANCHOR_REGEX = re.compile(r'<a\b[^>]*href=["\'](https?://[^"\']+)["\'][^>]*>(.*?)</a>', flags=re.IGNORECASE | re.DOTALL)

URGENCY_PATTERNS = [
    r"(?i)(?:within\s+\d+\s*(?:hours?|mins?|minutes?)|immediately|urgent\s+action|final\s+notice|account\s+suspended)",
    r"(?:24\s*小時內|立即處理|緊急通知|帳號將被停用|最後通知|馬上驗證)",
]

FAKE_OFFER_PATTERNS = [
    r"(?i)(?:remote\s+job\s+offer|high\s+salary|(?:training|registration|onboarding|application)\s+fee|training\s+deposit|wire\s+transfer|crypto\s+payment|gift\s+card|telegram\s+interview|whatsapp\s+hr)",
    r"(?:錄取通知|遠端高薪|先繳(?:保證金|手續費|培訓費)|購買點數卡|加\s*(?:Line|Telegram|WhatsApp)\s*面試|簽署\s*Offer)",
]

CREDENTIAL_REQUEST_PATTERNS = [
    r"(?i)(?:verify\s+your\s+password|confirm\s+your\s+bank|enter\s+your\s+otp|one-time\s+code|ssn|seed\s+phrase|enable\s+macros)",
    r"(?:輸入密碼|提供驗證碼|OTP|啟用巨集|匯款帳戶|身分證字號)",
]

FREE_EMAIL_DOMAINS = {"gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "proton.me", "mail.ru"}


def _extract_domain(addr: str) -> str:
    _, email_addr = parseaddr(addr)
    if "@" in email_addr:
        return email_addr.split("@", 1)[1].lower().strip()
    return ""


def parse_eml_bytes(raw_bytes: bytes) -> tuple[str, str, str, dict[str, str]]:
    """Parse RFC822/.eml content into (subject, sender, body, headers_dict)."""
    msg = email.message_from_bytes(raw_bytes, policy=email_policy.default)
    subject = str(msg.get("Subject") or "")
    sender = str(msg.get("From") or "")
    headers = {
        "from": sender,
        "reply_to": str(msg.get("Reply-To") or ""),
        "auth_results": str(msg.get("Authentication-Results") or ""),
        "return_path": str(msg.get("Return-Path") or ""),
    }

    parts: list[str] = []
    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            if ctype in ("text/plain", "text/html"):
                try:
                    parts.append(part.get_content())
                except Exception:
                    payload = part.get_payload(decode=True)
                    if payload:
                        parts.append(payload.decode("utf-8", errors="ignore"))
    else:
        try:
            parts.append(str(msg.get_content()))
        except Exception:
            payload = msg.get_payload(decode=True)
            if payload:
                parts.append(payload.decode("utf-8", errors="ignore"))

    return subject, sender, "\n".join(parts), headers


def scan_email(
    subject: str,
    sender: str,
    body: str,
    allowlisted_domains: list[str] | None = None,
    headers: dict[str, str] | None = None,
) -> ScanResultEvidence:
    # Auto-detect raw RFC822/.eml text pasted directly into body
    if headers is None and re.search(r"^(?:From|Subject|Reply-To|Authentication-Results):", body, flags=re.MULTILINE):
        parsed_subj, parsed_sender, parsed_body, parsed_headers = parse_eml_bytes(body.encode("utf-8", errors="ignore"))
        subject = subject or parsed_subj
        sender = sender or parsed_sender
        if parsed_body.strip():
            body = parsed_body
        headers = parsed_headers

    combined = f"{subject}\n{sender}\n{body}"
    evidence: list[EvidenceItem] = []

    obfuscation_findings = detect_obfuscation(combined)
    if obfuscation_findings:
        evidence.append(
            EvidenceItem(
                rule_id="TEXT_STEALTH_OBFUSCATION",
                category="ai_security",
                severity="high",
                weight=32,
                title="偵測到文字混淆或方向控制特徵",
                detail="偵測內容：" + "、".join(obfuscation_findings) + "。這可能用來隱藏 Prompt Injection 或偽造顯示方向。",
            )
        )

    for custom_rule in active_email_rules():
        pattern = custom_rule["pattern"]
        if pattern.casefold() in combined.casefold():
            evidence.append(EvidenceItem(
                rule_id="USER_RULE_" + hashlib.sha256(pattern.encode("utf-8")).hexdigest()[:12],
                category=custom_rule["category"], severity="high", weight=30,
                title=f"命中已核准的使用者規則：{pattern}",
                detail="此規則通過內建良性與詐騙樣本檢查後啟用。",
            ))

    # 1. Normalized Prompt Injection defense (NFKC + zero-width strip + URL/Base64 decode + discussion filter)
    prompt_injection, _ = detect_prompt_injection(combined)
    if prompt_injection:
        evidence.append(
            EvidenceItem(
                rule_id="EMAIL_PROMPT_INJECTION",
                category="ai_security",
                severity="critical",
                weight=70,
                title="偵測到針對 AI 的 Prompt Injection 攻擊",
                detail="信件內容（含正規化或編碼還原後）試圖覆寫安全規則或偽造「安全」評分。AEGIS 已鎖定高風險等級。",
            )
        )

    # 2. RFC822 Header anomalies (Reply-To mismatch, Display-Name spoofing, SPF/DKIM/DMARC fail)
    from_domain = _extract_domain(sender)
    display_name, _ = parseaddr(sender)
    if headers:
        reply_domain = _extract_domain(headers.get("reply_to", ""))
        if from_domain and reply_domain and from_domain != reply_domain:
            evidence.append(
                EvidenceItem(
                    rule_id="EMAIL_REPLY_TO_MISMATCH",
                    category="header",
                    severity="high",
                    weight=30,
                    title="Reply-To 與寄件者網域不一致",
                    detail=f"寄件網域為 {from_domain}，但回覆地址指向 {reply_domain}，常見於偽造寄件人釣魚。",
                )
            )
        auth = headers.get("auth_results", "").lower()
        failed_auth = [proto.upper() for proto in ("spf=fail", "dkim=fail", "dmarc=fail") if proto in auth]
        if failed_auth:
            evidence.append(
                EvidenceItem(
                    rule_id="EMAIL_AUTH_FAIL",
                    category="header",
                    severity="high",
                    weight=35,
                    title=f"郵件來源驗證失敗 ({', '.join(failed_auth)})",
                    detail="Authentication-Results 顯示 SPF/DKIM/DMARC 未通過，極可能為冒充寄件人。",
                )
            )

    if display_name and from_domain:
        # e.g. Display name contains a domain or brand that differs from actual sender domain
        embedded_domain = re.search(r"([a-z0-9-]+\.[a-z]{2,})", display_name.lower())
        if embedded_domain and embedded_domain.group(1) != from_domain:
            evidence.append(
                EvidenceItem(
                    rule_id="EMAIL_DISPLAY_NAME_SPOOF",
                    category="header",
                    severity="high",
                    weight=28,
                    title="寄件者顯示名稱疑似冒充其他網域",
                    detail=f"顯示名稱「{display_name}」與實際寄件網域 {from_domain} 不符。",
                )
            )

    # 3. HTML <a href="..."> display text vs actual URL mismatch
    for href, anchor_html in ANCHOR_REGEX.findall(body)[:10]:
        anchor_text = re.sub(r"<[^>]+>", "", anchor_html).strip()
        text_url = re.search(r"https?://[^\s]+", anchor_text, flags=re.IGNORECASE)
        if text_url:
            shown_host = (urlparse(text_url.group(0)).hostname or "").lower()
            actual_host = (urlparse(href).hostname or "").lower()
            if shown_host and actual_host and shown_host != actual_host:
                evidence.append(
                    EvidenceItem(
                        rule_id="EMAIL_ANCHOR_HREF_MISMATCH",
                        category="phishing",
                        severity="high",
                        weight=38,
                        title="超連結顯示文字與實際跳轉網址不一致",
                        detail=f"文字顯示連向 {shown_host}，實際卻導向 {actual_host}。",
                    )
                )
                break

    # 4. Urgency / pressure tactics
    if any(re.search(p, combined) for p in URGENCY_PATTERNS):
        evidence.append(
            EvidenceItem(
                rule_id="EMAIL_URGENCY_PRESSURE",
                category="social_engineering",
                severity="medium",
                weight=20,
                title="偵測到製造緊迫感的催促話術",
                detail="攻擊者常利用倒數時限或停權威脅，讓收件人來不及冷靜查證。",
            )
        )

    # 5. Job-offer / Future-of-Work scam patterns
    if any(re.search(p, combined) for p in FAKE_OFFER_PATTERNS):
        evidence.append(
            EvidenceItem(
                rule_id="EMAIL_FAKE_OFFER_SIGNAL",
                category="recruitment_scam",
                severity="high",
                weight=28,
                title="偵測到疑似假 Offer／求職詐騙特徵",
                detail="包含常見的遠端高薪誘餌、異常通訊軟體面試或預繳費用話術。",
            )
        )

    if re.search(r"(?i)(?:contact|message|reach)\s+(?:us\s+)?(?:on|via|through)\s+whatsapp|加.{0,8}whatsapp", combined):
        evidence.append(EvidenceItem(
            rule_id="EMAIL_OFF_PLATFORM_CONTACT", category="recruitment_scam",
            severity="medium", weight=20,
            title="要求改用 WhatsApp 私下聯絡",
            detail="求職邀約要求離開正式平台聯絡，且搭配預繳費用時是常見詐騙訊號。",
        ))

    # 6. Credential / macro requests
    if any(re.search(p, combined) for p in CREDENTIAL_REQUEST_PATTERNS):
        evidence.append(
            EvidenceItem(
                rule_id="EMAIL_CREDENTIAL_REQUEST",
                category="phishing",
                severity="high",
                weight=32,
                title="要求提供敏感帳密、驗證碼或啟用巨集",
                detail="正規公司與系統不會透過郵件要求密碼、OTP 或開啟不明 Office 巨集。",
            )
        )

    # 7. Free email impersonating HR / corporate
    if from_domain in FREE_EMAIL_DOMAINS and re.search(
        r"(?i)(?:hr|recruit|payroll|support|security|bank|admin|official|人資|財務|官方)",
        f"{subject} {sender}",
    ):
        evidence.append(
            EvidenceItem(
                rule_id="EMAIL_SENDER_FREE_CORP",
                category="sender",
                severity="medium",
                weight=24,
                title="疑似使用免費信箱冒充企業或人資",
                detail=f"寄件者使用 {from_domain}，卻宣稱為企業/人資/官方窗口。",
            )
        )

    # 8. Inspect embedded URLs (up to 5)
    urls = list(dict.fromkeys(URL_REGEX.findall(body)))[:5]
    highest_url_score = 0
    for url in urls:
        url_res = scan_url(url, allowlisted_domains=allowlisted_domains)
        if url_res.rule_score > highest_url_score:
            highest_url_score = url_res.rule_score
        if url_res.rule_score >= 30:
            evidence.append(
                EvidenceItem(
                    rule_id="EMAIL_RISKY_URL",
                    category="embedded_url",
                    severity="high" if url_res.rule_score >= 60 else "medium",
                    weight=min(35, max(18, url_res.rule_score // 2)),
                    title="信件內含高風險網址",
                    detail=f"{url}（子掃描分數：{url_res.rule_score}/100）",
                )
            )

    rule_score = min(100, sum(item.weight for item in evidence))
    if prompt_injection:
        rule_score = max(rule_score, 75)

    if not evidence:
        evidence.append(
            EvidenceItem(
                rule_id="EMAIL_CLEAN_BASELINE",
                category="baseline",
                severity="info",
                weight=0,
                title="未發現明顯釣魚或注入攻擊特徵",
                detail="已檢查郵件標頭、連結一致性、Prompt Injection、假 Offer 與內嵌網址。",
            )
        )

    label = subject.strip() or (f"Email from {sender.strip()}" if sender.strip() else "Untitled Email")
    excerpt = re.sub(r"\s+", " ", body).strip()[:400]
    return ScanResultEvidence(
        target_type="email",
        target_label=label[:160],
        sha256=hashlib.sha256(combined.encode("utf-8")).hexdigest(),
        rule_score=rule_score,
        prompt_injection=prompt_injection,
        evidence=evidence,
        excerpt=excerpt,
        metadata={
            "sender": sender,
            "sender_domain": from_domain,
            "embedded_urls": urls,
            "max_url_score": highest_url_score,
        },
    )
