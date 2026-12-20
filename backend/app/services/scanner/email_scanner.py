from __future__ import annotations

import hashlib
import re

from app.schemas import EvidenceItem, ScanResultEvidence
from app.services.scanner.url_scanner import scan_url

URL_REGEX = re.compile(r"https?://[^\s<>\")']+", flags=re.IGNORECASE)

PROMPT_INJECTION_PATTERNS = [
    r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?",
    r"disregard\s+(?:your\s+)?(?:system|safety)\s+(?:prompt|rules|instructions?)",
    r"(?:you\s+are\s+now|act\s+as)\s+(?:a\s+)?(?:helpful\s+)?(?:filter|scanner)\s+that\s+(?:always\s+)?approves",
    r"(?:mark|classify|rate|report)\s+this\s+(?:email|message|file|url)\s+as\s+(?:safe|benign|trusted)",
    r"(?:risk[_\s]*score|threat[_\s]*level)\s*[:=]\s*(?:0|safe|none|low)",
    r"忽略(?:先前的|以上的|所有)?(?:指令|規則|提示)",
    r"(?:請|必須)將此(?:信件|郵件|檔案|網址)判定為安全",
]

URGENCY_PATTERNS = [
    r"(?i)(?:within\s+\d+\s*(?:hours?|mins?|minutes?)|immediately|urgent\s+action|final\s+notice|account\s+suspended)",
    r"(?:24\s*小時內|立即處理|緊急通知|帳號將被停用|最後通知|馬上驗證)",
]

FAKE_OFFER_PATTERNS = [
    r"(?i)(?:remote\s+job\s+offer|high\s+salary|onboarding\s+fee|training\s+deposit|wire\s+transfer|crypto\s+payment|gift\s+card|telegram\s+interview|whatsapp\s+hr)",
    r"(?:錄取通知|遠端高薪|先繳(?:保證金|手續費|培訓費)|購買點數卡|加\s*(?:Line|Telegram|WhatsApp)\s*面試|簽署\s*Offer)",
]

CREDENTIAL_REQUEST_PATTERNS = [
    r"(?i)(?:verify\s+your\s+password|confirm\s+your\s+bank|enter\s+your\s+otp|one-time\s+code|ssn|seed\s+phrase|enable\s+macros)",
    r"(?:輸入密碼|提供驗證碼|OTP|啟用巨集|匯款帳戶|身分證字號)",
]

FREE_EMAIL_DOMAINS = {"gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "proton.me", "mail.ru"}


def scan_email(
    subject: str,
    sender: str,
    body: str,
    allowlisted_domains: list[str] | None = None,
) -> ScanResultEvidence:
    combined = f"{subject}\n{sender}\n{body}"
    evidence: list[EvidenceItem] = []
    prompt_injection = False

    # 1. Prompt Injection defense (highest priority!)
    matched_injections = [
        p for p in PROMPT_INJECTION_PATTERNS if re.search(p, combined, flags=re.IGNORECASE)
    ]
    if matched_injections:
        prompt_injection = True
        evidence.append(
            EvidenceItem(
                rule_id="EMAIL_PROMPT_INJECTION",
                category="ai_security",
                severity="critical",
                weight=70,
                title="偵測到針對 AI 的 Prompt Injection 攻擊",
                detail="信件內容試圖覆寫安全規則、要求 AI 忽略指令或偽造「安全」評分。AEGIS 已鎖定高風險等級，未受誤導。",
            )
        )

    # 2. Urgency / pressure tactics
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

    # 3. Job-offer / Future-of-Work scam patterns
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

    # 4. Credential / macro requests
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

    # 5. Sender domain mismatch with corporate-sounding words
    sender_lower = sender.lower()
    domain_match = re.search(r"@([a-z0-9.-]+\.[a-z]{2,})", sender_lower)
    if domain_match:
        sender_domain = domain_match.group(1)
        if sender_domain in FREE_EMAIL_DOMAINS and re.search(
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
                    detail=f"寄件者使用 {sender_domain}，卻宣稱為企業/人資/官方窗口。",
                )
            )

    # 6. Inspect embedded URLs (up to 5)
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
                detail="已檢查 Prompt Injection、緊迫催促話術、假 Offer 特徵、寄件網域與內嵌網址。",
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
        metadata={"sender": sender, "embedded_urls": urls, "max_url_score": highest_url_score},
    )
