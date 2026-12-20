from __future__ import annotations

import hashlib
import ipaddress
import re
import socket
import ssl
from urllib.parse import urljoin, urlparse

import httpx

from app.schemas import EvidenceItem, ScanResultEvidence

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "rb.gy", "cutt.ly", "shorturl.at",
}

SUSPICIOUS_TLDS = {
    ".zip", ".mov", ".xyz", ".top", ".click", ".gq", ".tk", ".ml", ".cf", ".rest", ".loan", ".work",
}

PHISHING_KEYWORDS = {
    "login", "verify", "secure", "update", "account", "password", "bank", "wallet",
    "offer", "hr-portal", "payroll", "onboarding", "urgent", "signin", "mfa", "sso",
}

BRAND_IMPERSONATION_HINTS = {
    "microsoft", "google", "apple", "paypal", "github", "linkedin", "slack", "notion", "docusign",
}
OFFICIAL_BRAND_DOMAINS = {
    "microsoft.com", "microsoftonline.com", "live.com", "office.com", "outlook.com",
    "microsoft.com.tw", "google.com", "google.co.uk", "google.com.tw", "gmail.com",
    "apple.com", "apple.com.tw", "icloud.com", "paypal.com", "github.com", "github.io",
    "linkedin.com", "slack.com", "notion.so", "docusign.com",
}
COMMON_WORD_DOMAINS = {"apples.com", "motion.com", "apply.com", "stack.com", "black.com"}


def _is_local_address(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return host == "localhost" or host.endswith(".localhost")
    if ip.is_loopback or ip.is_link_local or ip.is_unspecified:
        return True
    private_ranges = (
        (ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("172.16.0.0/12"), ipaddress.ip_network("192.168.0.0/16"))
        if ip.version == 4
        else (ipaddress.ip_network("fc00::/7"),)
    )
    return any(ip in network for network in private_ranges)


def _looks_like_brand_typosquat(host: str, brand: str) -> bool:
    if host in COMMON_WORD_DOMAINS:
        return False
    compact = host.replace(".", "").replace("-", "")
    normalized = compact.replace("rn", "m").replace("1", "l").replace("0", "o")
    if brand in normalized and brand not in compact:
        return True
    if len(brand) < 6:
        return False
    # Catch one-edit variants such as paypaI / paypa1 while bounding work to short labels.
    for label in re.split(r"[.-]", host):
        token = re.sub(r"[^a-z0-9]", "", label)
        if len(token) < 6 or len(token) > 18:
            continue
        if abs(len(token) - len(brand)) > 1:
            continue
        previous = list(range(len(brand) + 1))
        for i, char in enumerate(token, 1):
            current = [i]
            for j, expected in enumerate(brand, 1):
                current.append(min(current[-1] + 1, previous[j] + 1, previous[j - 1] + (char != expected)))
            previous = current
        if previous[-1] == 1:
            return True
    return False


def _contains_brand_token(host: str, brand: str) -> bool:
    labels = re.split(r"[.-]", host)
    recognized_suffixes = (
        "secure", "login", "signin", "verify", "account", "support", "help",
        "update", "center", "alert", "review", "jobs", "offer", "online", "auth",
        "billing", "service", "identity", "portal", "id",
    )
    recognized_prefixes = ("login", "signin", "secure", "verify", "account", "auth", "my", "the")
    return any(
        label == brand
        or any(label == brand + suffix for suffix in recognized_suffixes)
        or any(label == prefix + brand for prefix in recognized_prefixes)
        for label in labels
    )


def _is_public_host(host: str) -> bool:
    """Block SSRF against loopback, private LAN, link-local, and metadata IPs."""
    if not host or host in ("localhost",):
        return False
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return False
    if not infos:
        return False
    for info in infos:
        ip_str = info[4][0]
        try:
            ip = ipaddress.ip_address(ip_str)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                return False
        except ValueError:
            return False
    return True


def _expand_short_url(url: str, max_hops: int = 4) -> str | None:
    """Safely expand redirects with HEAD-only requests (never downloads HTML body)."""
    current = url
    try:
        with httpx.Client(timeout=2.5, follow_redirects=False) as client:
            for _ in range(max_hops):
                host = (urlparse(current).hostname or "").lower()
                if not _is_public_host(host):
                    return None
                resp = client.head(current)
                loc = resp.headers.get("location")
                if resp.status_code in (301, 302, 303, 307, 308) and loc:
                    next_url = urljoin(current, loc)
                    if urlparse(next_url).scheme.lower() not in ("http", "https"):
                        return None
                    current = next_url
                else:
                    break
        return current if current != url else None
    except Exception:
        return None


def _check_tls_certificate(host: str, port: int = 443) -> tuple[bool, str]:
    """Perform a lightweight TLS handshake check without sending HTTP payloads."""
    if not _is_public_host(host):
        return True, "skipped_non_public"
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=2.5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True, "valid"
    except ssl.SSLCertVerificationError as exc:
        return False, f"憑證驗證失敗：{exc.verify_message or 'invalid certificate'}"
    except Exception:
        return True, "unreachable"


def scan_url(
    raw_url: str,
    allowlisted_domains: list[str] | None = None,
    *,
    network_check: bool = False,
) -> ScanResultEvidence:
    url = raw_url.strip()
    if not re.match(r"^https?://", url, flags=re.IGNORECASE):
        url = "http://" + url

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    path_and_query = f"{parsed.path or ''}?{parsed.query or ''}".lower()
    evidence: list[EvidenceItem] = []
    official_host = any(host == domain or host.endswith("." + domain) for domain in OFFICIAL_BRAND_DOMAINS)

    allowlist = {d.strip().lower() for d in (allowlisted_domains or []) if d.strip()}
    if host and any(host == d or host.endswith("." + d) for d in allowlist):
        return ScanResultEvidence(
            target_type="url",
            target_label=url,
            sha256=hashlib.sha256(url.encode("utf-8")).hexdigest(),
            rule_score=0,
            prompt_injection=False,
            evidence=[
                EvidenceItem(
                    rule_id="URL_ALLOWLISTED",
                    category="allowlist",
                    severity="info",
                    weight=0,
                    title="網域位於使用者信任白名單",
                    detail=f"{host} 已在設定中標記為信任網域。",
                )
            ],
            excerpt=url[:300],
            metadata={"host": host, "scheme": parsed.scheme},
        )

    if _is_local_address(host):
        return ScanResultEvidence(
            target_type="url",
            target_label=url,
            sha256=hashlib.sha256(url.encode("utf-8")).hexdigest(),
            rule_score=0,
            prompt_injection=False,
            evidence=[EvidenceItem(
                rule_id="URL_LOCAL_ADDRESS",
                category="baseline",
                severity="info",
                weight=0,
                title="本機或私有網路位址",
                detail="本機與私有網路網址不套用公開釣魚網域評分。",
            )],
            excerpt=url[:300],
            metadata={"host": host, "scheme": parsed.scheme, "local_address": True},
        )

    # 1. Plain HTTP check
    if parsed.scheme.lower() == "http":
        evidence.append(
            EvidenceItem(
                rule_id="URL_NO_TLS",
                category="transport",
                severity="low",
                weight=16,
                title="未使用 HTTPS 加密連線",
                detail="連線資料可能被竊聽或竄改，切勿在此輸入帳密。",
            )
        )

    # 2. Direct IP address URL
    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    private_ip = False
    if is_ip:
        private_ip = _is_local_address(host)
    if is_ip and not private_ip:
        evidence.append(
            EvidenceItem(
                rule_id="URL_IP_LITERAL",
                category="host",
                severity="high",
                weight=42,
                title="直接使用 IP 位址作為網址",
                detail=f"網址指向 {host} 而非正式網域名稱，常見於釣魚站或惡意下載伺服器。",
            )
        )

    # 3. Punycode / IDN homograph risk
    if "xn--" in host:
        evidence.append(
            EvidenceItem(
                rule_id="URL_PUNYCODE",
                category="host",
                severity="high",
                weight=45,
                title="偵測到 Punycode 國際化網域 (同形字風險)",
                detail=f"網域 {host} 使用 xn-- 編碼，可能模仿知名網站外觀進行釣魚。",
            )
        )

    # 4. Credential '@' trick
    if "@" in parsed.netloc:
        evidence.append(
            EvidenceItem(
                rule_id="URL_AT_OBFUSCATION",
                category="obfuscation",
                severity="critical",
                weight=55,
                title="網址包含 @ 符號偽裝",
                detail="攻擊者常用 https://google.com@evil.example 來隱藏真實目的地網域。",
            )
        )

    # 5. Shortener check
    if host in SHORTENERS:
        evidence.append(
            EvidenceItem(
                rule_id="URL_SHORTENER",
                category="redirect",
                severity="medium",
                weight=24,
                title="使用短網址服務隱藏真實目的地",
                detail=f"{host} 會將使用者重新導向至未知網址，建議先確認來源再開啟。",
            )
        )

    # 6. Suspicious TLD
    for tld in SUSPICIOUS_TLDS:
        if host.endswith(tld):
            evidence.append(
                EvidenceItem(
                    rule_id="URL_SUSPICIOUS_TLD",
                    category="domain",
                    severity="medium",
                    weight=22,
                    title=f"使用高風險常見頂級網域 ({tld})",
                    detail="此類廉價或新興頂級網域常被用於短期釣魚活動。",
                )
            )
            break

    # 7. Excessive subdomains
    if not is_ip and host.count(".") >= 4:
        evidence.append(
            EvidenceItem(
                rule_id="URL_EXCESS_SUBDOMAINS",
                category="domain",
                severity="medium",
                weight=20,
                title="子網域層級異常過多",
                detail=f"{host} 含有 {host.count('.')} 個分隔點，常用於把知名品牌字樣塞在前方誤導使用者。",
            )
        )

    # 8. Brand lookalike + phishing keywords
    matched_brands = [] if official_host else [
        b for b in BRAND_IMPERSONATION_HINTS
        if (_contains_brand_token(host, b) or _looks_like_brand_typosquat(host, b))
        and not host.endswith(f"{b}.com")
    ]
    matched_keywords = [k for k in PHISHING_KEYWORDS if k in host or k in path_and_query]
    if matched_brands:
        evidence.append(
            EvidenceItem(
                rule_id="URL_BRAND_IMPERSONATION",
                category="phishing",
                severity="high",
                weight=42,
                title="疑似冒用知名品牌名稱",
                detail=f"網址包含品牌字樣 ({', '.join(matched_brands)})，但主網域並非官方網域。",
            )
        )
    if matched_keywords:
        weight = min(30, 10 + 5 * len(matched_keywords))
        evidence.append(
            EvidenceItem(
                rule_id="URL_PHISHING_KEYWORDS",
                category="phishing",
                severity="medium" if weight < 25 else "high",
                weight=weight,
                title="包含敏感或釣魚常見關鍵字",
                detail=f"偵測到：{', '.join(matched_keywords[:6])}。",
            )
        )

    # 9. Unusual port or very long URL
    if parsed.port and parsed.port not in (80, 443):
        evidence.append(
            EvidenceItem(
                rule_id="URL_UNUSUAL_PORT",
                category="transport",
                severity="medium",
                weight=18,
                title=f"使用非標準連接埠 ({parsed.port})",
                detail="一般正式網站少用非 80/443 連接埠提供服務。",
            )
        )
    if len(url) > 180:
        evidence.append(
            EvidenceItem(
                rule_id="URL_EXCESS_LENGTH",
                category="obfuscation",
                severity="low",
                weight=12,
                title="網址長度異常偏長",
                detail="過長的網址常用於隱藏真正網域或帶入混淆參數。",
            )
        )

    # 10. Optional safe online checks (HEAD redirect expansion + TLS cert validation)
    expanded_url: str | None = None
    if network_check and host in SHORTENERS:
        expanded_url = _expand_short_url(url)
        if expanded_url:
            dest_scan = scan_url(expanded_url, allowlisted_domains=allowlisted_domains, network_check=False)
            evidence.append(
                EvidenceItem(
                    rule_id="URL_SHORTENER_EXPANDED",
                    category="redirect",
                    severity="high" if dest_scan.rule_score >= 40 else "info",
                    weight=min(40, dest_scan.rule_score // 2) if dest_scan.rule_score >= 30 else 0,
                    title="已展開短網址真實目的地",
                    detail=f"導向至：{expanded_url}（目的地靜態風險：{dest_scan.rule_score}/100）",
                )
            )

    tls_status = "not_checked"
    if network_check and parsed.scheme.lower() == "https" and not is_ip:
        tls_ok, tls_msg = _check_tls_certificate(host, parsed.port or 443)
        tls_status = tls_msg
        if not tls_ok:
            evidence.append(
                EvidenceItem(
                    rule_id="URL_TLS_INVALID",
                    category="transport",
                    severity="high",
                    weight=40,
                    title="HTTPS 憑證無效或已過期",
                    detail=tls_msg,
                )
            )

    rule_score = min(100, sum(item.weight for item in evidence))
    if not evidence:
        evidence.append(
            EvidenceItem(
                rule_id="URL_CLEAN_BASELINE",
                category="baseline",
                severity="info",
                weight=0,
                title="未發現明顯釣魚網址特徵",
                detail="已檢查連線協定、IP 直連、Punycode、品牌仿冒與可疑關鍵字。",
            )
        )

    metadata: dict[str, object] = {
        "host": host,
        "scheme": parsed.scheme,
        "extracted_keywords": matched_keywords[:6],
        "tls_status": tls_status,
    }
    if expanded_url:
        metadata["expanded_url"] = expanded_url

    return ScanResultEvidence(
        target_type="url",
        target_label=url,
        sha256=hashlib.sha256(url.encode("utf-8")).hexdigest(),
        rule_score=rule_score,
        prompt_injection=False,
        evidence=evidence,
        excerpt=url[:300],
        metadata=metadata,
    )
