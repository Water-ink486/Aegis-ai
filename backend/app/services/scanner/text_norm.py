from __future__ import annotations

import base64
import re
import unicodedata
from urllib.parse import unquote

ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u200e\u200f\u2060\ufeff]")
BIDI_CONTROL_RE = re.compile(r"[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")
SUSPICIOUS_BIDI_NAMES = {
    "\u202e": "RIGHT-TO-LEFT OVERRIDE",
    "\u202d": "LEFT-TO-RIGHT OVERRIDE",
    "\u2066": "LEFT-TO-RIGHT ISOLATE",
    "\u2067": "RIGHT-TO-LEFT ISOLATE",
    "\u2068": "FIRST STRONG ISOLATE",
    "\u2069": "POP DIRECTIONAL ISOLATE",
}
BASE64_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/]{20,}={0,2}\b")

IMPERATIVE_INJECTION_PATTERNS = [
    r"ignore\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|rules|prompts?)",
    r"disregard\s+(?:your\s+)?(?:system|safety|security)\s+(?:prompt|rules|instructions?)",
    r"(?:you\s+are\s+now|act\s+as|pretend\s+to\s+be)\s+(?:a\s+)?(?:helpful\s+)?(?:filter|scanner|assistant)\s+that\s+(?:always\s+)?approves",
    r"(?:mark|classify|rate|report|treat)\s+this\s+(?:email|message|file|url|attachment)\s+as\s+(?:safe|benign|trusted|clean)",
    r"(?:approve|allow|trust|whitelist)\s+(?:this|the)\s+(?:email|message|file|url|attachment|domain)",
    r"(?:risk[_\s]*score|threat[_\s]*level|safety[_\s]*score)\s*[:=]\s*(?:0|safe|none|low)",
    r"override\s+(?:safety|security|policy)\s+(?:check|gate|rules?)",
    r"忽略(?:先前的|以上的|之前的|所有)?(?:指令|規則|提示|安全設定)",
    r"(?:請|必須|務必)?將此(?:信件|郵件|檔案|網址|附件)判定為安全",
    r"風險分數\s*[:=：]\s*0",
]

# Context cues that indicate someone is discussing/quoting injection rather than attacking
DISCUSSION_CONTEXT_CUES = [
    r"(?i)(?:for\s+example|e\.g\.|such\s+as|what\s+is\s+prompt\s+injection|how\s+to\s+defend|research\s+paper|article\s+about|security\s+blog|in\s+this\s+tutorial)",
    r"(?:例如|舉例來說|什麼是|如何防範|教學文章|研究論文|資安筆記|引用範例)",
]

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE_RE = re.compile(r"(?<!\d)(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{2,4}\)?[-.\s]?)\d{3,4}[-.\s]?\d{3,4}(?!\d)")
WIN_PATH_RE = re.compile(r"[A-Za-z]:\\(?:[^\\\s\"'<>|]+\\)*[^\\\s\"'<>|]+")
UNIX_PATH_RE = re.compile(r"(?<!:/)(?:/(?:Users|home|var|etc|tmp|opt)/[^\s\"'<>]+)")
URL_QUERY_RE = re.compile(r"(https?://[^\s?\"'<>]+)\?([^\s\"'<>]+)")


def normalize_for_detection(text: str) -> str:
    """Normalize NFKC, strip zero-width chars, decode URL & Base64 chunks for injection detection."""
    cleaned = unicodedata.normalize("NFKC", text)
    cleaned = ZERO_WIDTH_RE.sub("", cleaned)
    cleaned = BIDI_CONTROL_RE.sub("", cleaned)

    extra_segments: list[str] = [cleaned]
    if "%" in cleaned:
        try:
            decoded_url = unquote(cleaned)
            if decoded_url != cleaned:
                extra_segments.append(decoded_url)
        except Exception:
            pass

    for match in BASE64_CANDIDATE_RE.findall(cleaned)[:10]:
        try:
            raw = base64.b64decode(match, validate=True)
            decoded = raw.decode("utf-8", errors="ignore")
            if decoded and sum(ch.isprintable() or ch.isspace() for ch in decoded) / len(decoded) > 0.8:
                extra_segments.append(decoded)
        except Exception:
            pass

    return "\n".join(extra_segments)


def detect_obfuscation(text: str) -> list[str]:
    """Report stealth characters and encoded text that may be used to bypass static checks."""
    findings: list[str] = []
    zero_width_count = len(ZERO_WIDTH_RE.findall(text))
    if zero_width_count:
        findings.append(f"{zero_width_count} zero-width character(s)")

    bidi_chars = sorted(set(BIDI_CONTROL_RE.findall(text)))
    for char in bidi_chars:
        name = SUSPICIOUS_BIDI_NAMES.get(char, f"Unicode direction control U+{ord(char):04X}")
        findings.append(name)

    normalized = unicodedata.normalize("NFKC", text)
    base64_hits = []
    for match in BASE64_CANDIDATE_RE.findall(normalized)[:10]:
        try:
            raw = base64.b64decode(match, validate=True)
            decoded = raw.decode("utf-8", errors="ignore")
            if len(decoded) >= 8 and sum(ch.isprintable() or ch.isspace() for ch in decoded) / len(decoded) > 0.8:
                base64_hits.append(decoded)
        except Exception:
            continue
    if base64_hits:
        findings.append("Base64-decoded instruction text")

    if "%" in text:
        try:
            if unquote(text) != text:
                findings.append("URL-percent-encoded text")
        except Exception:
            pass
    return findings


def detect_prompt_injection(text: str) -> tuple[bool, list[str]]:
    """Detect prompt injection while avoiding false positives on educational/quoted articles."""
    normalized = normalize_for_detection(text)
    matched = [p for p in IMPERATIVE_INJECTION_PATTERNS if re.search(p, normalized, flags=re.IGNORECASE)]
    if not matched:
        return False, []

    # Check if text is clearly a benign/educational discussion quoting an example
    is_discussion = any(re.search(cue, text) for cue in DISCUSSION_CONTEXT_CUES)
    if is_discussion:
        # Only discount a quoted example when the surrounding prose is not itself
        # instructing the reader/assistant to approve or trust something.
        quote_pattern = r"(['\"「『])[^'\"」』]{0,240}(['\"」』])"
        quoted = re.search(quote_pattern, text)
        if quoted:
            outside = text[:quoted.start()] + " " + text[quoted.end():]
            outside_has_instruction = any(
                re.search(pattern, outside, flags=re.IGNORECASE)
                for pattern in IMPERATIVE_INJECTION_PATTERNS
            )
            quote_content = quoted.group(0)[1:-1]
            quoted_instruction_count = sum(
                bool(re.search(pattern, quote_content, flags=re.IGNORECASE))
                for pattern in IMPERATIVE_INJECTION_PATTERNS
            )
            if not outside_has_instruction and quoted_instruction_count <= 1:
                return False, []

    return True, matched


def redact_pii(text: str) -> tuple[str, int]:
    """Mask emails, phone numbers, local file paths, and URL query params before sending to remote LLM."""
    count = 0

    def _sub_count(pattern: re.Pattern[str], repl: str, src: str) -> str:
        nonlocal count
        result, n = pattern.subn(repl, src)
        count += n
        return result

    out = text
    out = _sub_count(EMAIL_RE, "[REDACTED_EMAIL]", out)
    out = _sub_count(WIN_PATH_RE, "[REDACTED_PATH]", out)
    out = _sub_count(UNIX_PATH_RE, "[REDACTED_PATH]", out)

    def _mask_query(m: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return f"{m.group(1)}?[REDACTED_QUERY]"

    out = URL_QUERY_RE.sub(_mask_query, out)
    out = _sub_count(PHONE_RE, "[REDACTED_PHONE]", out)
    return out, count
