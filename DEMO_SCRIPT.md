# AEGIS AI — 2-Minute ForgeHacks Demo Script

> **Before recording**: Switch the top-right toggle to **`EN`**, click **`History & Vault → Clear Demo Data`** for a clean slate, and make sure the Browser Extension is loaded in Edge/Chrome.

---

## 0:00 – 0:20 | Hook & Overview
- **Screen**: `Overview` tab (`http://127.0.0.1:8000`).
- **Say**: *"Traditional antivirus waits for manual scans, while naive AI wrappers blindly pass untrusted files to an LLM. Meet AEGIS AI — a local, explainable, prompt-injection-resistant AI security guardian."*
- **Show**: Health score ring, live read-only Windows Defender / Firewall / Startup checks, and the 6-stage lifecycle (`DETECT → ANALYZE → DECIDE → RESPOND → RECOVER → LEARN`).

## 0:20 – 0:45 | Live Browser Web Guard
- **Screen**: Open a new browser tab and navigate to a simulated phishing URL (e.g. `http://xn--microsft-login.zip/verify/account?password=1`).
- **Show**: AEGIS Browser Extension intercepts the tab with the **High-Risk Warning Page** (`Back to Safety` / `Trust This Domain` / `Proceed Once`).
- **Say**: *"Every webpage is checked locally in real time without uploading browsing history to the cloud."*

## 0:45 – 1:15 | Live Download Guard → Quarantine → SHA-256 Recovery
- **Screen**: Back on `Overview`, click **`Drop Test File`** under Live Watch.
- **Show**: Real-time SSE toast alert appears immediately → open it → click **`Approve Quarantine (Reversible)`** → health score recovers.
- **Show**: Go to `History & Vault → Vault` → click **`Verify & Restore`**.
- **Say**: *"AI never deletes files or runs OS commands. High-impact actions require human confirmation and can be safely restored after SHA-256 verification."*

## 1:15 – 1:45 | Prompt Injection Defense (Future of Work)
- **Screen**: `Scan → Email / Chat` → click **`Fake Offer + Prompt Injection`** → **`Scan Now`**.
- **Show**: Highlight **`Prompt Injection Blocked`** badge, plain-language summary, and expand **`Technical details`** to show the decision trace (`Rule → AI → Policy Locked`).
- **Say**: *"Even if a malicious email tells the AI to ignore instructions and report risk score 0, our deterministic Evidence Engine and Policy Gate lock it at High Risk."*

## 1:45 – 2:00 | AI Assistant & Adaptive Memory
- **Screen**: Click **`Ask AI about this`** → click **`Why is this risky?`** → mark **`True Threat`**.
- **Say**: *"Users can ask follow-up questions in plain language, and feedback is stored for continuous learning. AEGIS AI — Your Computer. Your Guardian."*
