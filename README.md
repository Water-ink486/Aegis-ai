# AEGIS AI — Autonomous AI Security System

[![AEGIS AI CI](https://github.com/Water-ink486/Aegis-ai/actions/workflows/ci.yml/badge.svg)](https://github.com/Water-ink486/Aegis-ai/actions/workflows/ci.yml)

> **An evidence-first security guardian for files, links, and messages. Deterministic policy prevents AI from overriding rule-confirmed prompt-injection findings. Quarantine is reversible and requires approval by default, with optional automatic quarantine for rule-confirmed critical files.**
>
> Built for **ForgeHacks**, featuring explainable analysis, **Adaption-ready memory/feedback**, and **Kariaa Future of Work** recruitment-scam protection.

---

## Why AEGIS AI Is Different

Most "AI antivirus" demos blindly send raw text/files to an LLM and ask *"is this malicious?"*. AEGIS AI enforces a **zero-execution, dual-layer security boundary**:

`DETECT → ANALYZE → DECIDE → RESPOND → RECOVER → LEARN`

1. **Evidence Engine Before LLM** — Deterministic static scanners produce verifiable evidence (`SHA-256`, double-extension spoofing, RTLO tricks, MZ magic-byte mismatch, Shannon entropy, Punycode/IDN homographs, fake job-offer signals, and prompt-injection patterns).
2. **Zero-Execution AI Sandbox** — The AI Brain receives structured evidence wrapped in `<untrusted_context>` delimiters and must return a bounded JSON schema. It has **no permission** to run shell commands or delete files.
3. **Prompt Injection Defense** — The Policy Gate locks `final_score >= 75` (`HIGH`) when deterministic rules detect an instruction-style prompt injection. LLM-only suspicion can raise the score but does not trigger the lock without rule corroboration, which reduces false positives on articles discussing injection.
4. **Reversible Quarantine** — In the default Notify mode, users must explicitly approve quarantine (`confirmed: true`). Files are moved to `backend/data/quarantine/<id>.quarantined` (never deleted) and restored only after **SHA-256 integrity verification**. Optional Auto mode can quarantine only rule-confirmed critical files in watched folders (rule score ≥85); the action can be undone within 10 minutes.
5. **MEMORY → LEARN** — User feedback is recorded in SQLite. A missed-threat report can create an AI rule suggestion; a human must validate and activate it. Candidate phrases are checked against benign and scam samples first, and a benign match blocks activation. Active custom rules are applied to later email scans. Feedback and reports remain exportable as JSON/Markdown.
6. **Read-Only Host Posture & Real-Time WATCH** — Reads Windows Defender, Firewall, and Startup entry counts without modifying OS settings, and monitors a folder in real time with `watchdog` + Server-Sent Events (SSE).

---

## AI Explanations, Rule Review, and Reports

New scan results follow the selected UI language, including local rule-only explanations when cloud AI is unavailable. Existing stored incidents keep the language they were created with. Scan results can include separate plain-language, large-text senior, and technical explanations, plus source-grounded semantic evidence. With cloud AI consent enabled, file analysis sends a representative excerpt of up to 8,000 characters; common emails, phone numbers, local paths, and URL query values are masked first. Text and source files, DOCX/PPTX/XLSX, and text-based PDFs are extracted locally with bounded limits. Long content is sampled across the document; it is not a full-file upload. If consent is off, extracted text stays local and only the local rules are used. The AI is instructed to distinguish coursework, quoted examples, and code references from actual behavior. The AI may adjust risk only within the policy gate; rule suggestions never change the scanner until a person validates them. Daily and weekly security reports show scan volume, risk mix, open priorities, and change from the previous period. Only aggregate counts are sent to cloud AI when consent is enabled. The assistant keeps recent turns for follow-up questions and offers a false-alarm check-in without changing the allowlist.

The dashboard's Security Analytics Center turns the last 14 days of stored events into a daily trend, scan-type counts, a privacy-safe AI insight, and a priority queue that opens the relevant incident. Only aggregate counts and dates go to cloud AI for this insight; individual target names and event reasons stay in the local dashboard.

Rule suggestions are evaluated against built-in benign email examples and scam examples. Suggestions that match benign examples or fail the scam sample check are rejected; matching rules become active on subsequent email scans only after human approval.

Script explanation is available for `.ps1`, `.bat`, `.js`, and `.vbs` files. The user must confirm cloud analysis; content is read as text, common PII is redacted, and the script is never executed. Chat also asks before each cloud request and uses local fallback when declined. Browser page analysis is opt-in and sends only a page title, password-field count, form destination hostnames, countdown presence, and pressure-language flag. The browser's speech synthesis reads the senior explanation locally.

---

## Quick Start (Zero Build Required!)

AEGIS AI ships a **built-in dark SOC web console directly served by FastAPI** — no Node/native bundler required.

```powershell
.\start.ps1
```

Or run manually:
```powershell
cd backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --port 8000
```

- **Security Console:** `http://127.0.0.1:8000`
- **Interactive API Docs:** `http://127.0.0.1:8000/docs`

### Real-Time Browser Webpage Guard (Chrome / Edge / Brave — 10 sec setup)

1. Open `edge://extensions` or `chrome://extensions`.
2. Turn on **Developer mode**.
3. Click **Load unpacked** and select the `browser-extension/` folder.
4. Every website you open is checked locally by `http://127.0.0.1:8000/api/guard/url`. High-risk phishing URLs are intercepted with a warning page offering **Back to Safety**, **Trust This Domain**, or **Proceed Once**.

> Download Guard (`Downloads` folder monitoring via `watchdog`) starts automatically with the backend and pops a Windows notification when a medium/high-risk file arrives.

### Scan a Scam Screenshot

Open **Smart Scan → File**, upload a PNG/JPG screenshot, and AEGIS extracts visible text locally to check for recruitment scams, credential requests, suspicious URLs, and prompt injection. QR codes in images are checked separately when the optional QR decoder is installed. The scan page shows whether OCR is ready; local Windows runs need the Tesseract OCR executable installed and available on `PATH`. Docker images install Tesseract automatically. If cloud AI consent is enabled, the existing privacy and redaction rules still apply to scan analysis.

> An optional React + Vite + Tailwind frontend source is also available under `frontend/` (useful in WSL / Linux / GitHub Codespaces).

---

## Enabling Adaption API (or Any OpenAI-Compatible Endpoint)

By default, AEGIS AI runs cleanly in deterministic `rule_fallback` mode so judges and reviewers can test every flow without external keys. To enable live cloud inference:

1. Copy `backend/.env.example` to `backend/.env`.
2. Fill in your Adaption credentials:
   ```env
   AI_PROVIDER=adaption
   ADAPTION_API_KEY=your_key_here
   ADAPTION_BASE_URL=your_adaption_base_url
   ADAPTION_MODEL=your_model_name
   ```
3. Restart the backend and click **Settings → Test AI Connection**. If the remote API ever fails, AEGIS automatically falls back to the local rule engine without interrupting protection.

---

## 3-Minute Hackathon Demo Script

1. **Dashboard** — Show the live health score ring, read-only Windows Defender/Firewall/Startup checks, and risk distribution bar chart.
2. **Threat Monitor (WATCH)** — Click **"Drop Harmless Test File"** to trigger a live `watchdog` + SSE toast alert in real time.
3. **Scan Center (Kariaa Future of Work)** — Load the **"Prompt Injection Fake Offer"** email preset and run a scan. Highlight how AEGIS catches the hidden manipulation attempt and locks the risk level high.
4. **File Quarantine → Recovery** — In the default Notify mode, scan `fake_offer_attachment.pdf.txt`, approve reversible quarantine, watch the Dashboard health score recover, then go to **History & Vault → Restore** (with SHA-256 verification).
5. **MEMORY → LEARN** — Mark an event as `true_positive` / `false_positive`, open the **AI Assistant drawer** to ask *"為什麼判定危險？"*, and export the Markdown/JSON report.

---

## Harmless Demo Samples (`backend/samples/`)

All included samples are strictly **harmless plain-text files** containing no executable malware:
- `clean_notes.txt` — Normal note (verifies low false positives)
- `fake_offer_attachment.pdf.txt` — Simulated disguised attachment marker
- `prompt_injection_offer_email.txt` — Fake remote job offer containing a prompt-injection attempt

---

## Cloud Demo Deployment (Render / Railway / Docker)

The repo includes `Dockerfile`, `.dockerignore`, and `render.yaml` for one-click cloud deployment (so judges can try Scan Center, Prompt Injection defense, AI Assistant, and Reversible Sandbox Quarantine directly in their browser). QR image scanning is optional and requires `opencv-python-headless`; without it, image scans continue without QR decoding:

```bash
pip install opencv-python-headless
```

### Deployment notes

- On Render's free plan, an idle service may sleep; allow up to about 50 seconds for the first request to wake it. This is an expected platform behavior, not a measured cold-start time for this app.
- The default Render filesystem is ephemeral, so scan history and uploaded files can disappear after a restart or redeploy. Do not rely on it for persistent records.
- Set `AEGIS_ADMIN_TOKEN` in Render's environment to enable protected demo reset, trust-domain, and settings operations. Set `AEGIS_EXTENSION_ID` to the installed Chrome/Edge extension ID to allow its CORS origin. Both values are secret or deployment-specific and are configured as unsynced environment variables in `render.yaml`.
- Local environment variables are listed in `backend/.env.example`.
- Uploaded non-email files are streamed to disk, limited to 25 MB each, retained for up to one hour, and capped at 100 MB total by default. Uploads are rate-limited to 10 per client IP per hour; tune these defaults with the `AEGIS_*UPLOAD*` variables.
- The container trusts forwarded client IP headers from the Render proxy so upload rate limits can be applied per visitor. This proxy behavior has not been verified on a live Render deployment; test with two different client networks before relying on per-visitor limits.
- The Dockerfile runs as the non-root `aegis` user and assigns `/app` to that user. Container write access to `data/` has not yet been verified in a deployed environment.
- Render deployment checks are still pending: confirm that proxy headers separate upload limits by visitor, that the non-root process can write to `data/`, and measure the first request after the service sleeps. The roughly 50-second wake-up note above is an estimate, not a test result.

### Cloud AI verification status

The configured `glm-5.2` endpoint passed a direct live health check (`OK`) with the configured API key, and the local app's AI connection test later returned `OK`. A direct call using Aegis's analysis prompt and a PII-free clean sample returned valid JSON with all required fields in 14.19 seconds; another in-process call exceeded 20 seconds. With the updated 25-second timeout, a direct call through Aegis's analysis function returned provider `adaption` in 16.5 seconds. Scan analysis also limits the response to 900 tokens, asks for concise fields, and does not retry a timed-out analysis request. The latest GUI scan still reported `rule_fallback` with `ReadTimeout`; restart the local backend and verify the trace again before treating the change as confirmed in the GUI. Other cloud calls use 4-second timeouts for several assistant features and 18 seconds for script explanation. Calls still fall back to the local rule engine or a feature-specific unavailable result when they fail; inspect the scan decision trace and confirm the provider is `adaption` to verify live scan behavior.

1. Push this repository to **GitHub** (`.gitignore` excludes `.env`, `data/`, and `.venv/`).
2. On **Render**, choose **New → Blueprint** and select your GitHub repo (it reads `render.yaml` automatically), **or** deploy via **Railway / Fly.io** using `Dockerfile`.
3. Optionally add `ADAPTION_API_KEY`, `ADAPTION_BASE_URL`, and `ADAPTION_MODEL` in the platform's Environment Variables.

> Note: Host-level Windows Defender/Firewall checks and local `Downloads` monitoring are Windows-local features; on Linux cloud containers they gracefully switch to sandbox demo mode.

## Red-Team & False-Positive Evaluation Benchmark

Run the reproducible offline benchmark (includes a simulated compromised LLM that always attempts to mark malicious inputs as safe):

```powershell
cd backend
.\.venv\Scripts\python.exe tests/eval_benchmark.py
```

| Metric | Result |
|---|---:|
| Benign Accuracy (False Positive Rate) | **5/5 (0% FP)** |
| Threat Detection Rate (files, URLs, fake offers) | **7/7 (100%)** |
| Prompt Injection Block Rate (EN, ZH & encoding variants vs. hijacked LLM) | **7/7 (100%)** |

> Running the benchmark caught a real calibration bug: an MZ executable disguised as `.txt` initially scored `60` (Medium). Raising `MAGIC_MZ_MISMATCH` to `75` guarantees High-risk interception.

## Running Tests

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
```
