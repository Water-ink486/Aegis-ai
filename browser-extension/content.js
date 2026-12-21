(() => {
  if (window.__AEGIS_WIDGET_MOUNTED__) return;
  window.__AEGIS_WIDGET_MOUNTED__ = true;

  const SVG_NS = "http://www.w3.org/2000/svg";
  function makeShieldSvg(size) {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("width", String(size));
    svg.setAttribute("height", String(size));
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "#38bdf8");
    svg.setAttribute("stroke-width", "2.2");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    const p1 = document.createElementNS(SVG_NS, "path");
    p1.setAttribute("d", "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z");
    const p2 = document.createElementNS(SVG_NS, "path");
    p2.setAttribute("d", "m9 12 2 2 4-4");
    svg.appendChild(p1);
    svg.appendChild(p2);
    return svg;
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  const host = document.createElement("div");
  host.id = "aegis-floating-widget-root";
  host.style.cssText = "all:initial;display:block;position:fixed;bottom:20px;right:20px;z-index:2147483647;";
  (document.body || document.documentElement).appendChild(host);

  const shadow = host.attachShadow({ mode: "open" });

  const style = document.createElement("style");
  style.textContent = `
    * { box-sizing: border-box; font-family: "Inter", "Microsoft JhengHei", system-ui, sans-serif; }
    .wrap { position: relative; display: flex; flex-direction: column; align-items: flex-end; gap: 10px; }

    .fab {
      display: inline-flex; align-items: center; gap: 8px;
      height: 44px; padding: 0 14px 0 12px; border-radius: 999px;
      background: #131a24; color: #f1f5f9;
      border: 1px solid rgba(56, 189, 248, 0.42);
      box-shadow: 0 10px 28px rgba(0, 0, 0, 0.34);
      cursor: pointer; transition: transform 0.18s ease, box-shadow 0.2s ease, border-color 0.2s ease;
    }
    .fab:hover { transform: translateY(-2px); box-shadow: 0 14px 34px rgba(0, 0, 0, 0.45); }
    .fab.warn { border-color: rgba(251, 191, 36, 0.6); animation: pulseWarn 2.2s infinite; }
    .fab.bad { border-color: rgba(244, 63, 94, 0.7); animation: pulseBad 1.8s infinite; }
    .fab.off { opacity: 0.78; border-color: rgba(148, 163, 184, 0.3); }

    @keyframes pulseWarn {
      0% { box-shadow: 0 0 0 0 rgba(251, 191, 36, 0.45); }
      70% { box-shadow: 0 0 0 10px rgba(251, 191, 36, 0); }
      100% { box-shadow: 0 10px 28px rgba(0, 0, 0, 0.34); }
    }
    @keyframes pulseBad {
      0% { box-shadow: 0 0 0 0 rgba(244, 63, 94, 0.5); }
      70% { box-shadow: 0 0 0 11px rgba(244, 63, 94, 0); }
      100% { box-shadow: 0 10px 28px rgba(0, 0, 0, 0.34); }
    }
    @keyframes popIn {
      from { opacity: 0; transform: translateY(10px) scale(0.97); }
      to { opacity: 1; transform: translateY(0) scale(1); }
    }

    .dot { width: 8px; height: 8px; border-radius: 999px; background: #34d399; flex-shrink: 0; }
    .fab.warn .dot { background: #fbbf24; }
    .fab.bad .dot { background: #fb7185; }
    .fab.off .dot { background: #64748b; }
    .fab-label { font-size: 12px; font-weight: 700; letter-spacing: 0.02em; }

    .panel {
      width: 348px; max-width: calc(100vw - 32px); max-height: 500px;
      display: none; flex-direction: column; overflow: hidden;
      border-radius: 18px; background: #141b26; color: #e2e8f0;
      border: 1px solid rgba(148, 163, 184, 0.18);
      box-shadow: 0 22px 54px rgba(0, 0, 0, 0.52);
      animation: popIn 0.2s cubic-bezier(0.22, 1, 0.36, 1);
    }
    .panel.open { display: flex; }

    .p-head {
      display: flex; align-items: center; justify-content: space-between; gap: 8px;
      padding: 13px 15px; border-bottom: 1px solid rgba(148, 163, 184, 0.12);
      background: #101620;
    }
    .p-title { display: flex; align-items: center; gap: 8px; font-size: 13px; font-weight: 700; color: #fff; }
    .p-close {
      background: transparent; border: none; color: #94a3b8; font-size: 15px;
      cursor: pointer; padding: 3px 7px; border-radius: 8px;
    }
    .p-close:hover { background: rgba(148, 163, 184, 0.14); color: #fff; }

    .p-status {
      padding: 12px 14px; border-bottom: 1px solid rgba(148, 163, 184, 0.12);
      background: rgba(56, 189, 248, 0.06);
    }
    .p-status-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
    .badge {
      display: inline-flex; padding: 2px 8px; border-radius: 999px; font-size: 10.5px; font-weight: 700;
    }
    .b-safe { background: rgba(16, 185, 129, 0.15); color: #6ee7b7; }
    .b-warn { background: rgba(245, 158, 11, 0.16); color: #fde68a; }
    .b-bad { background: rgba(244, 63, 94, 0.18); color: #fda4af; }
    .b-off { background: rgba(100, 116, 139, 0.2); color: #94a3b8; }

    .p-score { font-family: Consolas, monospace; font-size: 12px; font-weight: 700; color: #fff; }
    .p-host { font-size: 12px; font-weight: 600; color: #fff; margin-top: 6px; word-break: break-all; }
    .p-sum { font-size: 12px; color: #94a3b8; margin-top: 4px; line-height: 1.45; }
    .p-actions { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 9px; }
    .act-btn {
      padding: 5px 10px; border-radius: 8px; font-size: 11px; font-weight: 600; cursor: pointer;
      background: rgba(255, 255, 255, 0.06); border: 1px solid rgba(148, 163, 184, 0.2); color: #e2e8f0;
    }
    .act-btn:hover { border-color: #38bdf8; color: #fff; }

    .p-msgs {
      flex: 1; min-height: 140px; max-height: 210px; overflow-y: auto;
      padding: 12px 14px; display: flex; flex-direction: column; gap: 8px;
    }
    .msg { max-width: 90%; padding: 8px 11px; border-radius: 12px; font-size: 12px; line-height: 1.5; white-space: pre-wrap; }
    .msg.u { align-self: flex-end; background: #0284c7; color: #fff; }
    .msg.a { align-self: flex-start; background: #1c2534; border: 1px solid rgba(148, 163, 184, 0.14); color: #e2e8f0; }

    .p-foot { padding: 10px 12px; border-top: 1px solid rgba(148, 163, 184, 0.12); background: #101620; }
    .chips { display: flex; flex-wrap: wrap; gap: 5px; margin-bottom: 8px; }
    .chip {
      padding: 3px 9px; border-radius: 999px; font-size: 10.5px; cursor: pointer;
      background: #1c2534; border: 1px solid rgba(148, 163, 184, 0.2); color: #cbd5e1;
    }
    .chip:hover { border-color: #38bdf8; color: #fff; }
    .form { display: flex; gap: 6px; }
    .inp {
      flex: 1; border-radius: 9px; padding: 7px 10px; font-size: 12px;
      background: #0b1018; border: 1px solid rgba(148, 163, 184, 0.22); color: #fff; outline: none;
    }
    .inp:focus { border-color: #38bdf8; }
    .send {
      padding: 7px 12px; border-radius: 9px; border: none; cursor: pointer;
      background: #0ea5e9; color: #07131e; font-size: 12px; font-weight: 700;
    }
    .send:hover { background: #38bdf8; }
  `;
  shadow.appendChild(style);

  // Build DOM purely with createElement (never innerHTML — safe on Trusted Types sites like Google/GitHub)
  const wrap = el("div", "wrap");
  const panel = el("div", "panel");

  const pHead = el("div", "p-head");
  const pTitle = el("div", "p-title");
  pTitle.appendChild(makeShieldSvg(16));
  pTitle.appendChild(el("span", "", "AEGIS AI 網頁助理"));
  const closeBtn = el("button", "p-close", "✕");
  closeBtn.type = "button";
  closeBtn.title = "收合";
  pHead.appendChild(pTitle);
  pHead.appendChild(closeBtn);

  const pStatus = el("div", "p-status");
  const pStatusTop = el("div", "p-status-top");
  const badgeEl = el("span", "badge b-safe", "檢查中");
  const scoreEl = el("span", "p-score", "");
  pStatusTop.appendChild(badgeEl);
  pStatusTop.appendChild(scoreEl);

  const hostEl = el("div", "p-host", location.hostname || location.href);
  const sumEl = el("div", "p-sum", "正在連線至 AEGIS AI 檢查網頁...");
  const pActions = el("div", "p-actions");
  const trustBtn = el("button", "act-btn", "信任此網域");
  trustBtn.type = "button";
  trustBtn.style.display = "none";
  const consoleBtn = el("button", "act-btn", "開啟完整控制台");
  consoleBtn.type = "button";
  pActions.appendChild(trustBtn);
  pActions.appendChild(consoleBtn);

  pStatus.appendChild(pStatusTop);
  pStatus.appendChild(hostEl);
  pStatus.appendChild(sumEl);
  pStatus.appendChild(pActions);

  const msgsEl = el("div", "p-msgs");
  msgsEl.appendChild(
    el("div", "msg a", "點下方問題或直接輸入，我可以幫你判斷這個網頁是否安全、解釋風險或協助處理。")
  );

  const pFoot = el("div", "p-foot");
  const chipsEl = el("div", "chips");
  const quickQuestions = [
    ["可以輸入密碼嗎？", "這個網站安全嗎？可以輸入密碼嗎？"],
    ["為什麼？", "為什麼判定這個風險等級？"],
    ["怎麼解決？", "我該怎麼處理？"],
  ];
  for (const [label, q] of quickQuestions) {
    const chip = el("button", "chip", label);
    chip.type = "button";
    chip.onclick = () => askAI(q);
    chipsEl.appendChild(chip);
  }

  const chatForm = el("form", "form");
  const chatInput = el("input", "inp");
  chatInput.placeholder = "詢問 AI 目前網頁安全性...";
  const sendBtn = el("button", "send", "送出");
  sendBtn.type = "submit";
  chatForm.appendChild(chatInput);
  chatForm.appendChild(sendBtn);

  pFoot.appendChild(chipsEl);
  pFoot.appendChild(chatForm);

  panel.appendChild(pHead);
  panel.appendChild(pStatus);
  panel.appendChild(msgsEl);
  panel.appendChild(pFoot);

  const fabBtn = el("button", "fab");
  fabBtn.type = "button";
  fabBtn.title = "AEGIS AI 網頁安全助理";
  const dotEl = el("span", "dot");
  const fabLabel = el("span", "fab-label", "AEGIS 檢查中");
  fabBtn.appendChild(dotEl);
  fabBtn.appendChild(makeShieldSvg(16));
  fabBtn.appendChild(fabLabel);

  // Brief auto-toast right above the floating pill when a page finishes scanning
  const autoToast = el("div", "auto-toast");
  autoToast.style.cssText =
    "display:none;padding:8px 12px;border-radius:12px;font-size:12px;font-weight:600;" +
    "background:#141b26;color:#e2e8f0;border:1px solid rgba(56,189,248,0.35);" +
    "box-shadow:0 12px 28px rgba(0,0,0,0.4);max-width:290px;";

  wrap.appendChild(panel);
  wrap.appendChild(autoToast);
  wrap.appendChild(fabBtn);
  shadow.appendChild(wrap);

  let currentStatus = null;
  let toastTimer = null;

  function showAutoToast(text, borderColor) {
    if (panel.classList.contains("open")) return;
    autoToast.textContent = text;
    autoToast.style.borderColor = borderColor;
    autoToast.style.display = "block";
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      autoToast.style.display = "none";
    }, 3600);
  }

  function applyStatus(st) {
    if (!st) return;
    currentStatus = st;
    hostEl.textContent = st.host || location.hostname || location.href;
    sumEl.textContent = st.summary || "";

    fabBtn.className = "fab";
    if (st.offline) {
      fabBtn.classList.add("off");
      fabLabel.textContent = "AEGIS 未啟動";
      badgeEl.className = "badge b-off";
      badgeEl.textContent = "離線";
      scoreEl.textContent = "";
      trustBtn.style.display = "none";
      return;
    }

    const score = Number(st.score || 0);
    scoreEl.textContent = `${score}/100`;
    if (score >= 65) {
      fabBtn.classList.add("bad");
      fabLabel.textContent = `高風險 ${score}`;
      badgeEl.className = "badge b-bad";
      badgeEl.textContent = (st.risk_level || "high").toUpperCase();
      panel.classList.add("open");
      autoToast.style.display = "none";
    } else if (score >= 40) {
      fabBtn.classList.add("warn");
      fabLabel.textContent = `留意 ${score}`;
      badgeEl.className = "badge b-warn";
      badgeEl.textContent = "MEDIUM";
      // Automatically open the AI card when a suspicious page is opened!
      panel.classList.add("open");
      autoToast.style.display = "none";
    } else {
      fabLabel.textContent = st.allowlisted ? "已信任" : "安全 OK";
      badgeEl.className = "badge b-safe";
      badgeEl.textContent = st.allowlisted ? "TRUSTED" : "SAFE";
      showAutoToast(`✓ AEGIS 已自動檢查：${st.host || "此網頁"} 安全 (${score}/100)`, "rgba(52,211,153,0.45)");
    }

    trustBtn.style.display = st.host && !st.allowlisted ? "inline-block" : "none";
  }

  function appendMsg(role, text) {
    msgsEl.appendChild(el("div", `msg ${role}`, text));
    msgsEl.scrollTop = msgsEl.scrollHeight;
  }

  function askAI(question) {
    const q = (question || "").trim();
    if (!q) return;
    appendMsg("u", q);
    chatInput.value = "";
    chrome.runtime.sendMessage(
      { type: "AEGIS_CHAT", message: q, pageContext: currentStatus },
      (resp) => {
        appendMsg("a", resp?.reply || "無法取得回覆，請確認 AEGIS AI 已啟動。");
      }
    );
  }

  fabBtn.onclick = () => panel.classList.toggle("open");
  closeBtn.onclick = () => panel.classList.remove("open");
  consoleBtn.onclick = () => chrome.runtime.sendMessage({ type: "AEGIS_OPEN_CONSOLE" });
  trustBtn.onclick = () => {
    if (!currentStatus?.host) return;
    chrome.runtime.sendMessage(
      { type: "AEGIS_TRUST_DOMAIN", domain: currentStatus.host, url: location.href },
      (resp) => {
        if (resp?.status) applyStatus(resp.status);
        appendMsg("a", `已將 ${currentStatus.host} 加入信任白名單。`);
      }
    );
  };

  chatForm.onsubmit = (e) => {
    e.preventDefault();
    askAI(chatInput.value);
  };

  chrome.runtime.onMessage.addListener((msg) => {
    if (msg?.type === "AEGIS_STATUS_UPDATE" && msg.status) {
      applyStatus(msg.status);
    }
  });

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg?.type !== "AEGIS_GET_PAGE_STRUCTURE") return;
    const forms = Array.from(document.forms).slice(0, 20).map((form) => {
      try { return new URL(form.action || location.href, location.href).hostname; } catch { return "unknown"; }
    });
    const text = (document.body?.innerText || "").slice(0, 8000).toLowerCase();
    sendResponse({
      host: location.hostname,
      title: document.title.slice(0, 160),
      password_fields: document.querySelectorAll('input[type="password"]').length,
      form_destinations: [...new Set(forms)],
      countdown_present: !!document.querySelector("[id*=countdown i],[class*=countdown i],time[datetime]") || /\b\d+\s*(seconds?|minutes?) left\b/i.test(text),
      pressure_language: /account (suspended|locked)|act now|verify immediately|limited time|帳號(?:即將)?停用|立即驗證/.test(text),
    });
    return true;
  });

  chrome.runtime.sendMessage(
    { type: "AEGIS_GET_PAGE_STATUS", url: location.href },
    (resp) => {
      if (resp?.status) applyStatus(resp.status);
    }
  );

  // --- Password-field structural collector (never reads typed values!) ---
  let lastStructureKey = "";
  function inspectPageStructure() {
    const pwFields = document.querySelectorAll('input[type="password"]');
    if (!pwFields.length) return;
    const key = `${location.href}#${pwFields.length}`;
    if (key === lastStructureKey) return;
    lastStructureKey = key;

    const actionHosts = [];
    document.querySelectorAll("form").forEach((form) => {
      const act = form.getAttribute("action");
      if (act && act.startsWith("http")) {
        try {
          actionHosts.push(new URL(act).hostname);
        } catch {}
      }
    });
    const bodySnippet = (document.body?.innerText || "").slice(0, 1200);
    // Only flag strong phishing urgency phrases (never generic login UI words like "立即" or "驗證")
    const hasUrgency = /account\s+suspended|within\s+24\s*hours|final\s+notice|帳號將被停用|24\s*小時內完成|立即停權/i.test(bodySnippet);

    chrome.runtime.sendMessage(
      {
        type: "AEGIS_PAGE_STRUCTURE",
        payload: {
          url: location.href,
          host: location.hostname,
          title: document.title || "",
          password_count: pwFields.length,
          form_action_hosts: actionHosts.slice(0, 5),
          has_urgency_text: hasUrgency,
        },
      },
      (resp) => {
        if (resp?.ok && resp.data?.flagged) {
          applyStatus({
            url: location.href,
            host: resp.data.host || location.hostname,
            score: resp.data.score,
            risk_level: resp.data.risk_level,
            summary: resp.data.summary,
            incident_id: resp.data.incident_id,
            reasons: ["密碼表單結構異常"],
          });
        }
      }
    );
  }

  // --- Gmail / Outlook Webmail automatic email scanner ---
  let lastMailSig = "";
  function inspectWebmail() {
    const h = location.hostname.toLowerCase();
    const isGmail = h.includes("mail.google.com");
    const isOutlook = h.includes("outlook.live.com") || h.includes("outlook.office.com");
    if (!isGmail && !isOutlook) return;

    let subject = "";
    let sender = "";
    let bodyText = "";

    if (isGmail) {
      const subjEl = document.querySelector("h2.hP");
      const senderEl = document.querySelector(".gD");
      const bodyEl = document.querySelector(".a3s.aiL");
      subject = subjEl?.textContent?.trim() || "";
      sender = senderEl?.getAttribute("email") || senderEl?.textContent?.trim() || "";
      bodyText = bodyEl?.innerText?.trim() || "";
    } else if (isOutlook) {
      const bodyEl = document.querySelector('[role="document"], [aria-label*="Message body"]');
      const subjEl = document.querySelector('[role="heading"][aria-level="2"]');
      subject = subjEl?.textContent?.trim() || document.title || "";
      bodyText = bodyEl?.innerText?.trim() || "";
    }

    if (!bodyText || bodyText.length < 20) return;
    const sig = `${subject.slice(0, 40)}|${bodyText.slice(0, 80)}`;
    if (sig === lastMailSig) return;
    lastMailSig = sig;

    chrome.runtime.sendMessage(
      {
        type: "AEGIS_WEBMAIL_SCAN",
        payload: { subject, sender, body: bodyText.slice(0, 6000) },
      },
      (resp) => {
        const inc = resp?.incident;
        if (inc && inc.final_score >= 40) {
          applyStatus({
            url: location.href,
            host: `Webmail: ${inc.target_label.slice(0, 40)}`,
            score: inc.final_score,
            risk_level: inc.risk_level,
            summary: inc.ai_summary,
            incident_id: inc.id,
            reasons: inc.threat_reasons || [],
          });
        }
      }
    );
  }

  let obsTimer = null;
  const observer = new MutationObserver(() => {
    if (obsTimer) clearTimeout(obsTimer);
    obsTimer = setTimeout(() => {
      inspectPageStructure();
      inspectWebmail();
    }, 900);
  });
  if (document.body) {
    observer.observe(document.body, { childList: true, subtree: true });
    inspectPageStructure();
    inspectWebmail();
  }
})();
