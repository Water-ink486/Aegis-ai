const API_BASE = "http://127.0.0.1:8000";
const recentTabChecks = new Map();
const urlResultCache = new Map(); // 60s short-lived cache per URL

function isCheckableUrl(url) {
  return typeof url === "string" && (url.startsWith("http://") || url.startsWith("https://"));
}

async function getBypassList() {
  const data = await chrome.storage.session.get({ bypassUrls: [] });
  return Array.isArray(data.bypassUrls) ? data.bypassUrls : [];
}

async function setTabBadge(tabId, riskLevel, score) {
  try {
    if (riskLevel === "critical" || riskLevel === "high") {
      await chrome.action.setBadgeText({ tabId, text: "!" });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: "#e11d48" });
    } else if (riskLevel === "medium") {
      await chrome.action.setBadgeText({ tabId, text: String(score) });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: "#d97706" });
    } else {
      await chrome.action.setBadgeText({ tabId, text: "OK" });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: "#059669" });
    }
  } catch {
    // Tab may already be closed
  }
}

async function evaluateUrl(url) {
  const res = await fetch(`${API_BASE}/api/guard/url`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url }),
  });
  if (!res.ok) throw new Error("Guard API error");
  return res.json();
}

async function checkTabUrl(tabId, url, force = false) {
  if (!isCheckableUrl(url)) return null;

  if (!force && tabId) {
    const prev = recentTabChecks.get(tabId);
    if (prev && prev.url === url && Date.now() - prev.ts < 2500) {
      return prev.result;
    }
  }
  if (!force) {
    const cached = urlResultCache.get(url);
    if (cached && Date.now() - cached.ts < 60_000) {
      if (tabId) {
        await setTabBadge(tabId, cached.result.risk_level, cached.result.score);
        chrome.tabs.sendMessage(tabId, { type: "AEGIS_STATUS_UPDATE", status: cached.result }).catch(() => {});
      }
      return cached.result;
    }
  }

  const bypassUrls = await getBypassList();
  if (bypassUrls.includes(url)) {
    const bypassed = {
      url,
      host: new URL(url).hostname,
      score: 0,
      risk_level: "medium",
      blocked: false,
      allowlisted: false,
      summary: "已選擇「僅這次繼續」瀏覽此網頁，請留意勿輸入帳密。",
      reasons: ["使用者暫時略過本次攔截"],
    };
    await setTabBadge(tabId, "medium", 0);
    await chrome.storage.session.set({ [`tab_${tabId}`]: bypassed });
    return bypassed;
  }

  try {
    const result = await evaluateUrl(url);
    urlResultCache.set(url, { ts: Date.now(), result });
    if (tabId) {
      recentTabChecks.set(tabId, { url, ts: Date.now(), result });
    }
    await chrome.storage.session.set({ [`tab_${tabId}`]: result });
    await setTabBadge(tabId, result.risk_level, result.score);

    // Push live result to the webpage floating widget immediately
    if (tabId) {
      chrome.tabs.sendMessage(tabId, { type: "AEGIS_STATUS_UPDATE", status: result }).catch(() => {});
    }

    if (result.blocked) {
      const warningUrl = chrome.runtime.getURL(
        `warning.html?url=${encodeURIComponent(result.url)}` +
          `&host=${encodeURIComponent(result.host || "")}` +
          `&score=${encodeURIComponent(result.score)}` +
          `&level=${encodeURIComponent(result.risk_level)}` +
          `&summary=${encodeURIComponent(result.summary || "")}` +
          `&reasons=${encodeURIComponent(JSON.stringify(result.reasons || []))}`
      );
      await chrome.tabs.update(tabId, { url: warningUrl });
      chrome.notifications.create({
        type: "basic",
        iconUrl: "icon128.png",
        title: "AEGIS AI 已攔截高風險網頁",
        message: `${result.host || url}（風險 ${result.score}/100）`,
      });
    } else if (result.score >= 40) {
      chrome.notifications.create({
        type: "basic",
        iconUrl: "icon128.png",
        title: "AEGIS AI 提醒：可疑網址",
        message: `${result.host || url}（風險 ${result.score}/100）— 已在網頁右下角展開 AI 說明。`,
      });
    }
    return result;
  } catch {
    try {
      await chrome.action.setBadgeText({ tabId, text: "OFF" });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: "#475569" });
    } catch {}
    return {
      offline: true,
      url,
      score: 0,
      risk_level: "safe",
      summary: "AEGIS 本機服務未啟動（執行 start.ps1 即可啟用 AI 自動防護）。",
      reasons: [],
    };
  }
}

// Trigger automatically on URL change AND page load completion
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  const targetUrl = changeInfo.url || (changeInfo.status === "complete" ? tab?.url : null);
  if (targetUrl) {
    checkTabUrl(tabId, targetUrl);
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  recentTabChecks.delete(tabId);
  chrome.storage.session.remove(`tab_${tabId}`).catch(() => {});
});

// Automatic browser download scanner (links local downloaded file + source URL)
chrome.downloads.onChanged.addListener((delta) => {
  if (delta.state?.current !== "complete") return;
  chrome.downloads.search({ id: delta.id }, async (items) => {
    const item = items && items[0];
    if (!item || !item.filename) return;
    try {
      const res = await fetch(`${API_BASE}/api/guard/download`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          filename: item.filename.split(/[\\/]/).pop() || item.filename,
          file_path: item.filename,
          url: item.finalUrl || item.url || "",
          referrer: item.referrer || "",
        }),
      });
      if (!res.ok) return;
      const inc = await res.json();
      if (inc.risk_level === "medium" || inc.risk_level === "high" || inc.risk_level === "critical") {
        chrome.notifications.create({
          type: "basic",
          iconUrl: "icon128.png",
          title: `AEGIS 下載警示：${inc.risk_level.toUpperCase()} (${inc.final_score}/100)`,
          message: `${inc.target_label}${inc.auto_quarantined ? " — 已自動隔離（10分鐘內可復原）" : ""}`,
        });
      }
    } catch {
      // Backend offline
    }
  });
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg?.type === "AEGIS_GET_PAGE_STATUS") {
    const tabId = sender.tab?.id;
    const url = msg.url || sender.tab?.url;
    (async () => {
      const fresh = await checkTabUrl(tabId, url);
      sendResponse({ ok: true, status: fresh });
    })();
    return true;
  }

  if (msg?.type === "AEGIS_CHAT") {
    (async () => {
      try {
        const res = await fetch(`${API_BASE}/api/assistant/chat`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            message: msg.message,
            incident_id: msg.pageContext?.incident_id || null,
            page_context: msg.pageContext || null,
          }),
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        sendResponse({ ok: true, reply: data.reply, provider: data.provider });
      } catch {
        sendResponse({
          ok: false,
          reply: "目前無法連線至本機 AEGIS AI 服務，請確認已執行 start.ps1。",
        });
      }
    })();
    return true;
  }

  if (msg?.type === "AEGIS_TRUST_DOMAIN") {
    (async () => {
      try {
        const res = await fetch(`${API_BASE}/api/guard/trust`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ domain: msg.domain }),
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const tabId = sender.tab?.id;
        const fresh = tabId && msg.url ? await checkTabUrl(tabId, msg.url, true) : null;
        sendResponse({ ok: true, status: fresh });
      } catch {
        sendResponse({ ok: false });
      }
    })();
    return true;
  }

  if (msg?.type === "AEGIS_PAGE_STRUCTURE") {
    (async () => {
      try {
        const res = await fetch(`${API_BASE}/api/guard/page-structure`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(msg.payload),
        });
        if (!res.ok) throw new Error();
        const data = await res.json();
        sendResponse({ ok: true, data });
      } catch {
        sendResponse({ ok: false });
      }
    })();
    return true;
  }

  if (msg?.type === "AEGIS_WEBMAIL_SCAN") {
    (async () => {
      try {
        const res = await fetch(`${API_BASE}/api/guard/webmail`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(msg.payload),
        });
        if (!res.ok) throw new Error();
        const data = await res.json();
        sendResponse({ ok: true, incident: data.incident || null });
      } catch {
        sendResponse({ ok: false });
      }
    })();
    return true;
  }

  if (msg?.type === "AEGIS_OPEN_CONSOLE") {
    chrome.tabs.create({ url: API_BASE });
    sendResponse({ ok: true });
    return false;
  }
});
