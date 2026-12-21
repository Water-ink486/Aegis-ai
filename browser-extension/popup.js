const API_BASE = "http://127.0.0.1:8000";

async function init() {
  const dot = document.getElementById("connDot");
  const riskLabel = document.getElementById("riskLabel");
  const scoreVal = document.getElementById("scoreVal");
  const hostVal = document.getElementById("hostVal");
  const summaryVal = document.getElementById("summaryVal");
  const trustBtn = document.getElementById("trustBtn");
  const analyzePageBtn = document.getElementById("analyzePageBtn");
  const pageAnalysis = document.getElementById("pageAnalysis");

  document.getElementById("openConsoleBtn").onclick = () => {
    chrome.tabs.create({ url: API_BASE });
  };

  try {
    const h = await fetch(`${API_BASE}/api/guard/status`);
    if (!h.ok) throw new Error();
    const st = await h.json();
    dot.textContent = `● 已保護 (${st.checked_urls})`;
    dot.className = "dot";
  } catch {
    dot.textContent = "● 防護離線";
    dot.className = "dot off";
    riskLabel.textContent = "防護離線（Offline）";
    summaryVal.textContent = "請先啟動本機 AEGIS AI（執行 start.ps1）以啟用即時網頁防護。";
    return;
  }

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || !tab.url || (!tab.url.startsWith("http://") && !tab.url.startsWith("https://"))) {
    riskLabel.textContent = "內部頁面";
    scoreVal.textContent = "OK";
    summaryVal.textContent = "非外部網頁，已略過掃描。";
    return;
  }

  analyzePageBtn.onclick = async () => {
    if (!confirm("只送頁面標題、密碼欄數量、表單目的網域及催促訊號；不會送頁面全文或輸入值。允許送往雲端 AI？")) return;
    analyzePageBtn.disabled = true;
    try {
      const structure = await chrome.tabs.sendMessage(tab.id, { type: "AEGIS_GET_PAGE_STRUCTURE" });
      const response = await fetch(`${API_BASE}/api/assistant/chat`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: "分析這個網站的頁面結構，說明它希望訪客做什麼以及風險。", page_context: structure, cloud_consent: true }),
      });
      const result = await response.json();
      pageAnalysis.textContent = result.reply || result.detail || "AI 暫時無法使用。";
    } catch { pageAnalysis.textContent = "AI 暫時無法使用；網址規則防護仍正常。"; }
    finally { analyzePageBtn.disabled = false; }
  };

  try {
    const res = await fetch(`${API_BASE}/api/guard/url`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: tab.url }),
    });
    const data = await res.json();
    riskLabel.textContent = data.risk_level.toUpperCase();
    scoreVal.textContent = `${data.score}`;
    hostVal.textContent = data.host || tab.url;
    summaryVal.textContent = data.summary || "";

    if (data.host && !data.allowlisted && !data.host.includes("127.0.0.1")) {
      trustBtn.style.display = "block";
      trustBtn.onclick = async () => {
        await fetch(`${API_BASE}/api/guard/trust`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ domain: data.host }),
        });
        trustBtn.textContent = "已加入信任白名單 ✓";
        trustBtn.disabled = true;
      };
    }
  } catch {
    riskLabel.textContent = "檢查失敗";
  }
}

init();
