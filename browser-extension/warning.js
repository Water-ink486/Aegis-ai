const API_BASE = "http://127.0.0.1:8000";
const params = new URLSearchParams(window.location.search);
const targetUrl = params.get("url") || "";
const host = params.get("host") || "";
const score = params.get("score") || "0";
const level = (params.get("level") || "high").toUpperCase();
const summary = params.get("summary") || "偵測到高風險網址特徵。";
let reasons = [];
try {
  reasons = JSON.parse(params.get("reasons") || "[]");
} catch {}

document.getElementById("riskBadge").textContent = `${level} · ${score}/100`;
document.getElementById("targetUrl").textContent = targetUrl;
document.getElementById("summary").textContent = summary;

const list = document.getElementById("reasonList");
if (reasons.length === 0) {
  const li = document.createElement("li");
  li.textContent = "符合多項釣魚或偽裝網址特徵。";
  list.appendChild(li);
} else {
  for (const r of reasons) {
    const li = document.createElement("li");
    li.textContent = r;
    list.appendChild(li);
  }
}

document.getElementById("goBackBtn").onclick = () => {
  if (window.history.length > 2) {
    window.history.go(-2);
  } else {
    window.location.href = API_BASE;
  }
};

document.getElementById("proceedOnceBtn").onclick = async () => {
  if (!targetUrl) return;
  const data = await chrome.storage.session.get({ bypassUrls: [] });
  const next = Array.isArray(data.bypassUrls) ? data.bypassUrls : [];
  if (!next.includes(targetUrl)) next.push(targetUrl);
  await chrome.storage.session.set({ bypassUrls: next });
  window.location.href = targetUrl;
};

document.getElementById("trustBtn").onclick = async () => {
  if (!host) return;
  try {
    await fetch(`${API_BASE}/api/guard/trust`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ domain: host }),
    });
  } catch {}
  if (targetUrl) window.location.href = targetUrl;
};
