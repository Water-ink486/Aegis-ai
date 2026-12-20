import type {
  ChatMessage,
  DashboardData,
  DemoSample,
  Incident,
  IncidentDetail,
  QuarantineItem,
} from "../types";

async function request<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  if (!res.ok) {
    let message = `API Error (${res.status})`;
    try {
      const err = await res.json();
      if (err?.detail) message = String(err.detail);
    } catch {
      // ignore non-json error bodies
    }
    throw new Error(message);
  }
  return (await res.json()) as T;
}

export const api = {
  getDashboard: () => request<DashboardData>("/api/dashboard"),
  refreshDashboard: () => request<DashboardData>("/api/dashboard/refresh", { method: "POST" }),

  scanFile: (file: File) => {
    const form = new FormData();
    form.append("file", file);
    return request<Incident>("/api/scan/file", { method: "POST", body: form });
  },
  scanFilePath: (path: string) =>
    request<Incident>("/api/scan/file-path", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path }),
    }),
  scanUrl: (url: string) =>
    request<Incident>("/api/scan/url", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    }),
  scanEmail: (subject: string, sender: string, body: string) =>
    request<Incident>("/api/scan/email", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ subject, sender, body }),
    }),
  getSamples: () => request<DemoSample[]>("/api/scan/samples"),

  getIncidents: (params?: { risk_level?: string; status?: string }) => {
    const qs = new URLSearchParams();
    if (params?.risk_level) qs.set("risk_level", params.risk_level);
    if (params?.status) qs.set("status", params.status);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<Incident[]>(`/api/incidents${suffix}`);
  },
  getIncidentDetail: (id: string) => request<IncidentDetail>(`/api/incidents/${id}`),
  runIncidentAction: (
    id: string,
    action: "quarantine" | "dismiss" | "mark_resolved",
    confirmed: boolean,
    note = ""
  ) =>
    request<IncidentDetail>(`/api/incidents/${id}/action`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action, confirmed, note }),
    }),
  submitFeedback: (id: string, feedback: "true_positive" | "false_positive") =>
    request<IncidentDetail>(`/api/incidents/${id}/feedback`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ feedback }),
    }),

  getQuarantine: () => request<QuarantineItem[]>("/api/quarantine"),
  restoreQuarantine: (itemId: string) =>
    request<{ id: string; restored_to: string; sha256_verified: boolean }>(
      `/api/quarantine/${itemId}/restore`,
      { method: "POST" }
    ),

  toggleMonitor: () =>
    request<{ running: boolean; watch_dir: string }>("/api/monitor/toggle", { method: "POST" }),

  getChatMessages: (incidentId?: string | null) => {
    const suffix = incidentId ? `?incident_id=${encodeURIComponent(incidentId)}` : "";
    return request<ChatMessage[]>(`/api/assistant/messages${suffix}`);
  },
  sendChat: (message: string, incidentId?: string | null) =>
    request<{ reply: string; provider: string; created_at: string }>("/api/assistant/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message, incident_id: incidentId || null }),
    }),

  getSettings: () =>
    request<{
      watch_dir: string;
      allowlisted_domains: string[];
      auto_scan_downloads: boolean;
      active_ai_provider: string;
      adaption_configured: boolean;
    }>("/api/settings"),
  updateSettings: (payload: { watch_dir?: string; allowlisted_domains?: string[] }) =>
    request("/api/settings", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
};
