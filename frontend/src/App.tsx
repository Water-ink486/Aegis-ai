import { useCallback, useEffect, useState } from "react";
import {
  BellRing,
  Bot,
  History,
  LayoutDashboard,
  ScanSearch,
  Shield,
} from "lucide-react";
import { api } from "./api/client";
import type { DashboardData, Incident } from "./types";
import { Dashboard } from "./pages/Dashboard";
import { ScanCenter } from "./pages/ScanCenter";
import { SecurityHistory } from "./pages/SecurityHistory";
import { AssistantDrawer } from "./components/AssistantDrawer";

type PageKey = "dashboard" | "scan" | "history";

export default function App() {
  const [page, setPage] = useState<PageKey>("dashboard");
  const [dashboard, setDashboard] = useState<DashboardData | null>(null);
  const [loadingDash, setLoadingDash] = useState(true);
  const [assistantOpen, setAssistantOpen] = useState(false);
  const [assistantIncident, setAssistantIncident] = useState<Incident | null>(null);
  const [historySelectedId, setHistorySelectedId] = useState<string | null>(null);
  const [liveToast, setLiveToast] = useState<Incident | null>(null);

  const loadDashboard = useCallback(async () => {
    try {
      const d = await api.getDashboard();
      setDashboard(d);
    } finally {
      setLoadingDash(false);
    }
  }, []);

  useEffect(() => {
    loadDashboard().catch(() => setLoadingDash(false));
  }, [loadDashboard]);

  // Real-time SSE alerts from Python Watchdog
  useEffect(() => {
    const es = new EventSource("/api/monitor/stream");
    es.onmessage = (evt) => {
      try {
        const payload = JSON.parse(evt.data);
        if (payload?.type === "incident" && payload.incident) {
          setLiveToast(payload.incident as Incident);
          loadDashboard().catch(() => {});
          setTimeout(() => setLiveToast(null), 9000);
        }
      } catch {
        // ignore heartbeat / parse errors
      }
    };
    return () => es.close();
  }, [loadDashboard]);

  const openAssistant = (inc?: Incident | null) => {
    setAssistantIncident(inc ?? null);
    setAssistantOpen(true);
  };

  const navItems: { key: PageKey; label: string; sub: string; icon: typeof LayoutDashboard }[] = [
    { key: "dashboard", label: "Dashboard", sub: "安全狀態總覽", icon: LayoutDashboard },
    { key: "scan", label: "Scan Center", sub: "檔案 / 網址 / 郵件", icon: ScanSearch },
    { key: "history", label: "History", sub: "紀錄與隔離還原", icon: History },
  ];

  return (
    <div className="flex min-h-screen flex-col md:flex-row">
      {/* Sidebar */}
      <aside className="flex w-full shrink-0 flex-col border-b border-slate-800/80 bg-[#080d18]/90 px-4 py-4 md:w-64 md:border-b-0 md:border-r md:py-6">
        <div className="flex items-center gap-3 px-2">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-400 to-indigo-500 text-slate-950 shadow-lg shadow-cyan-500/20">
            <Shield className="h-5 w-5 stroke-[2.4]" />
          </div>
          <div>
            <div className="text-sm font-bold tracking-wide text-white">AEGIS AI</div>
            <div className="text-[10px] uppercase tracking-widest text-cyan-400/90">
              Your Guardian
            </div>
          </div>
        </div>

        <nav className="mt-6 flex flex-row gap-1.5 overflow-x-auto md:flex-col">
          {navItems.map(({ key, label, sub, icon: Icon }) => {
            const active = page === key;
            return (
              <button
                key={key}
                onClick={() => setPage(key)}
                className={`flex shrink-0 items-center gap-3 rounded-xl px-3.5 py-2.5 text-left transition ${
                  active
                    ? "bg-cyan-500/15 text-cyan-200 ring-1 ring-cyan-500/35"
                    : "text-slate-400 hover:bg-slate-900 hover:text-slate-100"
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <div>
                  <div className="text-xs font-semibold">{label}</div>
                  <div className="hidden text-[10px] text-slate-500 md:block">{sub}</div>
                </div>
              </button>
            );
          })}
        </nav>

        <div className="mt-auto hidden pt-6 md:block">
          <button
            onClick={() => openAssistant(null)}
            className="flex w-full items-center gap-2.5 rounded-xl border border-cyan-500/30 bg-cyan-500/10 px-3.5 py-3 text-left text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/20"
          >
            <Bot className="h-4 w-4" />
            <div>
              <div>AI 安全助理</div>
              <div className="text-[10px] font-normal text-cyan-300/70">隨時追問事件與建議</div>
            </div>
          </button>
          <p className="mt-4 px-2 text-[10px] leading-relaxed text-slate-600">
            Zero-Execution AI Sandbox · Read-only Windows Posture · Reversible Quarantine
          </p>
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 overflow-y-auto px-4 py-6 md:px-8 md:py-7">
        <div className="mx-auto max-w-6xl">
          {liveToast && (
            <div className="mb-4 flex items-center justify-between gap-3 rounded-xl border border-amber-500/40 bg-amber-500/15 px-4 py-3 text-xs text-amber-100 shadow-lg">
              <div className="flex items-center gap-2.5">
                <BellRing className="h-4 w-4 shrink-0 text-amber-300" />
                <span>
                  <strong>WATCH 即時告警：</strong>偵測到新檔案「{liveToast.target_label}」（風險 {liveToast.final_score}/100）
                </span>
              </div>
              <button
                onClick={() => {
                  setHistorySelectedId(liveToast.id);
                  setPage("history");
                  setLiveToast(null);
                }}
                className="shrink-0 rounded-lg bg-amber-400/20 px-2.5 py-1 font-semibold hover:bg-amber-400/30"
              >
                立即查看
              </button>
            </div>
          )}

          {page === "dashboard" && (
            <Dashboard
              data={dashboard}
              loading={loadingDash}
              onRefresh={async () => setDashboard(await api.refreshDashboard())}
              onToggleMonitor={async () => {
                await api.toggleMonitor();
                await loadDashboard();
              }}
              onSelectIncident={(inc) => {
                setHistorySelectedId(inc.id);
                setPage("history");
              }}
              onGoScan={() => setPage("scan")}
              onOpenAssistant={openAssistant}
            />
          )}

          {page === "scan" && (
            <ScanCenter
              onIncidentChanged={() => loadDashboard().catch(() => {})}
              onOpenAssistant={(inc) => openAssistant(inc)}
              onGoHistory={() => setPage("history")}
            />
          )}

          {page === "history" && (
            <SecurityHistory
              initialSelectedId={historySelectedId}
              onDataChanged={() => loadDashboard().catch(() => {})}
              onOpenAssistant={(inc) => openAssistant(inc)}
            />
          )}
        </div>
      </main>

      <AssistantDrawer
        open={assistantOpen}
        onClose={() => setAssistantOpen(false)}
        incident={assistantIncident}
      />
    </div>
  );
}
