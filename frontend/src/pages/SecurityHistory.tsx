import { useEffect, useState } from "react";
import {
  Bot,
  History,
  Lock,
  RotateCcw,
  ShieldAlert,
  ThumbsDown,
  ThumbsUp,
} from "lucide-react";
import { api } from "../api/client";
import type { Incident, IncidentDetail, QuarantineItem } from "../types";
import { EvidenceList } from "../components/EvidenceList";
import { RiskBadge, StatusBadge } from "../components/RiskBadge";

interface SecurityHistoryProps {
  initialSelectedId: string | null;
  onDataChanged: () => void;
  onOpenAssistant: (inc: Incident) => void;
}

export function SecurityHistory({
  initialSelectedId,
  onDataChanged,
  onOpenAssistant,
}: SecurityHistoryProps) {
  const [subTab, setSubTab] = useState<"incidents" | "quarantine">("incidents");
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [quarantine, setQuarantine] = useState<QuarantineItem[]>([]);
  const [selected, setSelected] = useState<IncidentDetail | null>(null);
  const [filterRisk, setFilterRisk] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const reload = async () => {
    const [incs, qs] = await Promise.all([
      api.getIncidents(filterRisk ? { risk_level: filterRisk } : undefined),
      api.getQuarantine(),
    ]);
    setIncidents(incs);
    setQuarantine(qs);
    if (initialSelectedId) {
      try {
        setSelected(await api.getIncidentDetail(initialSelectedId));
      } catch {
        // ignore missing
      }
    }
  };

  useEffect(() => {
    reload().catch((e) => setError(e instanceof Error ? e.message : "載入失敗"));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filterRisk, initialSelectedId]);

  const selectIncident = async (id: string) => {
    setMessage(null);
    setError(null);
    const detail = await api.getIncidentDetail(id);
    setSelected(detail);
  };

  const handleQuarantine = async (inc: IncidentDetail) => {
    if (!window.confirm(`確認隔離「${inc.target_label}」？`)) return;
    setBusy(true);
    setError(null);
    try {
      const updated = await api.runIncidentAction(inc.id, "quarantine", true);
      setSelected(updated);
      setMessage("已安全移入隔離區。");
      await reload();
      onDataChanged();
    } catch (e) {
      setError(e instanceof Error ? e.message : "隔離失敗");
    } finally {
      setBusy(false);
    }
  };

  const handleRestore = async (item: QuarantineItem) => {
    if (!window.confirm(`確認驗證 SHA-256 並還原「${item.target_label}」至原路徑？`)) return;
    setBusy(true);
    setError(null);
    try {
      const res = await api.restoreQuarantine(item.id);
      setMessage(`已通過 SHA-256 完整性驗證並還原至：${res.restored_to}`);
      await reload();
      onDataChanged();
      if (selected && selected.id === item.incident_id) {
        setSelected(await api.getIncidentDetail(item.incident_id));
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "還原失敗");
    } finally {
      setBusy(false);
    }
  };

  const handleFeedback = async (inc: IncidentDetail, feedback: "true_positive" | "false_positive") => {
    setBusy(true);
    try {
      const updated = await api.submitFeedback(inc.id, feedback);
      setSelected(updated);
      setMessage(
        feedback === "true_positive"
          ? "已記錄為「確認威脅」，納入安全記憶（MEMORY → LEARN）。"
          : "已標記為「誤判」，納入安全記憶供後續參考。"
      );
      await reload();
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-white">Security History & Recovery</h1>
          <p className="mt-1 text-xs text-slate-400">
            完整稽核紀錄（MEMORY）、使用者回饋（LEARN）與 SHA-256 驗證一鍵還原（RECOVERY）
          </p>
        </div>

        <div className="inline-flex rounded-xl border border-slate-800 bg-slate-950/70 p-1">
          <button
            onClick={() => setSubTab("incidents")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-semibold ${
              subTab === "incidents" ? "bg-cyan-500/20 text-cyan-200" : "text-slate-400 hover:text-white"
            }`}
          >
            <History className="h-3.5 w-3.5" />
            事件紀錄 ({incidents.length})
          </button>
          <button
            onClick={() => setSubTab("quarantine")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-semibold ${
              subTab === "quarantine" ? "bg-violet-500/20 text-violet-200" : "text-slate-400 hover:text-white"
            }`}
          >
            <Lock className="h-3.5 w-3.5" />
            隔離區 ({quarantine.filter((q) => q.status === "quarantined").length})
          </button>
        </div>
      </div>

      {message && (
        <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3 text-xs text-emerald-200">
          {message}
        </div>
      )}
      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200">
          {error}
        </div>
      )}

      {subTab === "quarantine" ? (
        <div className="cyber-card rounded-2xl p-5">
          {quarantine.length === 0 ? (
            <div className="py-12 text-center text-xs text-slate-500">
              隔離區目前為空。掃描可疑檔案後可核准移入這裡進行可逆封存。
            </div>
          ) : (
            <div className="space-y-3">
              {quarantine.map((q) => (
                <div
                  key={q.id}
                  className="flex flex-col justify-between gap-3 rounded-xl border border-slate-800 bg-slate-950/60 p-4 md:flex-row md:items-center"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-semibold text-white">{q.target_label}</span>
                      <span
                        className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                          q.status === "quarantined"
                            ? "bg-violet-500/20 text-violet-300"
                            : "bg-cyan-500/20 text-cyan-300"
                        }`}
                      >
                        {q.status === "quarantined" ? "隔離中" : "已安全還原"}
                      </span>
                    </div>
                    <p className="mt-1 truncate font-mono text-[11px] text-slate-400">
                      原路徑：{q.original_path}
                    </p>
                    <p className="mt-0.5 truncate font-mono text-[10px] text-slate-500">
                      SHA-256：{q.sha256}
                    </p>
                  </div>
                  {q.status === "quarantined" && (
                    <button
                      onClick={() => handleRestore(q)}
                      disabled={busy}
                      className="inline-flex shrink-0 items-center gap-1.5 rounded-xl border border-cyan-500/40 bg-cyan-500/15 px-3.5 py-2 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/25"
                    >
                      <RotateCcw className="h-3.5 w-3.5" />
                      驗證 Hash 並還原
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-6 xl:grid-cols-5">
          {/* Incident List */}
          <div className="cyber-card rounded-2xl p-4 xl:col-span-2">
            <div className="mb-3 flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-slate-300">篩選風險等級</span>
              <select
                value={filterRisk}
                onChange={(e) => setFilterRisk(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-slate-200 outline-none focus:border-cyan-500"
              >
                <option value="">全部等級</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="safe">Safe</option>
              </select>
            </div>
            <div className="max-h-[600px] space-y-2 overflow-y-auto pr-1">
              {incidents.length === 0 ? (
                <div className="py-10 text-center text-xs text-slate-500">沒有符合條件的事件</div>
              ) : (
                incidents.map((inc) => (
                  <button
                    key={inc.id}
                    onClick={() => selectIncident(inc.id)}
                    className={`w-full rounded-xl border p-3 text-left transition ${
                      selected?.id === inc.id
                        ? "border-cyan-500/60 bg-cyan-500/10"
                        : "border-slate-800 bg-slate-950/50 hover:border-slate-700"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate text-xs font-semibold text-white">{inc.target_label}</span>
                      <span className="font-mono text-xs font-bold text-slate-300">{inc.final_score}</span>
                    </div>
                    <div className="mt-2 flex flex-wrap items-center gap-1.5">
                      <RiskBadge level={inc.risk_level} />
                      <StatusBadge status={inc.status} />
                      {inc.prompt_injection && (
                        <ShieldAlert className="h-3.5 w-3.5 text-rose-400" />
                      )}
                    </div>
                  </button>
                ))
              )}
            </div>
          </div>

          {/* Detail pane */}
          <div className="cyber-card rounded-2xl p-5 xl:col-span-3">
            {!selected ? (
              <div className="flex h-64 items-center justify-center text-xs text-slate-500">
                點擊左側任一事件以檢視證據明細與稽核軌跡
              </div>
            ) : (
              <div className="space-y-5">
                <div className="border-b border-slate-800 pb-4">
                  <div className="flex flex-wrap items-center gap-2">
                    <RiskBadge level={selected.risk_level} />
                    <StatusBadge status={selected.status} />
                    <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-slate-400">
                      {selected.source}
                    </span>
                  </div>
                  <h2 className="mt-2 break-all text-base font-bold text-white">{selected.target_label}</h2>
                  <p className="mt-1 text-xs leading-relaxed text-slate-300">{selected.ai_summary}</p>
                  <div className="mt-3 flex flex-wrap gap-2">
                    {selected.can_quarantine && (
                      <button
                        onClick={() => handleQuarantine(selected)}
                        disabled={busy}
                        className="inline-flex items-center gap-1.5 rounded-xl bg-rose-500 px-3 py-1.5 text-xs font-semibold text-white hover:bg-rose-400"
                      >
                        <Lock className="h-3.5 w-3.5" />
                        核准隔離
                      </button>
                    )}
                    <button
                      onClick={() => onOpenAssistant(selected)}
                      className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/20"
                    >
                      <Bot className="h-3.5 w-3.5" />
                      詢問 AI
                    </button>
                    <button
                      onClick={() => handleFeedback(selected, "true_positive")}
                      disabled={busy}
                      className={`inline-flex items-center gap-1 rounded-xl border px-3 py-1.5 text-xs ${
                        selected.user_feedback === "true_positive"
                          ? "border-emerald-500 bg-emerald-500/20 text-emerald-200"
                          : "border-slate-700 text-slate-300 hover:border-emerald-500/40"
                      }`}
                    >
                      <ThumbsUp className="h-3.5 w-3.5" />
                      確認威脅
                    </button>
                    <button
                      onClick={() => handleFeedback(selected, "false_positive")}
                      disabled={busy}
                      className={`inline-flex items-center gap-1 rounded-xl border px-3 py-1.5 text-xs ${
                        selected.user_feedback === "false_positive"
                          ? "border-amber-500 bg-amber-500/20 text-amber-200"
                          : "border-slate-700 text-slate-300 hover:border-amber-500/40"
                      }`}
                    >
                      <ThumbsDown className="h-3.5 w-3.5" />
                      標記誤判
                    </button>
                  </div>
                </div>

                <div>
                  <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                    規則證據
                  </h3>
                  <EvidenceList items={selected.evidence} />
                </div>

                <div>
                  <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                    稽核日誌（Audit Trail）
                  </h3>
                  <div className="space-y-1.5">
                    {selected.audit_logs.map((log) => (
                      <div
                        key={log.id}
                        className="flex items-center justify-between gap-2 rounded-lg border border-slate-800/80 bg-slate-950/50 px-3 py-2 font-mono text-[11px]"
                      >
                        <div className="flex items-center gap-2">
                          <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-cyan-300">
                            {log.actor}
                          </span>
                          <span className="text-slate-200">{log.action}</span>
                        </div>
                        <span className="text-[10px] text-slate-500">
                          {new Date(log.created_at).toLocaleString("zh-TW")}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
