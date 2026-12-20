import { useState } from "react";
import {
  Activity,
  AlertOctagon,
  Bot,
  CheckCircle2,
  Eye,
  Lock,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import type { DashboardData, Incident } from "../types";
import { RiskBadge, ScoreRing, StatusBadge } from "../components/RiskBadge";

interface DashboardProps {
  data: DashboardData | null;
  loading: boolean;
  onRefresh: () => Promise<void>;
  onToggleMonitor: () => Promise<void>;
  onSelectIncident: (inc: Incident) => void;
  onGoScan: () => void;
  onOpenAssistant: (inc?: Incident | null) => void;
}

export function Dashboard({
  data,
  loading,
  onRefresh,
  onToggleMonitor,
  onSelectIncident,
  onGoScan,
  onOpenAssistant,
}: DashboardProps) {
  const [refreshing, setRefreshing] = useState(false);
  const [toggling, setToggling] = useState(false);

  const handleRefresh = async () => {
    setRefreshing(true);
    try {
      await onRefresh();
    } finally {
      setRefreshing(false);
    }
  };

  const handleToggle = async () => {
    setToggling(true);
    try {
      await onToggleMonitor();
    } finally {
      setToggling(false);
    }
  };

  if (loading && !data) {
    return (
      <div className="flex h-64 items-center justify-center text-sm text-slate-400">
        正在載入電腦安全狀態與唯讀檢查...
      </div>
    );
  }
  if (!data) return null;

  const postureIcon = (status: string) => {
    if (status === "ok") return <CheckCircle2 className="h-4 w-4 text-emerald-400" />;
    if (status === "critical") return <AlertOctagon className="h-4 w-4 text-rose-400" />;
    if (status === "warning") return <ShieldAlert className="h-4 w-4 text-amber-400" />;
    return <Activity className="h-4 w-4 text-slate-400" />;
  };

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <div className="cyber-card relative overflow-hidden rounded-2xl p-6">
        <div className="cyber-grid pointer-events-none absolute inset-0 opacity-60" />
        <div className="relative flex flex-col gap-6 md:flex-row md:items-center md:justify-between">
          <div className="flex items-center gap-6">
            <ScoreRing score={data.health_score} />
            <div>
              <div className="mb-1.5 inline-flex items-center gap-1.5 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-0.5 text-[11px] font-medium text-cyan-300">
                <Sparkles className="h-3 w-3" />
                DETECT → ANALYZE → DECIDE → RESPOND → RECOVER → LEARN
              </div>
              <h1 className="text-2xl font-bold tracking-tight text-white">
                {data.health_score >= 80
                  ? "系統處於良好防護狀態"
                  : data.health_score >= 60
                    ? "發現需要注意的安全風險"
                    : "偵測到高風險待處理項目"}
              </h1>
              <p className="mt-1 text-sm text-slate-400">
                AI 推理引擎：<span className="font-mono text-cyan-300">{data.ai_provider}</span>
                {" · "}
                本機唯讀檢查 + 雙層證據判斷 + 可逆隔離
              </p>
              <div className="mt-4 flex flex-wrap gap-2.5">
                <button
                  onClick={onGoScan}
                  className="rounded-xl bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 transition hover:bg-cyan-400"
                >
                  前往掃描中心
                </button>
                <button
                  onClick={handleRefresh}
                  disabled={refreshing}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900/80 px-3.5 py-2 text-xs font-medium text-slate-200 transition hover:border-cyan-500/50"
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
                  重新檢查系統
                </button>
                <button
                  onClick={() => onOpenAssistant(null)}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900/80 px-3.5 py-2 text-xs font-medium text-cyan-300 transition hover:border-cyan-500/50"
                >
                  <Bot className="h-3.5 w-3.5" />
                  詢問 AI 助理
                </button>
              </div>
            </div>
          </div>

          {/* Watchdog quick toggle */}
          <div className="w-full max-w-xs rounded-xl border border-slate-800 bg-slate-950/70 p-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Eye className={`h-4 w-4 ${data.monitor_running ? "text-emerald-400" : "text-slate-500"}`} />
                <span className="text-xs font-semibold text-white">WATCH 即時監控</span>
              </div>
              <span
                className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                  data.monitor_running
                    ? "bg-emerald-500/20 text-emerald-300"
                    : "bg-slate-800 text-slate-400"
                }`}
              >
                {data.monitor_running ? "監控中" : "已暫停"}
              </span>
            </div>
            <p className="mt-2 truncate font-mono text-[11px] text-slate-400" title={data.watch_dir}>
              {data.watch_dir}
            </p>
            <button
              onClick={handleToggle}
              disabled={toggling}
              className={`mt-3 w-full rounded-lg py-1.5 text-xs font-semibold transition ${
                data.monitor_running
                  ? "border border-rose-500/40 bg-rose-500/15 text-rose-200 hover:bg-rose-500/25"
                  : "border border-emerald-500/40 bg-emerald-500/15 text-emerald-200 hover:bg-emerald-500/25"
              }`}
            >
              {data.monitor_running ? "停止監控資料夾" : "啟動 Downloads 即時監控"}
            </button>
          </div>
        </div>
      </div>

      {/* Stat cards */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <div className="cyber-card rounded-2xl p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>累積安全事件</span>
            <Activity className="h-4 w-4 text-cyan-400" />
          </div>
          <p className="mt-2 font-mono text-2xl font-bold text-white">{data.total_incidents}</p>
        </div>
        <div className="cyber-card rounded-2xl p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>待處理高風險</span>
            <ShieldAlert className="h-4 w-4 text-rose-400" />
          </div>
          <p className={`mt-2 font-mono text-2xl font-bold ${data.open_high_risk > 0 ? "text-rose-400" : "text-emerald-400"}`}>
            {data.open_high_risk}
          </p>
        </div>
        <div className="cyber-card rounded-2xl p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>已阻擋 AI 注入攻擊</span>
            <ShieldCheck className="h-4 w-4 text-amber-400" />
          </div>
          <p className="mt-2 font-mono text-2xl font-bold text-amber-300">{data.injection_blocked_count}</p>
        </div>
        <div className="cyber-card rounded-2xl p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>可逆隔離區檔案</span>
            <Lock className="h-4 w-4 text-violet-400" />
          </div>
          <p className="mt-2 font-mono text-2xl font-bold text-violet-300">{data.quarantine_count}</p>
        </div>
      </div>

      {/* Bottom grid */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-5">
        {/* Posture Checks */}
        <div className="cyber-card rounded-2xl p-5 lg:col-span-2">
          <h2 className="text-sm font-semibold text-white">本機安全檢查（唯讀）</h2>
          <p className="mt-0.5 text-xs text-slate-400">
            直接讀取系統狀態，不修改任何作業系統設定
          </p>
          <div className="mt-4 space-y-2.5">
            {data.posture_checks.map((c) => (
              <div
                key={c.id}
                className="flex items-start gap-3 rounded-xl border border-slate-800/80 bg-slate-950/60 p-3"
              >
                <div className="mt-0.5">{postureIcon(c.status)}</div>
                <div className="min-w-0 flex-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-slate-100">{c.label}</span>
                    {c.score_impact !== 0 && (
                      <span className="font-mono text-[11px] text-amber-300">{c.score_impact}</span>
                    )}
                  </div>
                  <p className="mt-1 text-[11px] leading-relaxed text-slate-400">{c.detail}</p>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Recent Incidents */}
        <div className="cyber-card rounded-2xl p-5 lg:col-span-3">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-white">近期安全事件</h2>
              <p className="mt-0.5 text-xs text-slate-400">點擊任意事件可查看完整證據與 AI 建議</p>
            </div>
          </div>
          <div className="mt-4 space-y-2">
            {data.recent_incidents.length === 0 ? (
              <div className="rounded-xl border border-dashed border-slate-800 py-12 text-center text-xs text-slate-500">
                尚無掃描紀錄。到「掃描中心」試試內建的無害測試樣本！
              </div>
            ) : (
              data.recent_incidents.map((inc) => (
                <button
                  key={inc.id}
                  onClick={() => onSelectIncident(inc)}
                  className="flex w-full items-center justify-between gap-3 rounded-xl border border-slate-800/80 bg-slate-950/50 px-4 py-3 text-left transition hover:border-cyan-500/40 hover:bg-slate-900/70"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="truncate text-xs font-semibold text-white">
                        {inc.target_label}
                      </span>
                      {inc.prompt_injection && (
                        <span className="rounded bg-rose-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-rose-300">
                          AI 注入已阻擋
                        </span>
                      )}
                    </div>
                    <p className="mt-0.5 truncate text-[11px] text-slate-400">{inc.ai_summary}</p>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    <span className="font-mono text-xs font-bold text-slate-200">{inc.final_score}</span>
                    <RiskBadge level={inc.risk_level} />
                    <StatusBadge status={inc.status} />
                  </div>
                </button>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
