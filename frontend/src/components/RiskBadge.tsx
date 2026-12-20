import type { IncidentStatus, RiskLevel } from "../types";

const RISK_META: Record<RiskLevel, { label: string; cls: string }> = {
  safe: { label: "安全 SAFE", cls: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30" },
  low: { label: "低風險 LOW", cls: "bg-sky-500/15 text-sky-300 border-sky-500/30" },
  medium: { label: "中風險 MED", cls: "bg-amber-500/15 text-amber-300 border-amber-500/30" },
  high: { label: "高風險 HIGH", cls: "bg-orange-500/15 text-orange-300 border-orange-500/35" },
  critical: { label: "緊急 CRIT", cls: "bg-rose-500/15 text-rose-300 border-rose-500/40" },
};

const STATUS_META: Record<IncidentStatus, { label: string; cls: string }> = {
  open: { label: "待處理", cls: "bg-slate-700/60 text-slate-200 border-slate-600/50" },
  quarantined: { label: "已隔離", cls: "bg-violet-500/15 text-violet-300 border-violet-500/35" },
  restored: { label: "已還原", cls: "bg-cyan-500/15 text-cyan-300 border-cyan-500/35" },
  dismissed: { label: "已忽略", cls: "bg-slate-800 text-slate-400 border-slate-700" },
  resolved: { label: "已解決", cls: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30" },
};

export function RiskBadge({ level }: { level: RiskLevel }) {
  const m = RISK_META[level] ?? RISK_META.low;
  return (
    <span className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-semibold tracking-wide ${m.cls}`}>
      {m.label}
    </span>
  );
}

export function StatusBadge({ status }: { status: IncidentStatus }) {
  const m = STATUS_META[status] ?? STATUS_META.open;
  return (
    <span className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-medium ${m.cls}`}>
      {m.label}
    </span>
  );
}

export function ScoreRing({ score }: { score: number }) {
  const radius = 52;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (Math.max(0, Math.min(100, score)) / 100) * circumference;
  const color =
    score >= 80 ? "#10b981" : score >= 60 ? "#06b6d4" : score >= 40 ? "#f59e0b" : "#f43f5e";

  return (
    <div className="relative flex h-36 w-36 items-center justify-center">
      <svg className="h-36 w-36 -rotate-90" viewBox="0 0 128 128">
        <circle cx="64" cy="64" r={radius} stroke="rgba(148,163,184,0.16)" strokeWidth="10" fill="none" />
        <circle
          cx="64"
          cy="64"
          r={radius}
          stroke={color}
          strokeWidth="10"
          strokeLinecap="round"
          fill="none"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          className="transition-all duration-700"
        />
      </svg>
      <div className="absolute flex flex-col items-center">
        <span className="font-mono text-4xl font-bold text-white">{score}</span>
        <span className="text-[11px] uppercase tracking-widest text-slate-400">Health</span>
      </div>
    </div>
  );
}
