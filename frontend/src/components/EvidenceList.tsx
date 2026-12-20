import { AlertTriangle, CheckCircle2, Info, ShieldAlert } from "lucide-react";
import type { EvidenceItem } from "../types";

export function EvidenceList({ items }: { items: EvidenceItem[] }) {
  return (
    <div className="space-y-2">
      {items.map((item, idx) => {
        const icon =
          item.severity === "critical" || item.severity === "high" ? (
            <ShieldAlert className="h-4 w-4 shrink-0 text-rose-400" />
          ) : item.severity === "medium" ? (
            <AlertTriangle className="h-4 w-4 shrink-0 text-amber-400" />
          ) : item.severity === "low" ? (
            <Info className="h-4 w-4 shrink-0 text-sky-400" />
          ) : (
            <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
          );

        return (
          <div
            key={`${item.rule_id}-${idx}`}
            className="flex items-start gap-3 rounded-lg border border-slate-800 bg-slate-900/60 p-3"
          >
            <div className="mt-0.5">{icon}</div>
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-sm font-medium text-slate-100">{item.title}</span>
                <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                  {item.rule_id}
                </span>
                {item.weight > 0 && (
                  <span className="ml-auto font-mono text-[11px] font-semibold text-amber-300">
                    +{item.weight}
                  </span>
                )}
              </div>
              <p className="mt-1 text-xs leading-relaxed text-slate-400">{item.detail}</p>
            </div>
          </div>
        );
      })}
    </div>
  );
}
