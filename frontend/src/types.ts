export type RiskLevel = "safe" | "low" | "medium" | "high" | "critical";
export type SuggestedAction = "none" | "monitor" | "block_warning" | "quarantine";
export type IncidentStatus = "open" | "quarantined" | "restored" | "dismissed" | "resolved";
export type TargetType = "file" | "url" | "email";

export interface EvidenceItem {
  rule_id: string;
  category: string;
  severity: "info" | "low" | "medium" | "high" | "critical";
  weight: number;
  title: string;
  detail: string;
}

export interface Incident {
  id: string;
  source: string;
  target_type: TargetType;
  target_label: string;
  target_path: string | null;
  sha256: string | null;
  rule_score: number;
  final_score: number;
  risk_level: RiskLevel;
  prompt_injection: boolean;
  evidence: EvidenceItem[];
  ai_summary: string;
  ai_impact: string;
  threat_reasons: string[];
  action_steps: string[];
  suggested_action: SuggestedAction;
  ai_provider: string;
  ai_confidence: number;
  status: IncidentStatus;
  user_feedback: "true_positive" | "false_positive" | null;
  created_at: string;
  updated_at: string;
  quarantine_item_id: string | null;
  can_quarantine: boolean;
}

export interface AuditLogEntry {
  id: number;
  incident_id: string | null;
  actor: string;
  action: string;
  detail: Record<string, unknown>;
  created_at: string;
}

export interface IncidentDetail extends Incident {
  audit_logs: AuditLogEntry[];
}

export interface PostureCheckItem {
  id: string;
  label: string;
  status: "ok" | "warning" | "critical" | "unavailable";
  detail: string;
  score_impact: number;
}

export interface DashboardData {
  health_score: number;
  risk_counts: Record<RiskLevel, number>;
  total_incidents: number;
  open_high_risk: number;
  quarantine_count: number;
  injection_blocked_count: number;
  ai_provider: string;
  monitor_running: boolean;
  watch_dir: string;
  posture_checks: PostureCheckItem[];
  recent_incidents: Incident[];
  last_checked_at: string | null;
}

export interface QuarantineItem {
  id: string;
  incident_id: string;
  target_label: string;
  original_path: string;
  vault_path: string;
  sha256: string;
  file_size: number;
  status: "quarantined" | "restored";
  quarantined_at: string;
  restored_at: string | null;
}

export interface ChatMessage {
  id: number;
  incident_id: string | null;
  role: "user" | "assistant";
  content: string;
  created_at: string;
}

export interface DemoSample {
  name: string;
  path: string;
  size: string;
}
