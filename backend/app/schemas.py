from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, Field

RiskLevel = Literal["safe", "low", "medium", "high", "critical"]
SuggestedAction = Literal["none", "monitor", "block_warning", "quarantine"]
IncidentStatus = Literal["open", "quarantined", "restored", "dismissed", "resolved"]
TargetType = Literal["file", "url", "email"]


class EvidenceItem(BaseModel):
    rule_id: str
    category: str
    severity: Literal["info", "low", "medium", "high", "critical"]
    weight: int = Field(ge=0, le=100)
    title: str
    detail: str


class ExplanationVariants(BaseModel):
    general: str = Field(default="", max_length=400)
    senior: str = Field(default="", max_length=600)
    senior_steps: list[str] = Field(default_factory=list, max_length=3)
    technical: str = Field(default="", max_length=1600)


class EvidenceAssessment(BaseModel):
    rule_id: str = Field(min_length=1, max_length=100)
    classification: Literal["behavior", "description", "quoted_example", "unclear"]
    rationale: str = Field(default="", max_length=240)
    quote: str = Field(default="", max_length=240)


class AIAnalysisResult(BaseModel):
    """Strict bounded schema that any LLM provider MUST conform to."""

    risk_adjustment: int = Field(default=0, ge=-10, le=30)
    plain_summary: str
    threat_reasons: list[str] = Field(default_factory=list)
    potential_impact: str
    recommended_action: SuggestedAction = "monitor"
    action_steps: list[str] = Field(default_factory=list)
    injection_suspected: bool = False
    confidence: float = Field(default=0.75, ge=0.0, le=1.0)
    semantic_evidence: list[str] = Field(default_factory=list, max_length=5)
    evidence_assessments: list[EvidenceAssessment] = Field(default_factory=list, max_length=8)
    explanations: ExplanationVariants = Field(default_factory=ExplanationVariants)


class ScanResultEvidence(BaseModel):
    target_type: TargetType
    target_label: str
    target_path: str | None = None
    sha256: str | None = None
    rule_score: int = Field(ge=0, le=100)
    prompt_injection: bool = False
    evidence: list[EvidenceItem] = Field(default_factory=list)
    excerpt: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)


class IncidentResponse(BaseModel):
    id: str
    source: str
    target_type: TargetType
    target_label: str
    target_path: str | None
    sha256: str | None
    rule_score: int
    final_score: int
    risk_level: RiskLevel
    prompt_injection: bool
    evidence: list[EvidenceItem]
    ai_summary: str
    ai_impact: str
    threat_reasons: list[str]
    semantic_evidence: list[str] = Field(default_factory=list)
    evidence_assessments: list[EvidenceAssessment] = Field(default_factory=list, max_length=8)
    action_steps: list[str]
    suggested_action: SuggestedAction
    ai_provider: str
    analysis_language: str = "zh"
    ai_confidence: float
    pii_redacted_count: int = 0
    feedback_adjustment: int = 0
    post_click_steps: list[str] = Field(default_factory=list)
    explanations: dict[str, Any] = Field(default_factory=dict)
    script_summary: str = ""
    source_url: str = ""
    auto_quarantined: bool = False
    undo_expires_at: str = ""
    status: IncidentStatus
    user_feedback: str | None
    created_at: str
    updated_at: str
    quarantine_item_id: str | None = None
    can_quarantine: bool = False
    quarantine_unavailable: bool = False
    explanations: ExplanationVariants = Field(default_factory=ExplanationVariants)


class AuditLogEntry(BaseModel):
    id: int
    incident_id: str | None
    actor: str
    action: str
    detail: dict[str, Any]
    prev_hash: str = ""
    entry_hash: str = ""
    created_at: str


class RuleSuggestion(BaseModel):
    category: Literal["keyword", "domain_feature"]
    pattern: str = Field(min_length=2, max_length=100)
    rationale: str = Field(min_length=3, max_length=500)
    examples: list[str] = Field(default_factory=list, max_length=5)
    counterexamples: list[str] = Field(default_factory=list, max_length=5)


class RuleSuggestionResponse(RuleSuggestion):
    id: str
    incident_id: str
    status: Literal["pending", "approved", "rejected"] = "pending"
    created_at: str


class RuleSuggestionReviewRequest(BaseModel):
    status: Literal["approved", "rejected"]


class IncidentDetailResponse(IncidentResponse):
    audit_logs: list[AuditLogEntry] = Field(default_factory=list)
    rule_suggestion: RuleSuggestionResponse | None = None


class ScanFilePathRequest(BaseModel):
    path: str


class ScanUrlRequest(BaseModel):
    url: str


class ScanEmailRequest(BaseModel):
    subject: str = ""
    sender: str = ""
    body: str


class IncidentActionRequest(BaseModel):
    action: Literal["quarantine", "dismiss", "mark_resolved"]
    confirmed: bool = False
    note: str = ""


class IncidentFeedbackRequest(BaseModel):
    feedback: Literal["true_positive", "false_positive", "missed_threat"]


class PeriodSummaryResponse(BaseModel):
    period: Literal["day", "week"]
    total: int
    risk_counts: dict[str, int]
    summary: str
    provider: str
    start_date: str = ""
    end_date: str = ""
    type_counts: dict[str, int] = Field(default_factory=dict)
    open_events: int = 0
    high_risk_open: int = 0
    previous_total: int = 0
    change_percent: float | None = None
    priority_items: list[dict[str, Any]] = Field(default_factory=list)


class SummaryNarrative(BaseModel):
    summary: str = Field(min_length=1, max_length=1600)


class ScriptAnalysisRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=260)
    content: str = Field(min_length=1, max_length=120000)
    cloud_consent: bool = False


class ScriptBehavior(BaseModel):
    summary: str = Field(min_length=1, max_length=1200)
    downloads: list[str] = Field(default_factory=list, max_length=10)
    settings_changed: list[str] = Field(default_factory=list, max_length=10)
    destinations: list[str] = Field(default_factory=list, max_length=10)
    obfuscation: str = Field(default="未發現明顯混淆", max_length=500)
    evidence: list[str] = Field(default_factory=list, max_length=5)


class ScriptAnalysisResponse(BaseModel):
    analysis: ScriptBehavior
    provider: str
    pii_redacted_count: int = 0


class AssistantChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=2000)
    incident_id: str | None = None
    page_context: dict[str, Any] | None = None
    cloud_consent: bool = False


class AssistantChatResponse(BaseModel):
    reply: str
    provider: str
    incident_id: str | None = None
    created_at: str


class ChatMessageItem(BaseModel):
    id: int
    incident_id: str | None
    role: Literal["user", "assistant"]
    content: str
    created_at: str


class QuarantineItemResponse(BaseModel):
    id: str
    incident_id: str
    target_label: str
    original_path: str
    vault_path: str
    sha256: str
    file_size: int
    status: Literal["quarantined", "restored"]
    quarantined_at: str
    restored_at: str | None = None


class PostureCheckItem(BaseModel):
    id: str
    label: str
    status: Literal["ok", "warning", "critical", "unavailable"]
    detail: str
    score_impact: int = 0


class DashboardResponse(BaseModel):
    health_score: int
    risk_counts: dict[str, int]
    total_incidents: int
    open_high_risk: int
    quarantine_count: int
    injection_blocked_count: int
    ai_provider: str
    monitor_running: bool
    watch_dir: str
    public_demo_mode: bool = False
    posture_checks: list[PostureCheckItem]
    recent_incidents: list[IncidentResponse]
    last_checked_at: str | None


class AnalyticsDay(BaseModel):
    date: str
    total: int = 0
    high_risk: int = 0


class AnalyticsPriorityItem(BaseModel):
    id: str
    target_label: str
    target_type: TargetType
    risk_level: RiskLevel
    score: int
    reason: str
    created_at: str


class SecurityAnalyticsResponse(BaseModel):
    window_days: int
    total_events: int
    open_events: int
    high_risk_open: int
    risk_counts: dict[str, int]
    type_counts: dict[str, int]
    daily: list[AnalyticsDay]
    priority_items: list[AnalyticsPriorityItem]
    ai_insight: str
    provider: str


class SettingsUpdateRequest(BaseModel):
    watch_dir: str | None = None
    watch_folders: list[str] | None = None
    allowlisted_domains: list[str] | None = None
    auto_scan_downloads: bool | None = None
    cloud_ai_consent: bool | None = None
    response_mode: Literal["observe", "notify", "auto"] | None = None
    notify_high_risk_only: bool | None = None
    clipboard_monitor_enabled: bool | None = None
    usb_monitor_enabled: bool | None = None
