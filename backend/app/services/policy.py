from __future__ import annotations

from app.schemas import AIAnalysisResult, RiskLevel, SuggestedAction


def score_to_risk_level(score: int) -> RiskLevel:
    if score >= 85:
        return "critical"
    if score >= 65:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 20:
        return "low"
    return "safe"


def apply_policy_gate(
    *,
    rule_score: int,
    rule_prompt_injection: bool,
    target_type: str,
    analysis: AIAnalysisResult,
) -> tuple[int, RiskLevel, bool, SuggestedAction]:
    """
    Policy Engine guarantees:
    1. LLM cannot lower the deterministic rule score by more than 10 points.
    2. If EITHER deterministic scanner OR LLM detects prompt injection, force >= 75 (high).
    3. Destructive actions like quarantine are NEVER executed here; only recommended.
    """
    injection_detected = bool(rule_prompt_injection or analysis.injection_suspected)

    bounded_adjustment = max(-10, min(30, analysis.risk_adjustment))
    final_score = max(0, min(100, rule_score + bounded_adjustment))

    if injection_detected:
        final_score = max(final_score, 75)

    risk_level = score_to_risk_level(final_score)

    suggested: SuggestedAction = analysis.recommended_action
    if risk_level in ("high", "critical"):
        suggested = "quarantine" if target_type == "file" else "block_warning"
    elif risk_level == "medium" and suggested == "none":
        suggested = "monitor"
    elif risk_level == "safe":
        suggested = "none"

    return final_score, risk_level, injection_detected, suggested
