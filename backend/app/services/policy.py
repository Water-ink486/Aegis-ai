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
    corroborated_high_confidence: bool = False,
    target_type: str,
    analysis: AIAnalysisResult,
    feedback_discount: int = 0,
) -> tuple[int, RiskLevel, bool, SuggestedAction, int]:
    """
    Policy Engine guarantees:
    1. LLM cannot lower the deterministic rule score by more than 10 points.
    2. Prompt injection lock (>= 75) requires deterministic rule corroboration
       (prevents benign articles discussing prompt injection from being falsely locked).
    3. Without high-confidence rule evidence, AI cannot promote a low-confidence scan
       above Low risk or promote a medium-confidence scan above Medium risk.
    4. Verified user false-positive feedback can apply a bounded discount (-25 max),
       but NEVER reduces a confirmed prompt injection below 75.
    5. Destructive actions like quarantine are NEVER executed here; only recommended.
    """
    injection_detected = bool(rule_prompt_injection)

    bounded_adjustment = max(-10, min(30, analysis.risk_adjustment))
    bounded_discount = max(-25, min(0, feedback_discount))
    if injection_detected:
        bounded_discount = 0

    final_score = max(0, min(100, rule_score + bounded_adjustment + bounded_discount))

    if injection_detected:
        final_score = max(final_score, 75)
    elif not corroborated_high_confidence:
        ceiling = 39 if rule_score < 40 else 64
        final_score = min(final_score, ceiling)

    risk_level = score_to_risk_level(final_score)

    suggested: SuggestedAction = analysis.recommended_action
    if risk_level in ("high", "critical"):
        suggested = "quarantine" if target_type == "file" else "block_warning"
    elif risk_level == "medium" and suggested == "none":
        suggested = "monitor"
    elif risk_level == "safe":
        suggested = "none"

    return final_score, risk_level, injection_detected, suggested, bounded_discount
