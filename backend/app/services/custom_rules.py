from __future__ import annotations

import sqlite3

from app.db import get_conn

BENIGN_EMAIL_SAMPLES = (
    "Your job interview is confirmed for Tuesday. No payment is required.",
    "Please submit the registration fee receipt for the conference.",
    "The apartment security deposit is due next month.",
    "Our payroll team will never ask you to pay a training fee.",
    "The application fee was waived for all candidates.",
    "Thank you for your interest in the job. We will contact you next week.",
    "Your invoice includes a service fee and tax.",
    "Please review the training schedule attached to this email.",
)

THREAT_EMAIL_SAMPLES = (
    "Pay a 500 USD training fee and contact us on WhatsApp.",
    "Pay the registration fee before your remote job onboarding.",
    "Send a deposit to secure this high salary job offer.",
)


def validate_rule(category: str, pattern: str) -> tuple[bool, str]:
    normalized = pattern.casefold().strip()
    if len(normalized) < 4:
        return False, "Rule is too broad; use a phrase of at least four characters."
    if any(normalized in sample.casefold() for sample in BENIGN_EMAIL_SAMPLES):
        return False, "Rule matches a benign sample and could cause false positives."
    if not any(normalized in sample.casefold() for sample in THREAT_EMAIL_SAMPLES):
        return False, "Rule did not match the built-in scam benchmark samples."
    return True, "Passed benign and scam sample checks."


def active_email_rules() -> list[dict[str, str]]:
    try:
        with get_conn() as conn:
            rows = conn.execute("SELECT category, pattern FROM custom_rules ORDER BY created_at").fetchall()
    except sqlite3.Error:
        return []
    return [dict(row) for row in rows]
