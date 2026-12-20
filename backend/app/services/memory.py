from __future__ import annotations

import json
from typing import Any

from app.db import get_conn


def find_similar_incidents(target_type: str, sha256: str | None, limit: int = 3) -> list[dict[str, Any]]:
    """Retrieve historical context & user feedback (MEMORY -> LEARN loop)."""
    with get_conn() as conn:
        if sha256:
            exact = conn.execute(
                """
                SELECT id, target_label, risk_level, final_score, status, user_feedback, created_at
                FROM incidents
                WHERE sha256 = ?
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (sha256, limit),
            ).fetchall()
            if exact:
                return [dict(r) for r in exact]

        rows = conn.execute(
            """
            SELECT id, target_label, risk_level, final_score, status, user_feedback, created_at
            FROM incidents
            WHERE target_type = ? AND user_feedback IS NOT NULL
            ORDER BY updated_at DESC
            LIMIT ?
            """,
            (target_type, limit),
        ).fetchall()
    return [dict(r) for r in rows]


def build_memory_summary(memories: list[dict[str, Any]]) -> str:
    if not memories:
        return "尚無相似歷史事件。"
    parts: list[str] = []
    for item in memories:
        fb = item.get("user_feedback")
        fb_label = "確認威脅" if fb == "true_positive" else "標記誤判" if fb == "false_positive" else "未回饋"
        parts.append(f"- {item['target_label']}（風險 {item['risk_level']} / {item['final_score']} 分，狀態 {item['status']}，回饋：{fb_label}）")
    return "\n".join(parts)
