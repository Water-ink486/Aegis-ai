from __future__ import annotations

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


def compute_feedback_discount(
    target_type: str,
    sha256: str | None,
    host_or_sender: str | None,
) -> int:
    """
    If the user previously marked false_positive on the same sha256 or same domain/sender,
    return a bounded negative score adjustment (-15 per match, capped at -25).
    """
    with get_conn() as conn:
        fp_count = 0
        if sha256:
            fp_count += int(
                conn.execute(
                    "SELECT COUNT(*) FROM incidents WHERE sha256 = ? AND user_feedback = 'false_positive'",
                    (sha256,),
                ).fetchone()[0]
            )
        if fp_count == 0 and host_or_sender:
            clean_key = host_or_sender.strip().lower()
            if clean_key:
                fp_count += int(
                    conn.execute(
                        """
                        SELECT COUNT(*) FROM incidents
                        WHERE target_type = ? AND user_feedback = 'false_positive'
                          AND lower(target_label) LIKE ?
                        """,
                        (target_type, f"%{clean_key}%"),
                    ).fetchone()[0]
                )
    if fp_count <= 0:
        return 0
    return max(-25, -15 * fp_count)


def build_memory_summary(memories: list[dict[str, Any]]) -> str:
    if not memories:
        return "尚無相似歷史事件。"
    parts: list[str] = []
    for item in memories:
        fb = item.get("user_feedback")
        fb_label = "確認威脅" if fb == "true_positive" else "標記誤判" if fb == "false_positive" else "未回饋"
        parts.append(f"- {item['target_label']}（風險 {item['risk_level']} / {item['final_score']} 分，狀態 {item['status']}，回饋：{fb_label}）")
    return "\n".join(parts)
