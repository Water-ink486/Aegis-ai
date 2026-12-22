from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Header, HTTPException

from app.config import settings
from app.db import get_conn, get_setting, log_audit, set_setting, utc_now_iso

router = APIRouter(prefix="/api/review", tags=["review"])


def _sync_suggestions_from_feedback() -> None:
    """Auto-generate pending trust/rule suggestions from feedback (human approval always required)."""
    with get_conn() as conn:
        fp_rows = conn.execute(
            """
            SELECT target_label, COUNT(*) AS cnt
            FROM incidents
            WHERE user_feedback = 'false_positive' AND target_type = 'url'
            GROUP BY target_label
            HAVING cnt >= 2
            """
        ).fetchall()
        for r in fp_rows:
            label = str(r["target_label"])
            host = label.split("://")[-1].split("/")[0].lower()
            if not host or "." not in host:
                continue
            exists = conn.execute(
                "SELECT id FROM pending_suggestions WHERE suggestion_type = 'trust_domain' AND target_value = ?",
                (host,),
            ).fetchone()
            if not exists:
                conn.execute(
                    """
                    INSERT INTO pending_suggestions (id, suggestion_type, target_value, reason, evidence_count, status, created_at)
                    VALUES (?, 'trust_domain', ?, ?, ?, 'pending', ?)
                    """,
                    (
                        str(uuid.uuid4()),
                        host,
                        f"使用者曾標記 {host} 為誤判，建議加入信任網域白名單。",
                        int(r["cnt"]),
                        utc_now_iso(),
                    ),
                )

        tp_rows = conn.execute(
            """
            SELECT target_label, COUNT(*) AS cnt
            FROM incidents
            WHERE user_feedback = 'true_positive' AND risk_level IN ('high', 'critical')
            GROUP BY target_label
            HAVING cnt >= 1
            """
        ).fetchall()
        for r in tp_rows:
            label = str(r["target_label"])[:80]
            exists = conn.execute(
                "SELECT id FROM pending_suggestions WHERE suggestion_type = 'block_pattern' AND target_value = ?",
                (label,),
            ).fetchone()
            if not exists:
                conn.execute(
                    """
                    INSERT INTO pending_suggestions (id, suggestion_type, target_value, reason, evidence_count, status, created_at)
                    VALUES (?, 'block_pattern', ?, ?, ?, 'pending', ?)
                    """,
                    (
                        str(uuid.uuid4()),
                        label,
                        f"已確認為真實威脅，建議保留高警戒規則並留意同類來源。",
                        int(r["cnt"]),
                        utc_now_iso(),
                    ),
                )
        conn.commit()


@router.get("/daily")
def get_daily_review() -> dict:
    """Today's Protection Panel + Daily Triage Summary + Pending Human-Approval Suggestions."""
    _sync_suggestions_from_feedback()
    today_prefix = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    with get_conn() as conn:
        rows = conn.execute(
            "SELECT id, target_type, risk_level, status, auto_quarantined, target_label, final_score, threat_reasons_json, created_at FROM incidents WHERE created_at LIKE ?",
            (f"{today_prefix}%",),
        ).fetchall()
        suggestions = conn.execute(
            "SELECT * FROM pending_suggestions WHERE status = 'pending' ORDER BY created_at DESC LIMIT 20"
        ).fetchall()

    files_today = sum(1 for r in rows if r["target_type"] == "file")
    urls_today = sum(1 for r in rows if r["target_type"] == "url")
    emails_today = sum(1 for r in rows if r["target_type"] == "email")
    threats_today = sum(1 for r in rows if r["risk_level"] in ("high", "critical"))
    auto_q_today = sum(1 for r in rows if r["auto_quarantined"])
    type_counts = {kind: sum(1 for r in rows if r["target_type"] == kind) for kind in ("file", "url", "email")}
    risk_counts = {level: sum(1 for r in rows if r["risk_level"] == level)
                   for level in ("safe", "low", "medium", "high", "critical")}
    open_rows = [r for r in rows if r["status"] == "open" and int(r["final_score"] or 0) >= 20]
    open_rows.sort(key=lambda r: (int(r["final_score"] or 0), r["created_at"]), reverse=True)
    priority_items = []
    for row in open_rows[:3]:
        try:
            reasons = json.loads(row["threat_reasons_json"] or "[]")
        except (TypeError, ValueError):
            reasons = []
        priority_items.append({
            "id": row["id"], "target_label": row["target_label"], "target_type": row["target_type"],
            "risk_level": row["risk_level"], "score": int(row["final_score"] or 0),
            "reason": reasons[0] if reasons else "風險分數較高",
        })

    summary = (
        f"今日掃描 {len(rows)} 項：檔案 {files_today}、網址 {urls_today}、郵件 {emails_today}。"
        f"發現 {threats_today} 項高風險，其中 {auto_q_today} 項已自動隔離；目前有 {len(open_rows)} 項待處理。"
        if rows else "今天尚無掃描事件。啟動監控或掃描檔案、網址與郵件後，這裡會整理今日防護狀況。"
    )

    return {
        "date": today_prefix,
        "files_today": files_today,
        "urls_today": urls_today,
        "emails_today": emails_today,
        "threats_today": threats_today,
        "auto_quarantined_today": auto_q_today,
        "total_today": len(rows),
        "open_today": len(open_rows),
        "high_risk_open_today": sum(1 for r in open_rows if int(r["final_score"] or 0) >= 65),
        "type_counts": type_counts,
        "risk_counts": risk_counts,
        "priority_items": priority_items,
        "summary": summary,
        "pending_suggestions": [dict(s) for s in suggestions],
    }


@router.post("/suggestions/{suggestion_id}/approve")
def approve_suggestion(
    suggestion_id: str,
    x_admin_token: str | None = Header(default=None),
) -> dict:
    if settings.IS_PUBLIC_DEMO and (
        not settings.ADMIN_TOKEN or x_admin_token != settings.ADMIN_TOKEN
    ):
        raise HTTPException(
            status_code=403,
            detail="公開展示模式不允許核准白名單或規則建議。",
        )
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM pending_suggestions WHERE id = ?", (suggestion_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="找不到待審建議")
        if row["suggestion_type"] == "trust_domain":
            current = set(get_setting("allowlisted_domains", []))
            current.add(row["target_value"].lower())
            set_setting("allowlisted_domains", sorted(current))
        conn.execute(
            "UPDATE pending_suggestions SET status = 'approved', resolved_at = ? WHERE id = ?",
            (utc_now_iso(), suggestion_id),
        )
        log_audit(conn, actor="user", action="approve_suggestion", detail={"id": suggestion_id, "target": row["target_value"]})
        conn.commit()
    return {"ok": True, "status": "approved"}


@router.post("/suggestions/{suggestion_id}/reject")
def reject_suggestion(
    suggestion_id: str,
    x_admin_token: str | None = Header(default=None),
) -> dict:
    if settings.IS_PUBLIC_DEMO and (
        not settings.ADMIN_TOKEN or x_admin_token != settings.ADMIN_TOKEN
    ):
        raise HTTPException(
            status_code=403,
            detail="公開展示模式不允許操作待審建議。",
        )
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM pending_suggestions WHERE id = ?", (suggestion_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="找不到待審建議")
        conn.execute(
            "UPDATE pending_suggestions SET status = 'rejected', resolved_at = ? WHERE id = ?",
            (utc_now_iso(), suggestion_id),
        )
        log_audit(conn, actor="user", action="reject_suggestion", detail={"id": suggestion_id, "target": row["target_value"]})
        conn.commit()
    return {"ok": True, "status": "rejected"}
