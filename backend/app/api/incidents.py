from __future__ import annotations

from fastapi import APIRouter, Header, HTTPException, Query
from fastapi.responses import JSONResponse, PlainTextResponse

from app import config as app_config
from app.db import get_conn, log_audit, utc_now_iso, verify_audit_chain
from app.schemas import (
    AssistantChatRequest,
    AssistantChatResponse,
    ChatMessageItem,
    IncidentActionRequest,
    IncidentDetailResponse,
    IncidentFeedbackRequest,
    IncidentResponse,
)
from app.services.brain import answer_security_question
from app.services.incident_service import get_incident_by_id, list_incidents
from app.services.memory import find_similar_incidents
from app.services.quarantine import quarantine_file

router = APIRouter(prefix="/api", tags=["incidents"])


@router.post("/demo/reset")
def reset_demo_data(x_admin_token: str | None = Header(default=None)) -> dict:
    """Clear incidents, chat, audit logs, and sandboxed vault/upload files for a clean demo recording."""
    if app_config.settings.IS_PUBLIC_DEMO:
        if not app_config.settings.ADMIN_TOKEN or x_admin_token != app_config.settings.ADMIN_TOKEN:
            raise HTTPException(
                status_code=403,
                detail="公開展示模式已停用遠端重置資料功能（僅本機模式或帶管理金鑰可用）。",
            )
    with get_conn() as conn:
        conn.execute("DELETE FROM quarantine_items")
        conn.execute("DELETE FROM audit_logs")
        conn.execute("DELETE FROM chat_messages")
        conn.execute("DELETE FROM incidents")
        conn.commit()

    removed_files = 0
    for folder in (app_config.QUARANTINE_DIR, app_config.UPLOADS_DIR):
        if folder.exists():
            for p in folder.iterdir():
                if p.is_file():
                    try:
                        p.unlink()
                        removed_files += 1
                    except Exception:
                        pass

    return {"ok": True, "removed_sandbox_files": removed_files}


@router.get("/incidents", response_model=list[IncidentResponse])
def get_incidents(
    risk_level: str | None = Query(default=None),
    status: str | None = Query(default=None),
    source: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
) -> list[IncidentResponse]:
    return list_incidents(risk_level=risk_level, status=status, source=source, limit=limit)


@router.get("/incidents/{incident_id}", response_model=IncidentDetailResponse)
def get_incident_detail(incident_id: str) -> IncidentDetailResponse:
    detail = get_incident_by_id(incident_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="找不到指定的安全事件")
    return detail


@router.get("/incidents/{incident_id}/similar")
def get_similar_memories(incident_id: str) -> list[dict]:
    detail = get_incident_by_id(incident_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="找不到指定的安全事件")
    items = find_similar_incidents(detail.target_type, detail.sha256, limit=5)
    return [item for item in items if item["id"] != incident_id]


@router.get("/audit/verify")
def verify_audit_integrity() -> dict:
    """Verify tamper-evidence of the SQLite audit log SHA-256 hash chain."""
    return verify_audit_chain()


@router.get("/reports/export")
def export_security_report(format: str = Query(default="json", pattern="^(json|markdown)$")):
    """Export security incidents & user feedback dataset (ready for reporting or Adaption LEARN loop)."""
    incidents = list_incidents(limit=200)
    chain_status = verify_audit_chain()
    if format == "json":
        payload = {
            "system": "AEGIS AI",
            "exported_at": utc_now_iso(),
            "audit_chain_verification": chain_status,
            "total_incidents": len(incidents),
            "feedback_samples": sum(1 for i in incidents if i.user_feedback is not None),
            "incidents": [i.model_dump() for i in incidents],
        }
        return JSONResponse(
            content=payload,
            headers={"Content-Disposition": 'attachment; filename="aegis_security_report.json"'},
        )

    lines = [
        "# AEGIS AI — Security Report & Feedback Memory",
        "",
        f"- Exported At: `{utc_now_iso()}`",
        f"- Total Incidents: **{len(incidents)}**",
        f"- User-Labeled Samples (LEARN): **{sum(1 for i in incidents if i.user_feedback)}**",
        "",
        "| Time | Type | Target | Score | Risk | Injection | Status | Feedback |",
        "|---|---|---|---:|---|---|---|---|",
    ]
    for inc in incidents:
        label = inc.target_label.replace("|", "\\|")
        lines.append(
            f"| {inc.created_at[:19]} | {inc.target_type} | {label} | {inc.final_score} | "
            f"{inc.risk_level.upper()} | {'YES' if inc.prompt_injection else 'NO'} | "
            f"{inc.status} | {inc.user_feedback or '-'} |"
        )
    return PlainTextResponse(
        content="\n".join(lines) + "\n",
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="aegis_security_report.md"'},
    )


@router.post("/incidents/{incident_id}/action", response_model=IncidentDetailResponse)
def execute_incident_action(incident_id: str, payload: IncidentActionRequest) -> IncidentDetailResponse:
    detail = get_incident_by_id(incident_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="找不到指定的安全事件")

    if payload.action == "quarantine":
        # Strict human-in-the-loop requirement
        if not payload.confirmed:
            raise HTTPException(
                status_code=400,
                detail="隔離屬於高影響操作，必須由使用者明確確認 (confirmed=true) 才能執行。",
            )
        if detail.target_type != "file" or not detail.target_path:
            raise HTTPException(status_code=400, detail="只有本機檔案類型事件可執行隔離。")
        try:
            quarantine_file(incident_id, detail.target_path)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
    else:
        new_status = "dismissed" if payload.action == "dismiss" else "resolved"
        now = utc_now_iso()
        with get_conn() as conn:
            conn.execute(
                "UPDATE incidents SET status = ?, updated_at = ? WHERE id = ?",
                (new_status, now, incident_id),
            )
            log_audit(
                conn,
                actor="user",
                action=payload.action,
                incident_id=incident_id,
                detail={"note": payload.note},
            )
            conn.commit()

    updated = get_incident_by_id(incident_id)
    assert updated is not None
    return updated


@router.post("/incidents/{incident_id}/feedback", response_model=IncidentDetailResponse)
def submit_incident_feedback(incident_id: str, payload: IncidentFeedbackRequest) -> IncidentDetailResponse:
    detail = get_incident_by_id(incident_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="找不到指定的安全事件")

    now = utc_now_iso()
    with get_conn() as conn:
        conn.execute(
            "UPDATE incidents SET user_feedback = ?, updated_at = ? WHERE id = ?",
            (payload.feedback, now, incident_id),
        )
        log_audit(
            conn,
            actor="user",
            action="feedback",
            incident_id=incident_id,
            detail={"feedback": payload.feedback},
        )
        conn.commit()

    updated = get_incident_by_id(incident_id)
    assert updated is not None
    return updated


@router.get("/assistant/messages", response_model=list[ChatMessageItem])
def get_chat_messages(incident_id: str | None = Query(default=None)) -> list[ChatMessageItem]:
    with get_conn() as conn:
        if incident_id:
            rows = conn.execute(
                "SELECT id, incident_id, role, content, created_at FROM chat_messages WHERE incident_id = ? ORDER BY id ASC LIMIT 100",
                (incident_id,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id, incident_id, role, content, created_at FROM chat_messages WHERE incident_id IS NULL ORDER BY id ASC LIMIT 100"
            ).fetchall()
    return [ChatMessageItem(**dict(r)) for r in rows]


@router.post("/assistant/chat", response_model=AssistantChatResponse)
def chat_with_assistant(payload: AssistantChatRequest) -> AssistantChatResponse:
    incident_ctx = None
    if payload.incident_id:
        detail = get_incident_by_id(payload.incident_id)
        if detail is None:
            raise HTTPException(status_code=404, detail="找不到綁定的安全事件")
        incident_ctx = {
            "target_type": detail.target_type,
            "target_label": detail.target_label,
            "rule_score": detail.rule_score,
            "final_score": detail.final_score,
            "risk_level": detail.risk_level,
            "prompt_injection": detail.prompt_injection,
            "ai_summary": detail.ai_summary,
            "threat_reasons": detail.threat_reasons,
            "action_steps": detail.action_steps,
            "status": detail.status,
            "evidence": [e.model_dump() for e in detail.evidence],
        }

    elif payload.page_context:
        ctx = payload.page_context
        incident_ctx = {
            "target_type": "url",
            "target_label": str(ctx.get("url") or ctx.get("host") or "目前網頁"),
            "host": str(ctx.get("host") or ""),
            "final_score": int(ctx.get("score") or 0),
            "risk_level": str(ctx.get("risk_level") or "safe"),
            "prompt_injection": False,
            "ai_summary": str(ctx.get("summary") or ""),
            "threat_reasons": list(ctx.get("reasons") or []),
            "action_steps": (
                ["切勿在此網站輸入密碼或信用卡資訊。", "若確認是誤判，可點擊「信任此網域」。"]
                if int(ctx.get("score") or 0) >= 40
                else ["目前未發現明顯釣魚特徵，可正常瀏覽。"]
            ),
            "status": "open",
        }
    reply, provider = answer_security_question(payload.message, incident_ctx)
    now = utc_now_iso()
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO chat_messages (incident_id, role, content, created_at) VALUES (?, 'user', ?, ?)",
            (payload.incident_id, payload.message, now),
        )
        conn.execute(
            "INSERT INTO chat_messages (incident_id, role, content, created_at) VALUES (?, 'assistant', ?, ?)",
            (payload.incident_id, reply, now),
        )
        conn.commit()

    return AssistantChatResponse(
        reply=reply,
        provider=provider,
        incident_id=payload.incident_id,
        created_at=now,
    )
