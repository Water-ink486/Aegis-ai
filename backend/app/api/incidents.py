from __future__ import annotations

import json
import hashlib
import os
import uuid
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse
from fastapi import APIRouter, File, Header, HTTPException, Query, Request, UploadFile
from fastapi.responses import JSONResponse, PlainTextResponse

from app import config as app_config
from app.db import get_conn, get_setting, log_audit, utc_now_iso, verify_audit_chain
from app.api.scan import _check_upload_rate, _cleanup_uploads
from app.schemas import (
    AssistantChatRequest,
    AssistantChatResponse,
    ChatMessageItem,
    IncidentActionRequest,
    IncidentDetailResponse,
    IncidentFeedbackRequest,
    IncidentResponse,
    RuleSuggestionResponse,
    RuleSuggestionReviewRequest,
    PeriodSummaryResponse,
    ScriptAnalysisRequest,
    ScriptAnalysisResponse,
    AnalyticsDay,
    AnalyticsPriorityItem,
    SecurityAnalyticsResponse,
)
from app.services.brain import answer_security_question, suggest_detection_rule, summarize_incident_period, explain_script, summarize_security_analytics
from app.services.incident_service import get_incident_by_id, list_incidents
from app.services.memory import find_similar_incidents
from app.services.quarantine import quarantine_file

router = APIRouter(prefix="/api", tags=["incidents"])


@router.post("/assistant/script-analysis", response_model=ScriptAnalysisResponse)
def analyze_script(payload: ScriptAnalysisRequest) -> ScriptAnalysisResponse:
    if not payload.cloud_consent:
        raise HTTPException(status_code=403, detail="請先明確同意將遮罩後的腳本文字送往雲端分析。")
    suffix = payload.filename.rsplit(".", 1)[-1].lower() if "." in payload.filename else ""
    if suffix not in {"ps1", "bat", "js", "vbs"}:
        raise HTTPException(status_code=415, detail="僅支援 .ps1、.bat、.js、.vbs 文字腳本。")
    analysis, provider, redacted = explain_script(
        payload.filename,
        payload.content,
        language=get_setting("ui_language", "zh"),
    )
    return ScriptAnalysisResponse(analysis=analysis, provider=provider, pii_redacted_count=redacted)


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


@router.post("/incidents/{incident_id}/relink-source", response_model=IncidentResponse)
async def relink_incident_source(
    incident_id: str,
    request: Request,
    file: UploadFile = File(...),
) -> IncidentResponse:
    incident = get_incident_by_id(incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="找不到指定的安全事件")
    if incident.target_type != "file" or incident.status not in ("open", "restored") or not incident.sha256:
        raise HTTPException(status_code=409, detail="此事件目前不允許重新連結來源檔案。")
    if incident.can_quarantine:
        raise HTTPException(status_code=409, detail="來源檔案仍可使用，無需重新上傳。")

    _check_upload_rate(request.client.host if request.client else "unknown")
    _cleanup_uploads()
    uploads_dir = app_config.UPLOADS_DIR
    uploads_dir.mkdir(parents=True, exist_ok=True)
    stored_bytes = sum(path.stat().st_size for path in uploads_dir.iterdir() if path.is_file())
    temp_path = uploads_dir / f"{uuid.uuid4().hex}.part"
    saved_path = uploads_dir / f"{uuid.uuid4().hex}_relinked{Path(file.filename or '').suffix.lower()}"
    digest = hashlib.sha256()
    total = 0
    linked = False
    try:
        with temp_path.open("wb") as output:
            while chunk := await file.read(1024 * 1024):
                total += len(chunk)
                if total > app_config.settings.MAX_UPLOAD_BYTES:
                    raise HTTPException(status_code=413, detail="檔案超過 25MB MVP 掃描上限")
                if stored_bytes + total > app_config.settings.MAX_UPLOAD_STORAGE_BYTES:
                    raise HTTPException(status_code=413, detail="檔案超過上傳儲存空間上限")
                digest.update(chunk)
                output.write(chunk)
        if digest.hexdigest() != incident.sha256:
            raise HTTPException(status_code=409, detail="重新上傳的檔案與原始 SHA-256 不符。")
        os.replace(temp_path, saved_path)
        now = utc_now_iso()
        with get_conn() as conn:
            conn.execute(
                "UPDATE incidents SET target_path = ?, updated_at = ? WHERE id = ?",
                (str(saved_path.resolve()), now, incident_id),
            )
            log_audit(
                conn,
                actor="user",
                action="relink_source",
                incident_id=incident_id,
                detail={"sha256": incident.sha256},
            )
            conn.commit()
        linked = True
        updated = get_incident_by_id(incident_id)
        if updated is None:
            raise HTTPException(status_code=404, detail="找不到指定的安全事件")
        return updated
    finally:
        temp_path.unlink(missing_ok=True)
        if not linked:
            saved_path.unlink(missing_ok=True)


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


@router.get("/reports/summary", response_model=PeriodSummaryResponse)
def summarize_report(
    request: Request,
    period: str = Query(default="week", pattern="^(day|week)$"),
) -> PeriodSummaryResponse:
    now = datetime.now(timezone.utc)
    days = 1 if period == "day" else 7
    start = now.replace(hour=0, minute=0, second=0, microsecond=0) if period == "day" else now - timedelta(days=days)
    previous_start = start - timedelta(days=days)
    all_items = list_incidents(limit=200)
    items = []
    previous_items = []
    for item in all_items:
        try:
            created = datetime.fromisoformat(item.created_at.replace("Z", "+00:00"))
            if created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)
            if created >= start:
                items.append(item)
            elif previous_start <= created < start:
                previous_items.append(item)
        except ValueError:
            continue
    counts = {level: sum(1 for item in items if item.risk_level == level) for level in ("safe", "low", "medium", "high", "critical")}
    type_counts = {kind: sum(1 for item in items if item.target_type == kind) for kind in ("file", "url", "email")}
    open_items = [item for item in items if item.status == "open" and item.final_score >= 20]
    open_items.sort(key=lambda item: (item.final_score, item.created_at), reverse=True)
    high_risk_open = sum(1 for item in open_items if item.final_score >= 65)
    previous_total = len(previous_items)
    change_percent = round((len(items) - previous_total) * 100 / previous_total, 1) if previous_total else None
    priority_items = [{
        "id": item.id, "target_label": item.target_label, "target_type": item.target_type,
        "risk_level": item.risk_level, "score": item.final_score,
        "reason": item.threat_reasons[0] if item.threat_reasons else "風險分數較高",
        "created_at": item.created_at,
    } for item in open_items[:5]]
    metrics = {
        "total": len(items), "risk_counts": counts, "type_counts": type_counts,
        "open_events": len(open_items), "high_risk_open": high_risk_open,
        "previous_total": previous_total, "change_percent": change_percent,
    }
    language = "en" if request.headers.get("x-aegis-language", "").lower().startswith("en") else "zh"
    summary, provider = summarize_incident_period(
        "今日" if period == "day" else "過去 7 天", counts, [], metrics=metrics, language=language
    )
    return PeriodSummaryResponse(
        period=period, total=len(items), risk_counts=counts, summary=summary, provider=provider,
        start_date=start.date().isoformat(), end_date=now.date().isoformat(), type_counts=type_counts,
        open_events=len(open_items), high_risk_open=high_risk_open, previous_total=previous_total,
        change_percent=change_percent, priority_items=priority_items,
    )


@router.get("/reports/triage")
def triage_report() -> dict:
    open_items = [x for x in list_incidents(status="open", limit=200) if x.final_score >= 20]
    open_items.sort(key=lambda x: (x.final_score, x.created_at), reverse=True)
    return {"priorities": [{"id": x.id, "target": x.target_label, "score": x.final_score,
        "reason": (x.threat_reasons[0] if x.threat_reasons else "風險分數較高")}
        for x in open_items[:3]], "todo": ["先處理高風險事件", "不要點擊可疑連結或執行附件", "透過官方管道查證來源"]}


@router.get("/reports/analytics", response_model=SecurityAnalyticsResponse)
def security_analytics(request: Request) -> SecurityAnalyticsResponse:
    """Aggregate recent incidents into a trend view and a human-review priority queue."""
    now = datetime.now(timezone.utc)
    today = now.date()
    window_days = 14
    start = now - timedelta(days=window_days - 1)
    recent: list = []
    for item in list_incidents(limit=200):
        try:
            created = datetime.fromisoformat(item.created_at.replace("Z", "+00:00"))
            if created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)
            if created >= start:
                recent.append(item)
        except (TypeError, ValueError):
            continue

    risk_counts = {level: sum(1 for item in recent if item.risk_level == level)
                   for level in ("safe", "low", "medium", "high", "critical")}
    type_counts = {kind: sum(1 for item in recent if item.target_type == kind)
                   for kind in ("file", "url", "email")}
    daily_by_date: dict[str, dict[str, int]] = {}
    for offset in range(window_days - 1, -1, -1):
        day = (today - timedelta(days=offset)).isoformat()
        daily_by_date[day] = {"total": 0, "high_risk": 0}
    for item in recent:
        try:
            day = datetime.fromisoformat(item.created_at.replace("Z", "+00:00")).date().isoformat()
        except (TypeError, ValueError):
            continue
        if day in daily_by_date:
            daily_by_date[day]["total"] += 1
            if item.final_score >= 65:
                daily_by_date[day]["high_risk"] += 1

    open_items = [item for item in list_incidents(status="open", limit=200) if item.final_score >= 20]
    open_items.sort(key=lambda item: (item.final_score, item.created_at), reverse=True)
    high_risk_open = sum(1 for item in open_items if item.final_score >= 65)
    priority_items = [AnalyticsPriorityItem(
        id=item.id, target_label=item.target_label, target_type=item.target_type,
        risk_level=item.risk_level, score=item.final_score,
        reason=(item.threat_reasons[0] if item.threat_reasons else "風險分數較高"),
        created_at=item.created_at,
    ) for item in open_items[:5]]
    metrics = {
        "total_events": len(recent), "open_events": len(open_items),
        "high_risk_open": high_risk_open, "risk_counts": risk_counts,
        "type_counts": type_counts,
        "daily": [{"date": day, **counts} for day, counts in daily_by_date.items()],
    }
    insight, provider = summarize_security_analytics(
        metrics, language="en" if request.headers.get("x-aegis-language", "").lower().startswith("en") else "zh"
    )
    return SecurityAnalyticsResponse(
        window_days=window_days, total_events=len(recent), open_events=len(open_items),
        high_risk_open=high_risk_open, risk_counts=risk_counts, type_counts=type_counts,
        daily=[AnalyticsDay(**row) for row in metrics["daily"]],
        priority_items=priority_items, ai_insight=insight, provider=provider,
    )


@router.get("/reports/trust-suggestions")
def trust_suggestions() -> list[dict]:
    candidates: dict[str, int] = {}
    for item in list_incidents(limit=200):
        if item.user_feedback != "false_positive":
            continue
        host = urlparse(item.target_label if "://" in item.target_label else "https://" + item.target_label).hostname
        if host and "." in host:
            candidates[host.lower()] = candidates.get(host.lower(), 0) + 1
    return [{"domain": host, "false_positive_count": count}
            for host, count in sorted(candidates.items(), key=lambda pair: pair[1], reverse=True) if count >= 2][:10]


@router.post("/assistant/read-only-query")
def read_only_event_query(payload: AssistantChatRequest) -> dict:
    question = payload.message.lower()
    items = list_incidents(limit=200)
    if any(word in question for word in ("寄件人", "sender", "幾封", "how many emails")):
        match = re.search(r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}", payload.message, re.I)
        if not match:
            return {"answer": "請提供寄件者信箱，我只會比對本機事件紀錄。"}
        email = match.group(0).lower()
        with get_conn() as conn:
            rows = conn.execute("SELECT metadata_json FROM incidents WHERE target_type='email'").fetchall()
        count = sum(1 for row in rows if email in (json.loads(row["metadata_json"] or "{}").get("sender", "").lower()))
        return {"answer": f"本機紀錄中找到此寄件者的 {count} 筆郵件事件。"}
    if any(word in question for word in ("這週", "本週", "this week")) and any(word in question for word in ("網站", "網址", "site", "website")):
        cutoff = datetime.now(timezone.utc) - timedelta(days=7)
        hosts = []
        for item in items:
            try:
                created = datetime.fromisoformat(item.created_at.replace("Z", "+00:00"))
                if item.target_type == "url" and created >= cutoff and item.final_score >= 40:
                    hosts.append(item.target_label)
            except ValueError:
                continue
        return {"answer": "本週警示網站：" + ("、".join(hosts[:20]) if hosts else "沒有符合的事件紀錄")}
    return {"answer": "目前只支援查詢本週遭警示的網站，以及指定寄件者的事件數。"}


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


@router.get("/rule-suggestions", response_model=list[RuleSuggestionResponse])
def list_rule_suggestions(status: str = Query(default="pending", pattern="^(pending|approved|rejected|all)$")):
    with get_conn() as conn:
        if status == "all":
            rows = conn.execute("SELECT * FROM rule_suggestions ORDER BY created_at DESC LIMIT 100").fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM rule_suggestions WHERE status = ? ORDER BY created_at DESC LIMIT 100", (status,)
            ).fetchall()
    return [
        RuleSuggestionResponse(
            id=row["id"], incident_id=row["incident_id"], category=row["category"],
            pattern=row["pattern"], rationale=row["rationale"],
            examples=json.loads(row["examples_json"] or "[]"),
            counterexamples=json.loads(row["counterexamples_json"] or "[]"),
            status=row["status"], created_at=row["created_at"],
        ) for row in rows
    ]


@router.post("/rule-suggestions/{suggestion_id}/review", response_model=RuleSuggestionResponse)
def review_rule_suggestion(suggestion_id: str, payload: RuleSuggestionReviewRequest) -> RuleSuggestionResponse:
    now = utc_now_iso()
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM rule_suggestions WHERE id = ?", (suggestion_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="找不到規則建議")
        if row["status"] != "pending":
            raise HTTPException(status_code=409, detail="這條建議已經審核")
        if payload.status == "approved":
            from app.services.custom_rules import validate_rule
            passed, reason = validate_rule(row["category"], row["pattern"])
            if not passed:
                raise HTTPException(status_code=422, detail=f"規則未啟用：{reason}")
            conn.execute(
                "INSERT INTO custom_rules (id, suggestion_id, category, pattern, created_at) VALUES (?, ?, ?, ?, ?)",
                (str(uuid.uuid4()), suggestion_id, row["category"], row["pattern"], now),
            )
        conn.execute("UPDATE rule_suggestions SET status = ?, reviewed_at = ? WHERE id = ?", (payload.status, now, suggestion_id))
        log_audit(conn, actor="user", action="rule_suggestion_review", incident_id=row["incident_id"], detail={"status": payload.status, "validation": "passed" if payload.status == "approved" else "not_run"})
        conn.commit()
    return RuleSuggestionResponse(
        id=row["id"], incident_id=row["incident_id"], category=row["category"], pattern=row["pattern"],
        rationale=row["rationale"], examples=json.loads(row["examples_json"] or "[]"),
        counterexamples=json.loads(row["counterexamples_json"] or "[]"), status=payload.status, created_at=row["created_at"],
    )


@router.post("/incidents/{incident_id}/feedback", response_model=IncidentDetailResponse)
def submit_incident_feedback(
    incident_id: str,
    payload: IncidentFeedbackRequest,
    x_admin_token: str | None = Header(default=None),
) -> IncidentDetailResponse:
    if app_config.settings.IS_PUBLIC_DEMO and (
        not app_config.settings.ADMIN_TOKEN or x_admin_token != app_config.settings.ADMIN_TOKEN
    ):
        raise HTTPException(
            status_code=403,
            detail="公開展示模式已保護回饋與規則學習功能（僅本機模式或帶管理金鑰可用）。",
        )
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
    if payload.feedback == "missed_threat":
        with get_conn() as conn:
            metadata_row = conn.execute(
                "SELECT metadata_json FROM incidents WHERE id = ?", (incident_id,)
            ).fetchone()
            existing_suggestion = conn.execute(
                "SELECT * FROM rule_suggestions WHERE incident_id = ? AND status = 'pending' ORDER BY created_at DESC LIMIT 1",
                (incident_id,),
            ).fetchone()
        try:
            feedback_metadata = json.loads(metadata_row["metadata_json"] or "{}") if metadata_row else {}
        except json.JSONDecodeError:
            feedback_metadata = {}
        suggestion = None
        provider = ""
        if existing_suggestion:
            updated.rule_suggestion = RuleSuggestionResponse(
                id=existing_suggestion["id"], incident_id=incident_id,
                category=existing_suggestion["category"], pattern=existing_suggestion["pattern"],
                rationale=existing_suggestion["rationale"],
                examples=json.loads(existing_suggestion["examples_json"] or "[]"),
                counterexamples=json.loads(existing_suggestion["counterexamples_json"] or "[]"),
                status=existing_suggestion["status"], created_at=existing_suggestion["created_at"],
            )
        else:
            suggestion, provider = suggest_detection_rule(
                target_type=detail.target_type,
                target_label=detail.target_label,
                evidence=[item.model_dump() for item in detail.evidence],
                existing_summary=detail.ai_summary,
                excerpt=str(feedback_metadata.get("redacted_excerpt") or ""),
                language=get_setting("ui_language", "zh"),
            )
        if suggestion is not None:
            suggestion_id = str(uuid.uuid4())
            with get_conn() as conn:
                conn.execute(
                    """INSERT INTO rule_suggestions
                       (id, incident_id, category, pattern, rationale, examples_json,
                        counterexamples_json, status, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)""",
                    (
                        suggestion_id, incident_id, suggestion.category, suggestion.pattern,
                        suggestion.rationale, json.dumps(suggestion.examples, ensure_ascii=False),
                        json.dumps(suggestion.counterexamples, ensure_ascii=False), now,
                    ),
                )
                log_audit(
                    conn, actor="ai", action="rule_suggestion", incident_id=incident_id,
                    detail={"provider": provider, "status": "pending"},
                )
                conn.commit()
            updated.rule_suggestion = RuleSuggestionResponse(
                id=suggestion_id, incident_id=incident_id, **suggestion.model_dump(), created_at=now
            )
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
            "post_click_steps": detail.post_click_steps,
        }
        with get_conn() as conn:
            metadata_row = conn.execute("SELECT metadata_json FROM incidents WHERE id = ?", (payload.incident_id,)).fetchone()
        try:
            current_metadata = json.loads(metadata_row["metadata_json"] or "{}") if metadata_row else {}
        except json.JSONDecodeError:
            current_metadata = {}
        sender_key = str(current_metadata.get("sender") or "").strip().lower()
        if sender_key:
            with get_conn() as conn:
                historical = conn.execute(
                    "SELECT target_label, final_score, risk_level, metadata_json FROM incidents WHERE target_type = 'email' AND id != ? ORDER BY created_at DESC LIMIT 100",
                    (payload.incident_id,),
                ).fetchall()
            related = []
            for row in historical:
                try:
                    old_metadata = json.loads(row["metadata_json"] or "{}")
                except json.JSONDecodeError:
                    continue
                if str(old_metadata.get("sender") or "").strip().lower() == sender_key:
                    related.append(f"{row['target_label']}（{row['risk_level']}，{row['final_score']}/100）")
            incident_ctx["related_events"] = related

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
            "page_structure": {key: ctx.get(key) for key in (
                "password_fields", "form_destinations", "countdown_present", "pressure_language"
            )},
        }
    with get_conn() as conn:
        if payload.incident_id:
            history_rows = conn.execute(
                "SELECT role, content FROM chat_messages WHERE incident_id = ? ORDER BY id DESC LIMIT 8",
                (payload.incident_id,),
            ).fetchall()
        else:
            history_rows = conn.execute(
                "SELECT role, content FROM chat_messages WHERE incident_id IS NULL ORDER BY id DESC LIMIT 8"
            ).fetchall()
    history = [{"role": row["role"], "content": row["content"]} for row in reversed(history_rows)]
    reply, provider = answer_security_question(payload.message, incident_ctx, history, allow_remote=payload.cloud_consent)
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
