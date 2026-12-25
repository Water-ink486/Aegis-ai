from __future__ import annotations

import json
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from app.db import get_conn, get_setting, log_audit, set_setting, utc_now_iso
from app.schemas import (
    AuditLogEntry,
    EvidenceItem,
    IncidentDetailResponse,
    IncidentResponse,
    ExplanationVariants,
    ScanResultEvidence,
)
from app.services.brain import analyze_evidence, build_post_click_steps, summarize_script_behavior
from app.services.memory import (
    build_memory_summary,
    compute_feedback_discount,
    find_similar_incidents,
)
from app.services.notifier import notify_threat
from app.services.policy import apply_policy_gate
from app.services.quarantine import quarantine_file
from app.services.scanner.text_norm import redact_pii

_auto_q_lock = threading.Lock()
_incident_write_lock = threading.Lock()
_auto_q_timestamps: list[float] = []
AUTO_Q_WINDOW_SECONDS = 600.0
AUTO_Q_BURST_LIMIT = 5
LOW_CONFIDENCE_FILE_RULES = {
    "SCRIPT_ENCODED_PS",
    "SCRIPT_DOWNLOAD_EXEC",
    "SCRIPT_PERSISTENCE",
    "SCRIPT_EXEC_HIDDEN",
    "CREDENTIAL_HARVEST",
    "TEXT_STEALTH_OBFUSCATION",
}
ACTIVE_SCRIPT_EXTENSIONS = {".bat", ".cmd", ".ps1", ".vbe", ".vbs", ".wsf", ".wsh"}


def has_high_confidence_evidence(scan: ScanResultEvidence) -> bool:
    if scan.target_type == "email" and scan.rule_score >= 65:
        return True
    extension = str(scan.metadata.get("extension") or Path(scan.target_label).suffix).lower()
    for item in scan.evidence:
        if item.rule_id in LOW_CONFIDENCE_FILE_RULES:
            if (
                item.rule_id in {"SCRIPT_ENCODED_PS", "SCRIPT_DOWNLOAD_EXEC", "SCRIPT_PERSISTENCE", "SCRIPT_EXEC_HIDDEN"}
                and extension in ACTIVE_SCRIPT_EXTENSIONS
                and item.weight >= 30
            ):
                return True
            continue
        if item.severity in ("high", "critical") and item.weight >= 30:
            return True
    return False


def _is_inside_watched_folders(file_path: str | None) -> bool:
    if not file_path:
        return False
    target = Path(file_path).resolve()
    folders = get_setting("watch_folders", None) or []
    if not folders:
        single = get_setting("watch_dir", None)
        folders = [single] if single else []
    for folder in folders:
        try:
            root = Path(folder).resolve()
            if root in target.parents or root == target.parent:
                return True
        except Exception:
            continue
    return False


def _can_auto_quarantine_now() -> bool:
    now = time.monotonic()
    with _auto_q_lock:
        _auto_q_timestamps[:] = [t for t in _auto_q_timestamps if (now - t) < AUTO_Q_WINDOW_SECONDS]
        if len(_auto_q_timestamps) >= AUTO_Q_BURST_LIMIT:
            return False
        _auto_q_timestamps.append(now)
        return True


def row_to_incident(row: Any, quarantine_item_id: str | None = None) -> IncidentResponse:
    evidence_raw = json.loads(row["evidence_json"])
    reasons_raw = json.loads(row["threat_reasons_json"] or "[]")
    semantic_raw = json.loads(row["semantic_evidence_json"] if "semantic_evidence_json" in row.keys() and row["semantic_evidence_json"] else "[]")
    assessments_raw = json.loads(row["evidence_assessments_json"] if "evidence_assessments_json" in row.keys() and row["evidence_assessments_json"] else "[]")
    steps_raw = json.loads(row["action_steps_json"] or "[]")
    post_click_raw = json.loads(row["post_click_steps_json"] if "post_click_steps_json" in row.keys() and row["post_click_steps_json"] else "[]")
    explanations_raw = json.loads(row["explanations_json"] if "explanations_json" in row.keys() and row["explanations_json"] else "{}")
    metadata_raw = json.loads(row["metadata_json"] or "{}")
    pii_cnt = int(row["pii_redacted_count"]) if "pii_redacted_count" in row.keys() and row["pii_redacted_count"] is not None else 0
    fb_adj = int(row["feedback_adjustment"]) if "feedback_adjustment" in row.keys() and row["feedback_adjustment"] is not None else 0
    file_action_eligible = (
        row["target_type"] == "file"
        and bool(row["target_path"])
        and row["status"] in ("open", "restored")
    )
    can_quarantine = bool(file_action_eligible and Path(row["target_path"]).is_file())
    return IncidentResponse(
        id=row["id"],
        source=row["source"],
        target_type=row["target_type"],
        target_label=row["target_label"],
        target_path=row["target_path"],
        sha256=row["sha256"],
        rule_score=int(row["rule_score"]),
        final_score=int(row["final_score"]),
        risk_level=row["risk_level"],
        prompt_injection=bool(row["prompt_injection"]),
        evidence=[EvidenceItem(**item) for item in evidence_raw],
        ai_summary=row["ai_summary"] or "",
        ai_impact=row["ai_impact"] or "",
        threat_reasons=reasons_raw,
        semantic_evidence=semantic_raw,
        evidence_assessments=assessments_raw,
        action_steps=steps_raw,
        post_click_steps=post_click_raw,
        suggested_action=row["suggested_action"],
        ai_provider=row["ai_provider"],
        analysis_language=metadata_raw.get("analysis_language", "zh"),
        ai_confidence=float(row["ai_confidence"]),
        pii_redacted_count=pii_cnt,
        feedback_adjustment=fb_adj,
        status=row["status"],
        user_feedback=row["user_feedback"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        quarantine_item_id=quarantine_item_id,
        can_quarantine=can_quarantine,
        quarantine_unavailable=bool(file_action_eligible and not can_quarantine),
        explanations=ExplanationVariants(**explanations_raw) if explanations_raw else ExplanationVariants(),
        script_summary=row["script_summary"] if "script_summary" in row.keys() and row["script_summary"] else "",
        source_url=row["source_url"] if "source_url" in row.keys() and row["source_url"] else "",
        auto_quarantined=bool(row["auto_quarantined"]) if "auto_quarantined" in row.keys() else False,
        undo_expires_at=row["undo_expires_at"] if "undo_expires_at" in row.keys() and row["undo_expires_at"] else "",
    )


def _find_open_automatic_file_incident(
    scan: ScanResultEvidence,
    source: str,
    conn: Any | None = None,
) -> IncidentResponse | None:
    if source not in {"watchdog", "quick_scan"} or scan.target_type != "file" or not scan.target_path or not scan.sha256:
        return None
    if conn is None:
        with get_conn() as connection:
            return _find_open_automatic_file_incident(scan, source, connection)
    row = conn.execute(
        """
        SELECT * FROM incidents
        WHERE target_type = 'file' AND target_path = ? AND sha256 = ?
          AND status = 'open' AND source IN ('watchdog', 'quick_scan')
        ORDER BY created_at DESC LIMIT 1
        """,
        (scan.target_path, scan.sha256),
    ).fetchone()
    if row is None:
        return None
    q_row = conn.execute(
        "SELECT id FROM quarantine_items WHERE incident_id = ? AND status = 'quarantined' ORDER BY quarantined_at DESC LIMIT 1",
        (row["id"],),
    ).fetchone()
    return row_to_incident(row, quarantine_item_id=q_row["id"] if q_row else None)


def run_incident_pipeline(
    scan: ScanResultEvidence,
    *,
    source: str,
    source_url: str = "",
    language: str | None = None,
) -> IncidentResponse:
    """DETECT -> ANALYZE -> DECIDE -> RESPOND (3-level policy; AI never executes directly)."""
    if language is None:
        language = get_setting("ui_language", "zh")
    language = "en" if language == "en" else "zh"
    existing = _find_open_automatic_file_incident(scan, source)
    if existing:
        return existing
    memories = find_similar_incidents(scan.target_type, scan.sha256)
    memory_summary = build_memory_summary(memories)
    host_or_sender = str(scan.metadata.get("host") or scan.metadata.get("sender_domain") or scan.metadata.get("sender") or "")
    raw_discount = compute_feedback_discount(scan.target_type, scan.sha256, host_or_sender)

    analysis, provider, pii_redacted_count = analyze_evidence(scan, memory_summary, language=language)

    final_score, risk_level, injection_detected, suggested_action, applied_discount = apply_policy_gate(
        rule_score=scan.rule_score,
        rule_prompt_injection=scan.prompt_injection,
        corroborated_high_confidence=has_high_confidence_evidence(scan),
        target_type=scan.target_type,
        analysis=analysis,
        feedback_discount=raw_discount,
    )
    post_click = build_post_click_steps(scan.target_type, final_score, language=language)
    script_summary = summarize_script_behavior(scan.target_label, scan.excerpt, language=language) if scan.target_type == "file" else ""

    incident_id = str(uuid.uuid4())
    now = utc_now_iso()
    stored_metadata = dict(scan.metadata)
    stored_metadata["redacted_excerpt"] = redact_pii(scan.excerpt[:600])[0]
    stored_metadata["analysis_language"] = language
    if source_url:
        stored_metadata["source_url"] = source_url

    with _incident_write_lock:
        with get_conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            existing = _find_open_automatic_file_incident(scan, source, conn)
            if existing:
                conn.rollback()
                return existing
            conn.execute(
                """
                INSERT INTO incidents (
                    id, source, target_type, target_label, target_path, sha256,
                    rule_score, final_score, risk_level, prompt_injection,
                    evidence_json, ai_summary, ai_impact, threat_reasons_json, semantic_evidence_json, evidence_assessments_json, metadata_json,
                    action_steps_json, post_click_steps_json, explanations_json, suggested_action, ai_provider,
                    ai_confidence, pii_redacted_count, feedback_adjustment, script_summary, source_url,
                    status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?)
                """,
                (
                    incident_id,
                    source,
                    scan.target_type,
                    scan.target_label,
                    scan.target_path,
                    scan.sha256,
                    scan.rule_score,
                    final_score,
                    risk_level,
                    1 if injection_detected else 0,
                    json.dumps([e.model_dump() for e in scan.evidence], ensure_ascii=False),
                    analysis.plain_summary,
                    analysis.potential_impact,
                    json.dumps(list(dict.fromkeys(analysis.threat_reasons + analysis.semantic_evidence)), ensure_ascii=False),
                    json.dumps(analysis.semantic_evidence, ensure_ascii=False),
                    json.dumps([item.model_dump() for item in analysis.evidence_assessments], ensure_ascii=False),
                    json.dumps(stored_metadata, ensure_ascii=False),
                    json.dumps(analysis.action_steps, ensure_ascii=False),
                    json.dumps(post_click, ensure_ascii=False),
                    json.dumps(analysis.explanations.model_dump(), ensure_ascii=False),
                    suggested_action,
                    provider,
                    analysis.confidence,
                    pii_redacted_count,
                    applied_discount,
                    script_summary,
                    source_url,
                    now,
                    now,
                ),
            )
            log_audit(
                conn,
                actor="system",
                action="scan",
                incident_id=incident_id,
                detail={
                    "source": source,
                    "target_type": scan.target_type,
                    "target_label": scan.target_label,
                    "rule_score": scan.rule_score,
                    "prompt_injection": injection_detected,
                },
            )
            log_audit(
                conn,
                actor="ai",
                action="analyze",
                incident_id=incident_id,
                detail={
                    "provider": provider,
                    "final_score": final_score,
                    "risk_level": risk_level,
                    "suggested_action": suggested_action,
                },
            )
            conn.commit()

    # 3-level Response Policy: observe | notify (default) | auto
    response_mode = str(get_setting("response_mode", "notify"))
    if (
        response_mode == "auto"
        and risk_level == "critical"
        and scan.rule_score >= 85
        and scan.target_type == "file"
        and scan.target_path
        and _is_inside_watched_folders(scan.target_path)
    ):
        if _can_auto_quarantine_now():
            try:
                quarantine_file(incident_id, scan.target_path, actor="policy_auto")
                undo_until = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()
                with get_conn() as conn:
                    conn.execute(
                        "UPDATE incidents SET auto_quarantined = 1, undo_expires_at = ?, updated_at = ? WHERE id = ?",
                        (undo_until, utc_now_iso(), incident_id),
                    )
                    conn.commit()
                notify_threat(
                    "AEGIS AI 已自動隔離嚴重威脅（10 分鐘內可復原）",
                    f"{scan.target_label}（規則分數 {scan.rule_score}/100）已移入可逆隔離區。",
                    risk_level="critical",
                    dedupe_key=scan.sha256 or scan.target_label,
                )
            except Exception:
                pass
        else:
            # Burst circuit breaker: revert auto mode to notify so mass quarantine cannot happen
            set_setting("response_mode", "notify")
            notify_threat(
                "AEGIS AI 已暫停自動隔離",
                "短時間內偵測到大量隔離事件，已自動切回「提醒確認模式」以保護您的檔案。",
                risk_level="critical",
                dedupe_key="auto_quarantine_burst_pause",
            )
    elif response_mode in ("notify", "auto") and risk_level in ("medium", "high", "critical"):
        notify_threat(
            f"AEGIS AI 偵測到 {risk_level.upper()} 風險",
            f"{scan.target_label}（風險 {final_score}/100）",
            risk_level=risk_level,
            dedupe_key=host_or_sender or scan.sha256 or scan.target_label,
        )

    with get_conn() as conn:
        row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        q_row = conn.execute(
            "SELECT id FROM quarantine_items WHERE incident_id = ? AND status = 'quarantined' ORDER BY quarantined_at DESC LIMIT 1",
            (incident_id,),
        ).fetchone()
    return row_to_incident(row, quarantine_item_id=q_row["id"] if q_row else None)


def get_incident_by_id(incident_id: str) -> IncidentDetailResponse | None:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if row is None:
            return None
        q_row = conn.execute(
            "SELECT id FROM quarantine_items WHERE incident_id = ? AND status = 'quarantined' ORDER BY quarantined_at DESC LIMIT 1",
            (incident_id,),
        ).fetchone()
        audits = conn.execute(
            "SELECT * FROM audit_logs WHERE incident_id = ? ORDER BY id DESC",
            (incident_id,),
        ).fetchall()

    base = row_to_incident(row, quarantine_item_id=q_row["id"] if q_row else None)
    audit_entries = [
        AuditLogEntry(
            id=a["id"],
            incident_id=a["incident_id"],
            actor=a["actor"],
            action=a["action"],
            detail=json.loads(a["detail_json"] or "{}"),
            prev_hash=a["prev_hash"] if "prev_hash" in a.keys() else "",
            entry_hash=a["entry_hash"] if "entry_hash" in a.keys() else "",
            created_at=a["created_at"],
        )
        for a in audits
    ]
    return IncidentDetailResponse(**base.model_dump(), audit_logs=audit_entries)


def list_incidents(
    *,
    risk_level: str | None = None,
    status: str | None = None,
    source: str | None = None,
    limit: int = 50,
) -> list[IncidentResponse]:
    clauses: list[str] = []
    params: list[Any] = []
    if risk_level:
        clauses.append("risk_level = ?")
        params.append(risk_level)
    if status:
        clauses.append("status = ?")
        params.append(status)
    if source:
        clauses.append("source = ?")
        params.append(source)
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(max(1, min(200, limit)))

    with get_conn() as conn:
        rows = conn.execute(
            f"SELECT * FROM incidents {where_sql} ORDER BY created_at DESC LIMIT ?",
            params,
        ).fetchall()
        q_map = {
            r["incident_id"]: r["id"]
            for r in conn.execute(
                "SELECT id, incident_id FROM quarantine_items WHERE status = 'quarantined'"
            ).fetchall()
        }
    return [row_to_incident(r, quarantine_item_id=q_map.get(r["id"])) for r in rows]
