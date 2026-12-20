from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

from app.db import get_conn, log_audit, utc_now_iso
from app.schemas import (
    AuditLogEntry,
    EvidenceItem,
    IncidentDetailResponse,
    IncidentResponse,
    ExplanationVariants,
    ScanResultEvidence,
)
from app.services.brain import analyze_evidence, build_post_click_steps
from app.services.memory import (
    build_memory_summary,
    compute_feedback_discount,
    find_similar_incidents,
)
from app.services.policy import apply_policy_gate
from app.services.scanner.text_norm import redact_pii


def row_to_incident(row: Any, quarantine_item_id: str | None = None) -> IncidentResponse:
    evidence_raw = json.loads(row["evidence_json"])
    reasons_raw = json.loads(row["threat_reasons_json"] or "[]")
    semantic_raw = json.loads(row["semantic_evidence_json"] if "semantic_evidence_json" in row.keys() and row["semantic_evidence_json"] else "[]")
    steps_raw = json.loads(row["action_steps_json"] or "[]")
    post_click_raw = json.loads(row["post_click_steps_json"] if "post_click_steps_json" in row.keys() and row["post_click_steps_json"] else "[]")
    explanations_raw = json.loads(row["explanations_json"] if "explanations_json" in row.keys() and row["explanations_json"] else "{}")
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
        action_steps=steps_raw,
        post_click_steps=post_click_raw,
        suggested_action=row["suggested_action"],
        ai_provider=row["ai_provider"],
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
    )


def run_incident_pipeline(scan: ScanResultEvidence, *, source: str) -> IncidentResponse:
    """DETECT -> ANALYZE -> DECIDE -> RECORD (never auto-deletes files)."""
    memories = find_similar_incidents(scan.target_type, scan.sha256)
    memory_summary = build_memory_summary(memories)
    host_or_sender = str(scan.metadata.get("host") or scan.metadata.get("sender_domain") or scan.metadata.get("sender") or "")
    raw_discount = compute_feedback_discount(scan.target_type, scan.sha256, host_or_sender)

    analysis, provider, pii_redacted_count = analyze_evidence(scan, memory_summary)

    final_score, risk_level, injection_detected, suggested_action, applied_discount = apply_policy_gate(
        rule_score=scan.rule_score,
        rule_prompt_injection=scan.prompt_injection,
        target_type=scan.target_type,
        analysis=analysis,
        feedback_discount=raw_discount,
    )
    post_click = build_post_click_steps(scan.target_type, final_score)

    incident_id = str(uuid.uuid4())
    now = utc_now_iso()
    stored_metadata = dict(scan.metadata)
    stored_metadata["redacted_excerpt"] = redact_pii(scan.excerpt[:600])[0]

    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO incidents (
                id, source, target_type, target_label, target_path, sha256,
                rule_score, final_score, risk_level, prompt_injection,
                evidence_json, ai_summary, ai_impact, threat_reasons_json, semantic_evidence_json, metadata_json,
                action_steps_json, post_click_steps_json, explanations_json, suggested_action, ai_provider,
                ai_confidence, pii_redacted_count, feedback_adjustment,
                status, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?)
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
                json.dumps(stored_metadata, ensure_ascii=False),
                json.dumps(analysis.action_steps, ensure_ascii=False),
                json.dumps(post_click, ensure_ascii=False),
                json.dumps(analysis.explanations.model_dump(), ensure_ascii=False),
                suggested_action,
                provider,
                analysis.confidence,
                pii_redacted_count,
                applied_discount,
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
        row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()

    return row_to_incident(row)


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
