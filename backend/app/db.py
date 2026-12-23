from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Generator

from app.config import DB_PATH

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS incidents (
    id               TEXT PRIMARY KEY,
    source           TEXT NOT NULL,
    target_type      TEXT NOT NULL,
    target_label     TEXT NOT NULL,
    target_path      TEXT,
    sha256           TEXT,
    rule_score       INTEGER NOT NULL,
    final_score      INTEGER NOT NULL,
    risk_level       TEXT NOT NULL,
    prompt_injection INTEGER NOT NULL DEFAULT 0,
    evidence_json    TEXT NOT NULL,
    ai_summary       TEXT,
    ai_impact        TEXT,
    threat_reasons_json TEXT NOT NULL DEFAULT '[]',
    semantic_evidence_json TEXT NOT NULL DEFAULT '[]',
    evidence_assessments_json TEXT NOT NULL DEFAULT '[]',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    action_steps_json   TEXT NOT NULL DEFAULT '[]',
    post_click_steps_json TEXT NOT NULL DEFAULT '[]',
    explanations_json TEXT NOT NULL DEFAULT '{}',
    suggested_action TEXT NOT NULL,
    ai_provider      TEXT NOT NULL,
    ai_confidence    REAL NOT NULL DEFAULT 0.75,
    pii_redacted_count INTEGER NOT NULL DEFAULT 0,
    feedback_adjustment INTEGER NOT NULL DEFAULT 0,
    status           TEXT NOT NULL DEFAULT 'open',
    user_feedback    TEXT,
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS quarantine_items (
    id              TEXT PRIMARY KEY,
    incident_id     TEXT NOT NULL REFERENCES incidents(id),
    original_path   TEXT NOT NULL,
    vault_path      TEXT NOT NULL,
    sha256          TEXT NOT NULL,
    file_size       INTEGER NOT NULL,
    status          TEXT NOT NULL DEFAULT 'quarantined',
    quarantined_at  TEXT NOT NULL,
    restored_at     TEXT
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id     TEXT,
    actor           TEXT NOT NULL,
    action          TEXT NOT NULL,
    detail_json     TEXT,
    prev_hash       TEXT NOT NULL DEFAULT '',
    entry_hash      TEXT NOT NULL DEFAULT '',
    created_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rule_suggestions (
    id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    category TEXT NOT NULL,
    pattern TEXT NOT NULL,
    rationale TEXT NOT NULL,
    examples_json TEXT NOT NULL DEFAULT '[]',
    counterexamples_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL,
    reviewed_at TEXT
);

CREATE TABLE IF NOT EXISTS custom_rules (
    id TEXT PRIMARY KEY,
    suggestion_id TEXT NOT NULL UNIQUE REFERENCES rule_suggestions(id),
    category TEXT NOT NULL,
    pattern TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS chat_messages (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id     TEXT,
    role            TEXT NOT NULL,
    content         TEXT NOT NULL,
    created_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS posture_snapshots (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    health_score    INTEGER NOT NULL,
    checks_json     TEXT NOT NULL,
    created_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pending_suggestions (
    id              TEXT PRIMARY KEY,
    suggestion_type TEXT NOT NULL,
    target_value    TEXT NOT NULL,
    reason          TEXT NOT NULL,
    evidence_count  INTEGER NOT NULL DEFAULT 1,
    status          TEXT NOT NULL DEFAULT 'pending',
    created_at      TEXT NOT NULL,
    resolved_at     TEXT
);

CREATE TABLE IF NOT EXISTS settings (
    key             TEXT PRIMARY KEY,
    value_json      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_incidents_created_at ON incidents(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_risk_level ON incidents(risk_level);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);
CREATE INDEX IF NOT EXISTS idx_audit_incident ON audit_logs(incident_id);
CREATE INDEX IF NOT EXISTS idx_chat_incident ON chat_messages(incident_id);
"""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _ensure_column(conn: sqlite3.Connection, table: str, col: str, ddl: str) -> None:
    cols = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    if col not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")


def init_db() -> None:
    with get_conn() as conn:
        conn.executescript(SCHEMA_SQL)
        # Safe migrations for existing local DB files
        _ensure_column(conn, "incidents", "post_click_steps_json", "TEXT NOT NULL DEFAULT '[]'")
        _ensure_column(conn, "incidents", "explanations_json", "TEXT NOT NULL DEFAULT '{}'")
        _ensure_column(conn, "incidents", "semantic_evidence_json", "TEXT NOT NULL DEFAULT '[]'")
        _ensure_column(conn, "incidents", "evidence_assessments_json", "TEXT NOT NULL DEFAULT '[]'")
        _ensure_column(conn, "incidents", "metadata_json", "TEXT NOT NULL DEFAULT '{}'")
        _ensure_column(conn, "incidents", "script_summary", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "incidents", "source_url", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "incidents", "auto_quarantined", "INTEGER NOT NULL DEFAULT 0")
        _ensure_column(conn, "incidents", "undo_expires_at", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "incidents", "pii_redacted_count", "INTEGER NOT NULL DEFAULT 0")
        _ensure_column(conn, "incidents", "feedback_adjustment", "INTEGER NOT NULL DEFAULT 0")
        _ensure_column(conn, "audit_logs", "prev_hash", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "audit_logs", "entry_hash", "TEXT NOT NULL DEFAULT ''")
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.commit()


@contextmanager
def get_conn() -> Generator[sqlite3.Connection, None, None]:
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON;")
    try:
        yield conn
    finally:
        conn.close()


def _compute_audit_hash(
    prev_hash: str,
    incident_id: str | None,
    actor: str,
    action: str,
    detail_json: str,
    created_at: str,
) -> str:
    payload = f"{prev_hash}|{incident_id or ''}|{actor}|{action}|{detail_json}|{created_at}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def log_audit(
    conn: sqlite3.Connection,
    *,
    actor: str,
    action: str,
    incident_id: str | None = None,
    detail: dict[str, Any] | None = None,
) -> None:
    last = conn.execute("SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1").fetchone()
    prev_hash = last["entry_hash"] if last and last["entry_hash"] else "GENESIS"
    detail_json = json.dumps(detail or {}, ensure_ascii=False)
    created_at = utc_now_iso()
    entry_hash = _compute_audit_hash(prev_hash, incident_id, actor, action, detail_json, created_at)
    conn.execute(
        """
        INSERT INTO audit_logs (incident_id, actor, action, detail_json, prev_hash, entry_hash, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            incident_id,
            actor,
            action,
            detail_json,
            prev_hash,
            entry_hash,
            created_at,
        ),
    )


def verify_audit_chain() -> dict[str, Any]:
    """Verify tamper-evidence of the audit_logs SHA-256 hash chain."""
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM audit_logs ORDER BY id ASC").fetchall()
    expected_prev = "GENESIS"
    for r in rows:
        if not r["entry_hash"]:
            # Legacy pre-chain row
            expected_prev = r["entry_hash"] or expected_prev
            continue
        if r["prev_hash"] != expected_prev:
            return {"valid": False, "entries": len(rows), "broken_at_id": r["id"]}
        recomputed = _compute_audit_hash(
            r["prev_hash"],
            r["incident_id"],
            r["actor"],
            r["action"],
            r["detail_json"] or "{}",
            r["created_at"],
        )
        if recomputed != r["entry_hash"]:
            return {"valid": False, "entries": len(rows), "broken_at_id": r["id"]}
        expected_prev = r["entry_hash"]
    return {"valid": True, "entries": len(rows), "head_hash": expected_prev}


def get_setting(key: str, default: Any = None) -> Any:
    with get_conn() as conn:
        row = conn.execute("SELECT value_json FROM settings WHERE key = ?", (key,)).fetchone()
    if row is None:
        return default
    return json.loads(row["value_json"])


def set_setting(key: str, value: Any) -> None:
    now = utc_now_iso()
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO settings (key, value_json, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at
            """,
            (key, json.dumps(value, ensure_ascii=False), now),
        )
        log_audit(conn, actor="user", action="config_change", detail={"key": key, "value": value})
        conn.commit()
