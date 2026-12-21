from __future__ import annotations

import hashlib
import shutil
import uuid
from pathlib import Path

from app.config import QUARANTINE_DIR
from app.db import get_conn, log_audit, utc_now_iso


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def quarantine_file(incident_id: str, original_path_str: str, *, actor: str = "user") -> dict:
    """Safely move a file into the controlled quarantine vault (reversible, never deletes)."""
    src = Path(original_path_str).resolve()
    if not src.exists() or not src.is_file():
        raise FileNotFoundError(f"找不到要隔離的檔案：{src}")

    # Prevent quarantining files already inside the vault
    vault_root = QUARANTINE_DIR.resolve()
    if vault_root in src.parents:
        raise ValueError("此檔案已位於隔離區中")

    item_id = str(uuid.uuid4())
    sha256 = _sha256_file(src)
    file_size = src.stat().st_size
    vault_path = vault_root / f"{item_id}.quarantined"

    shutil.move(str(src), str(vault_path))
    now = utc_now_iso()

    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO quarantine_items
                (id, incident_id, original_path, vault_path, sha256, file_size, status, quarantined_at)
            VALUES (?, ?, ?, ?, ?, ?, 'quarantined', ?)
            """,
            (item_id, incident_id, str(src), str(vault_path), sha256, file_size, now),
        )
        conn.execute(
            "UPDATE incidents SET status = 'quarantined', updated_at = ? WHERE id = ?",
            (now, incident_id),
        )
        log_audit(
            conn,
            actor=actor,
            action="approve_quarantine" if actor == "user" else "auto_quarantine",
            incident_id=incident_id,
            detail={
                "quarantine_item_id": item_id,
                "original_path": str(src),
                "vault_path": str(vault_path),
                "sha256": sha256,
            },
        )
        conn.commit()

    return {
        "id": item_id,
        "incident_id": incident_id,
        "original_path": str(src),
        "vault_path": str(vault_path),
        "sha256": sha256,
        "file_size": file_size,
        "status": "quarantined",
        "quarantined_at": now,
    }


def restore_quarantined_file(item_id: str) -> dict:
    """Verify SHA-256 integrity before restoring a quarantined file to its original path."""
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM quarantine_items WHERE id = ?",
            (item_id,),
        ).fetchone()
    if row is None:
        raise FileNotFoundError("找不到指定的隔離項目")
    if row["status"] == "restored":
        raise ValueError("此項目已經還原")

    vault_path = Path(row["vault_path"])
    if not vault_path.exists():
        raise FileNotFoundError("隔離區檔案不存在，無法還原")

    actual_hash = _sha256_file(vault_path)
    if actual_hash != row["sha256"]:
        raise ValueError("隔離檔案 SHA-256 校驗不符，已中止還原以確保安全")

    dest = Path(row["original_path"])
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        # Never silently overwrite an existing file
        dest = dest.with_name(f"{dest.stem}_restored{dest.suffix}")

    shutil.move(str(vault_path), str(dest))
    now = utc_now_iso()

    with get_conn() as conn:
        conn.execute(
            "UPDATE quarantine_items SET status = 'restored', restored_at = ? WHERE id = ?",
            (now, item_id),
        )
        conn.execute(
            "UPDATE incidents SET status = 'restored', updated_at = ? WHERE id = ?",
            (now, row["incident_id"]),
        )
        log_audit(
            conn,
            actor="user",
            action="restore",
            incident_id=row["incident_id"],
            detail={
                "quarantine_item_id": item_id,
                "restored_to": str(dest),
                "sha256_verified": True,
            },
        )
        conn.commit()

    return {
        "id": item_id,
        "incident_id": row["incident_id"],
        "restored_to": str(dest),
        "sha256_verified": True,
        "restored_at": now,
    }
