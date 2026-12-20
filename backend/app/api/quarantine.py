from __future__ import annotations

from fastapi import APIRouter, HTTPException

from app.db import get_conn
from app.schemas import QuarantineItemResponse
from app.services.quarantine import restore_quarantined_file

router = APIRouter(prefix="/api/quarantine", tags=["quarantine"])


@router.get("", response_model=list[QuarantineItemResponse])
def list_quarantine_items() -> list[QuarantineItemResponse]:
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT q.*, i.target_label
            FROM quarantine_items q
            JOIN incidents i ON i.id = q.incident_id
            ORDER BY q.quarantined_at DESC
            """
        ).fetchall()
    return [QuarantineItemResponse(**dict(r)) for r in rows]


@router.post("/{item_id}/restore")
def restore_item(item_id: str) -> dict:
    try:
        return restore_quarantined_file(item_id)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
