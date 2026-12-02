import json
import sqlite3
from datetime import datetime, timezone
from typing import Any
from uuid import UUID, uuid4

from app.core.database import get_connection


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def create_scan(
    browser_uuid: UUID,
    original_url: str,
    normalized_url: str,
    language: str,
    features: dict[str, Any],
) -> dict[str, Any]:
    scan_id = uuid4()
    created_at = _utc_now()
    get_connection().execute(
        """
        INSERT INTO scans (
            id, browser_uuid, original_url, normalized_url,
            language, features_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            str(scan_id),
            str(browser_uuid),
            original_url,
            normalized_url,
            language,
            json.dumps(features, ensure_ascii=False),
            created_at,
        ),
    )
    get_connection().commit()
    return get_scan(browser_uuid, scan_id)  # type: ignore[return-value]


def _row_to_record(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "scan_id": UUID(row["id"]),
        "normalized_url": row["normalized_url"],
        "features": json.loads(row["features_json"]),
        "language": row["language"],
        "created_at": row["created_at"],
    }


def get_scan(browser_uuid: UUID, scan_id: UUID) -> dict[str, Any] | None:
    row = get_connection().execute(
        """
        SELECT id, normalized_url, language, features_json, created_at
        FROM scans
        WHERE id = ? AND browser_uuid = ?
        """,
        (str(scan_id), str(browser_uuid)),
    ).fetchone()
    return _row_to_record(row) if row else None


def list_history(
    browser_uuid: UUID,
    search: str | None = None,
) -> list[dict[str, Any]]:
    params: list[Any] = [str(browser_uuid)]
    query = """
        SELECT id, normalized_url, language, features_json, created_at
        FROM scans
        WHERE browser_uuid = ?
    """
    if search:
        normalized_search = search.strip().lower()
        if normalized_search:
            query += (
                " AND (LOWER(normalized_url) LIKE ? "
                "OR LOWER(original_url) LIKE ?)"
            )
            pattern = f"%{normalized_search}%"
            params.extend([pattern, pattern])

    query += " ORDER BY created_at DESC"
    rows = get_connection().execute(query, params).fetchall()
    return [_row_to_record(row) for row in rows]


def delete_scan(browser_uuid: UUID, scan_id: UUID) -> bool:
    cursor = get_connection().execute(
        "DELETE FROM scans WHERE id = ? AND browser_uuid = ?",
        (str(scan_id), str(browser_uuid)),
    )
    get_connection().commit()
    return cursor.rowcount > 0


def delete_history(browser_uuid: UUID) -> int:
    cursor = get_connection().execute(
        "DELETE FROM scans WHERE browser_uuid = ?",
        (str(browser_uuid),),
    )
    get_connection().commit()
    return cursor.rowcount
