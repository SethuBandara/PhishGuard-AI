import json
import sqlite3
import threading
from pathlib import Path
from typing import Any
from uuid import UUID

from app.core.config import settings


_connection_local = threading.local()


def get_database_path() -> Path:
    path = Path(settings.database_path)
    if not path.is_absolute():
        path = Path(__file__).resolve().parents[2] / path
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def get_connection() -> sqlite3.Connection:
    connection = getattr(_connection_local, "connection", None)
    if connection is None:
        connection = sqlite3.connect(
            str(get_database_path()),
            timeout=30,
            check_same_thread=False,
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA journal_mode = WAL")
        _connection_local.connection = connection
        initialize_database(connection)
    return connection


def initialize_database(connection: sqlite3.Connection | None = None) -> None:
    db = connection or get_connection()
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS scans (
            id TEXT PRIMARY KEY,
            browser_uuid TEXT NOT NULL,
            original_url TEXT NOT NULL,
            normalized_url TEXT NOT NULL,
            language TEXT NOT NULL,
            features_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    db.execute(
        "CREATE INDEX IF NOT EXISTS idx_scans_browser_created "
        "ON scans(browser_uuid, created_at DESC)"
    )
    db.execute(
        "CREATE INDEX IF NOT EXISTS idx_scans_normalized_url "
        "ON scans(normalized_url)"
    )
    db.commit()


def reset_database_connection() -> None:
    connection = getattr(_connection_local, "connection", None)
    if connection is not None:
        connection.close()
        _connection_local.connection = None
