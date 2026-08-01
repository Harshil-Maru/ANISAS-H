"""Thread-safe SQLite persistent scan store for ANISAS scans."""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from typing import Any

from app.core.config import settings
from app.core.logger import get_logger

logger = get_logger(__name__)


class ScanStore:
    """Persistent storage for completed scan reports using SQLite."""

    def __init__(self, db_path: str | None = None) -> None:
        self.db_path = db_path or os.getenv("IOT_SCAN_DB_PATH", "scans.db")
        self._init_db()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        """Create scans table if it doesn't exist."""
        try:
            with self._get_connection() as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS scans (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        target TEXT NOT NULL,
                        scan_type TEXT NOT NULL DEFAULT 'iot',
                        risk_score INTEGER NOT NULL DEFAULT 0,
                        risk_level TEXT NOT NULL DEFAULT 'Low',
                        duration_ms REAL NOT NULL DEFAULT 0.0,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        result_json TEXT NOT NULL
                    )
                    """
                )
                conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_target ON scans(target)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at)")
                conn.commit()
        except sqlite3.Error as exc:
            logger.error("Failed to initialize scan database: %s", exc)

    def save_scan(
        self,
        target: str,
        result_data: dict[str, Any],
        scan_type: str = "iot",
        risk_score: int = 0,
        risk_level: str = "Low",
        duration_ms: float = 0.0,
    ) -> int:
        """Save a scan result to the database."""
        now = datetime.now(timezone.utc).isoformat()
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(
                    """
                    INSERT INTO scans (target, scan_type, risk_score, risk_level, duration_ms, created_at, result_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        target,
                        scan_type,
                        risk_score,
                        risk_level,
                        duration_ms,
                        now,
                        json.dumps(result_data),
                    ),
                )
                conn.commit()
                scan_id = cursor.lastrowid or 0
                logger.info("Saved scan record target=%s id=%d", target, scan_id)
                return scan_id
        except sqlite3.Error as exc:
            logger.error("Failed to save scan record target=%s: %s", target, exc)
            return 0

    def get_latest_scan(self, target: str) -> dict[str, Any] | None:
        """Fetch the most recent scan result for a target."""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT result_json FROM scans WHERE target = ? ORDER BY id DESC LIMIT 1",
                    (target,),
                )
                row = cursor.fetchone()
                if row:
                    return json.loads(row["result_json"])
        except (sqlite3.Error, json.JSONDecodeError) as exc:
            logger.error("Failed to fetch scan record target=%s: %s", target, exc)
        return None

    def get_scan_history(self, target: str, limit: int = 10) -> list[dict[str, Any]]:
        """Fetch scan history for a target."""
        results = []
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT id, target, scan_type, risk_score, risk_level, duration_ms, created_at FROM scans WHERE target = ? ORDER BY id DESC LIMIT ?",
                    (target, limit),
                )
                for row in cursor.fetchall():
                    results.append(dict(row))
        except sqlite3.Error as exc:
            logger.error("Failed to fetch scan history target=%s: %s", target, exc)
        return results


# Module singleton instance
scan_store = ScanStore()
