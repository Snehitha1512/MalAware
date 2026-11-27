"""SQLite persistence for scan records (one small file: storage/malaware.db)."""
from __future__ import annotations

import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any

from .config import Settings

_LOCK = threading.Lock()

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    n INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT UNIQUE NOT NULL,
    file_name TEXT NOT NULL,
    source TEXT NOT NULL,              -- 'exe' | 'api_text'
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    completed_at TEXT,
    status TEXT NOT NULL,              -- Queued | Running | Completed | Failed
    stage_index INTEGER NOT NULL DEFAULT 0,
    stage_started REAL,                -- epoch seconds
    verdict TEXT NOT NULL DEFAULT 'Pending',
    score REAL,
    error TEXT,
    analysis_json TEXT
);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, settings: Settings):
        self.path = settings.db_path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._conn() as c:
            c.executescript(_SCHEMA)
            columns = {r[1] for r in c.execute("PRAGMA table_info(scans)")}
            if "analysis_json" not in columns:
                c.execute("ALTER TABLE scans ADD COLUMN analysis_json TEXT")

    @contextmanager
    def _conn(self):
        conn = sqlite3.connect(self.path, timeout=30)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    # -- writes ----------------------------------------------------------------
    def create(self, *, file_name: str, source: str, sha256: str, size_bytes: int) -> str:
        with _LOCK, self._conn() as c:
            n = (c.execute("SELECT COALESCE(MAX(n), 0) + 1 FROM scans").fetchone()[0])
            scan_id = f"MA-{datetime.now().strftime('%y%m')}-{n:04d}"
            c.execute(
                "INSERT INTO scans (id, file_name, source, sha256, size_bytes, created_at, status,"
                " stage_index, stage_started) VALUES (?,?,?,?,?,?,?,?,?)",
                (scan_id, file_name, source, sha256, size_bytes, now_iso(), "Queued", 0, time.time()),
            )
        return scan_id

    def update(self, scan_id: str, **fields: Any) -> None:
        if not fields:
            return
        cols = ", ".join(f"{k}=?" for k in fields)
        with _LOCK, self._conn() as c:
            c.execute(f"UPDATE scans SET {cols} WHERE id=?", (*fields.values(), scan_id))

    def fail_interrupted(self) -> int:
        """Scans left Running/Queued by a previous server run can never finish."""
        with _LOCK, self._conn() as c:
            cur = c.execute(
                "UPDATE scans SET status='Failed', error='Interrupted by a server restart.' "
                "WHERE status IN ('Queued','Running')"
            )
            return cur.rowcount

    # -- reads -----------------------------------------------------------------
    def get(self, scan_id: str) -> dict[str, Any] | None:
        with self._conn() as c:
            row = c.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        return dict(row) if row else None

    def list(self, limit: int = 500) -> list[dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute("SELECT * FROM scans ORDER BY n DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def stats(self) -> dict[str, int]:
        with self._conn() as c:
            rows = c.execute(
                "SELECT status, verdict, COUNT(*) AS k FROM scans GROUP BY status, verdict"
            ).fetchall()
        out = {"total": 0, "completed": 0, "benign": 0, "malicious": 0,
               "inconclusive": 0, "running": 0, "failed": 0}
        for r in rows:
            k = r["k"]
            out["total"] += k
            if r["status"] == "Completed":
                out["completed"] += k
                key = r["verdict"].lower()
                if key in out:
                    out[key] += k
            elif r["status"] == "Failed":
                out["failed"] += k
            else:
                out["running"] += k
        return out
