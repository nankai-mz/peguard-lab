"""Persistent scan history and statistics tracking via SQLite."""

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Optional


_INSERT_THREAT = """
    INSERT INTO scan_threats (
        session_id, file_path, file_size, sha256, verdict, threat_score,
        severity, summary_reason, evidence_json, timestamp
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""


@dataclass
class ScanSessionRecord:
    session_id: str
    start_time: str
    end_time: Optional[str]
    target_path: str
    total_files: int
    scanned_files: int
    malicious_count: int
    suspicious_count: int
    clean_count: int
    error_count: int
    wall_seconds: float
    engines_used: list[str]
    status: str = "completed"


class HistoryManager:
    """Stores scan audit logs, threats history, and operational performance."""

    def __init__(self, db_path: Optional[Path] = None) -> None:
        if db_path is None:
            db_path = Path.home() / ".peguard" / "history.db"
        self.db_path = db_path.resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_tables()

    @contextmanager
    def _connection(self):
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init_tables(self) -> None:
        with self._connection() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS scan_sessions (
                    session_id TEXT PRIMARY KEY,
                    start_time TEXT NOT NULL,
                    end_time TEXT,
                    target_path TEXT NOT NULL,
                    total_files INTEGER DEFAULT 0,
                    scanned_files INTEGER DEFAULT 0,
                    malicious_count INTEGER DEFAULT 0,
                    suspicious_count INTEGER DEFAULT 0,
                    clean_count INTEGER DEFAULT 0,
                    error_count INTEGER DEFAULT 0,
                    wall_seconds REAL DEFAULT 0.0,
                    engines_used TEXT
                );

                CREATE TABLE IF NOT EXISTS scan_threats (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    file_size INTEGER,
                    sha256 TEXT,
                    verdict TEXT NOT NULL,
                    threat_score REAL DEFAULT 0.0,
                    severity TEXT,
                    summary_reason TEXT,
                    evidence_json TEXT,
                    timestamp TEXT NOT NULL,
                    FOREIGN KEY (session_id) REFERENCES scan_sessions(session_id)
                );

                CREATE INDEX IF NOT EXISTS idx_threats_session ON scan_threats(session_id);
                CREATE INDEX IF NOT EXISTS idx_threats_sha256 ON scan_threats(sha256);

                CREATE TABLE IF NOT EXISTS scan_results (
                    session_id TEXT NOT NULL REFERENCES scan_sessions(session_id),
                    result_index INTEGER NOT NULL,
                    result_json TEXT NOT NULL,
                    PRIMARY KEY (session_id, result_index)
                );
            """)
            conn.execute("BEGIN IMMEDIATE")
            columns = {row["name"] for row in conn.execute("PRAGMA table_info(scan_sessions)")}
            if "status" not in columns:
                conn.execute("ALTER TABLE scan_sessions ADD COLUMN status TEXT DEFAULT 'unknown'")
                conn.execute("UPDATE scan_sessions SET status = 'completed' WHERE end_time IS NOT NULL")
            if "has_file_results" not in columns:
                conn.execute("ALTER TABLE scan_sessions ADD COLUMN has_file_results INTEGER NOT NULL DEFAULT 0")

    def start_session(self, session_id: str, target_path: str, engines: list[str]) -> None:
        with self._connection() as conn:
            conn.execute(
                """
                INSERT INTO scan_sessions (
                    session_id, start_time, target_path, engines_used, status
                ) VALUES (?, ?, ?, ?, 'running')
                """,
                (
                    session_id,
                    datetime.now(timezone.utc).isoformat(),
                    target_path,
                    json.dumps(engines),
                ),
            )

    def set_engines(self, session_id: str, engines: list[str]) -> None:
        with self._connection() as conn:
            conn.execute("UPDATE scan_sessions SET engines_used = ? WHERE session_id = ?",
                         (json.dumps(engines), session_id))

    def record_threat(
        self,
        session_id: str,
        file_path: str,
        file_size: Optional[int],
        sha256: Optional[str],
        verdict: str,
        threat_score: float,
        severity: str,
        summary_reason: str,
        evidence: list[dict],
    ) -> None:
        with self._connection() as conn:
            conn.execute(
                _INSERT_THREAT,
                (
                    session_id,
                    file_path,
                    file_size or 0,
                    sha256 or "",
                    verdict,
                    threat_score,
                    severity,
                    summary_reason,
                    json.dumps(evidence, ensure_ascii=False),
                    datetime.now(timezone.utc).isoformat(),
                ),
            )

    def finish_session(
        self,
        session_id: str,
        total_files: int,
        scanned_files: int,
        malicious_count: int,
        suspicious_count: int,
        clean_count: int,
        error_count: int,
        wall_seconds: float,
        status: str = "completed",
        *,
        results: list[dict] | None = None,
    ) -> None:
        if results is not None and len(results) != scanned_files + error_count:
            raise ValueError("saved scan results do not match the number of processed files")
        with self._connection() as conn:
            if results is not None:
                conn.executemany(
                    "INSERT INTO scan_results (session_id, result_index, result_json) VALUES (?, ?, ?)",
                    ((session_id, index, json.dumps(item, ensure_ascii=False))
                     for index, item in enumerate(results)),
                )
                timestamp = datetime.now(timezone.utc).isoformat()
                conn.executemany(_INSERT_THREAT, (
                    (session_id, item["path"], item.get("size") or 0, item.get("sha256") or "",
                     item["verdict"], item.get("threat_score") or 0.0, item.get("severity") or "",
                     item.get("summary_reason") or "", json.dumps(item.get("evidence", []), ensure_ascii=False),
                     timestamp)
                    for item in results
                    if item.get("status") in {"scanned", "partial_scan"} and item.get("verdict") in {"suspicious", "malicious"}
                ))
            conn.execute(
                """
                UPDATE scan_sessions SET
                    end_time = ?,
                    total_files = ?,
                    scanned_files = ?,
                    malicious_count = ?,
                    suspicious_count = ?,
                    clean_count = ?,
                    error_count = ?,
                    wall_seconds = ?,
                    status = ?,
                    has_file_results = MAX(has_file_results, ?)
                WHERE session_id = ?
                """,
                (
                    datetime.now(timezone.utc).isoformat(),
                    total_files,
                    scanned_files,
                    malicious_count,
                    suspicious_count,
                    clean_count,
                    error_count,
                    wall_seconds,
                    status,
                    int(results is not None),
                    session_id,
                ),
            )

    def list_sessions(self, limit: int = 50) -> list[ScanSessionRecord]:
        with self._connection() as conn:
            cursor = conn.execute(
                """
                SELECT * FROM scan_sessions
                ORDER BY start_time DESC LIMIT ?
                """,
                (limit,),
            )
            records = []
            for row in cursor.fetchall():
                records.append(ScanSessionRecord(
                    session_id=row["session_id"],
                    start_time=row["start_time"],
                    end_time=row["end_time"],
                    target_path=row["target_path"],
                    total_files=row["total_files"],
                    scanned_files=row["scanned_files"],
                    malicious_count=row["malicious_count"],
                    suspicious_count=row["suspicious_count"],
                    clean_count=row["clean_count"],
                    error_count=row["error_count"],
                    wall_seconds=row["wall_seconds"],
                    engines_used=json.loads(row["engines_used"] or "[]"),
                    status=row["status"],
                ))
            return records

    def get_session_results(self, session_id: str) -> list[dict] | None:
        """Read saved results in display order. Summary-only sessions return None."""
        with self._connection() as conn:
            conn.execute("BEGIN")
            session = conn.execute("SELECT has_file_results FROM scan_sessions WHERE session_id = ?",
                                   (session_id,)).fetchone()
            if session is None:
                raise ValueError(f"unknown scan session: {session_id}")
            if not session["has_file_results"]:
                return None
            rows = conn.execute("SELECT result_json FROM scan_results WHERE session_id = ? ORDER BY result_index",
                                (session_id,))
            return [json.loads(row["result_json"]) for row in rows]

    def get_session_threats(self, session_id: str) -> list[dict]:
        with self._connection() as conn:
            cursor = conn.execute(
                """
                SELECT * FROM scan_threats WHERE session_id = ? ORDER BY threat_score DESC
                """,
                (session_id,),
            )
            threats = []
            for row in cursor.fetchall():
                threats.append({
                    "id": row["id"],
                    "session_id": row["session_id"],
                    "file_path": row["file_path"],
                    "file_size": row["file_size"],
                    "sha256": row["sha256"],
                    "verdict": row["verdict"],
                    "threat_score": row["threat_score"],
                    "severity": row["severity"],
                    "summary_reason": row["summary_reason"],
                    "evidence": json.loads(row["evidence_json"] or "[]"),
                    "timestamp": row["timestamp"],
                })
            return threats
