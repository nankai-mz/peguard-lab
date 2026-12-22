from pathlib import Path
import tempfile
import unittest

from peguard.history import HistoryManager


class HistoryManagerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db_path = self.root / "history.db"
        self.hm = HistoryManager(self.db_path)

    def test_session_and_threat_logging(self):
        session_id = "SESSION-TEST-001"
        self.hm.start_session(session_id, "C:/test", ["sha256", "yara"])
        self.hm.record_threat(
            session_id=session_id,
            file_path="C:/test/mal.exe",
            file_size=1024,
            sha256="abc12345",
            verdict="malicious",
            threat_score=1.0,
            severity="critical",
            summary_reason="Hash match",
            evidence=[{"engine": "sha256", "indicator": "Malware.Test"}],
        )
        self.hm.finish_session(
            session_id=session_id,
            total_files=10,
            scanned_files=10,
            malicious_count=1,
            suspicious_count=0,
            clean_count=9,
            error_count=0,
            wall_seconds=1.25,
        )

        sessions = self.hm.list_sessions()
        self.assertEqual(len(sessions), 1)
        self.assertEqual(sessions[0].session_id, session_id)
        self.assertEqual(sessions[0].malicious_count, 1)

        threats = self.hm.get_session_threats(session_id)
        self.assertEqual(len(threats), 1)
        self.assertEqual(threats[0]["file_path"], "C:/test/mal.exe")
        self.assertIsNone(self.hm.get_session_results(session_id))

    def test_existing_history_migrates_without_losing_records(self):
        import sqlite3
        from contextlib import closing
        self.hm.start_session("legacy", "C:/fixture", ["yara"])
        self.hm.finish_session("legacy", 1, 1, 0, 1, 0, 0, 0.1)
        with closing(sqlite3.connect(str(self.db_path))) as connection:
            connection.execute("ALTER TABLE scan_sessions DROP COLUMN status")
            connection.commit()
        migrated = HistoryManager(self.db_path).list_sessions()[0]
        self.assertEqual(migrated.session_id, "legacy")
        self.assertEqual(migrated.status, "completed")
        self.assertEqual(migrated.suspicious_count, 1)

    def test_file_results_and_summary_commit_together_on_retry(self):
        self.hm.start_session("scan", "C:/fixture", ["yara"])
        results = [
            {"path": "C:/fixture/sample.txt", "status": "not_pe", "error": "no PE signature"},
            {"path": "C:/fixture/test.exe", "status": "scanned", "verdict": "suspicious",
             "evidence": [{"engine": "yara", "rule_group": "public"}]},
        ]
        with self.assertRaises(TypeError):
            self.hm.finish_session("scan", 3, 1, 0, 1, 0, 1, 0.1, "cancelled",
                                   results=[results[0], {"invalid": object()}])
        self.assertEqual(self.hm.list_sessions()[0].status, "running")
        self.assertIsNone(self.hm.get_session_results("scan"))
        self.hm.finish_session("scan", 3, 1, 0, 1, 0, 1, 0.1, "cancelled", results=results)
        reopened = HistoryManager(self.db_path)
        self.assertEqual(reopened.get_session_results("scan"), results)
        self.assertEqual(reopened.get_session_threats("scan")[0]["evidence"], results[1]["evidence"])
        self.assertEqual(reopened.list_sessions()[0].status, "cancelled")

    def test_empty_and_legacy_result_sets_are_distinct(self):
        self.hm.start_session("empty", "C:/empty", [])
        self.hm.finish_session("empty", 0, 0, 0, 0, 0, 0, 0, results=[])
        self.assertEqual(self.hm.get_session_results("empty"), [])
        with self.assertRaisesRegex(ValueError, "unknown scan session"):
            self.hm.get_session_results("unknown")
