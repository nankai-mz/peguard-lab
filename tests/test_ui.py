"""Headless GUI regressions; only harmless temporary fixtures are scanned."""

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from test_core import minimal_pe

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


@unittest.skipUnless(importlib.util.find_spec("PySide6"), "PySide6 not installed")
class GuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from PySide6.QtWidgets import QApplication
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        from peguard.ui.app import MainWindow
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.notifications = {}
        for name in ("warning", "critical", "information"):
            self.notifications[name] = self.enterContext(patch(
                f"peguard.ui.app.QMessageBox.{name}"))
        self.window = MainWindow(storage_dir=self.root / "state")
        self.addCleanup(self.window.close)
        self.file = self.root / "fixture.bin"
        self.file.write_bytes(minimal_pe())
        self.digest = hashlib.sha256(minimal_pe()).hexdigest()
        self.hashes = self.root / "hashes.json"
        self.hashes.write_text(json.dumps({"schema_version": 1,
            "signatures": {self.digest: "harmless synthetic positive"}}), encoding="utf-8")

    def test_empty_log_and_result_filter(self):
        tab = self.window.tab_sigma
        tab.log_path.setText("   ")
        tab._run_or_cancel()
        self.assertIn("请选择", tab.status.text())
        self.window.alerts_only.setChecked(True)
        for verdict in ("no_detection", "suspicious"):
            self.window._on_item_scanned(dict(path=str(self.file), status="scanned", verdict=verdict))
        self.assertTrue(self.window.table_results.isRowHidden(0))
        self.assertFalse(self.window.table_results.isRowHidden(1))
        self.window.alerts_only.setChecked(False)
        self.assertFalse(self.window.table_results.isRowHidden(0))

    def _worker(self, **kwargs):
        from peguard.ui.app import ScanWorker
        options = dict(inputs=[self.file], recursive=False,
                       hash_db_path=self.hashes, yara_paths=[],
                       fuzzy_db_path=None, ai_model_path=None)
        options.update(kwargs)
        worker = ScanWorker(**options)
        results, finished, errors = [], [], []
        worker.item_scanned_signal.connect(results.append)
        worker.finished_signal.connect(finished.append)
        worker.error_signal.connect(errors.append)
        worker.run()
        return results, finished, errors

    @unittest.skipUnless(importlib.util.find_spec("sigma"), "pysigma not installed")
    def test_course_module_event_in_gui(self):
        xml = self._log_event(33).replace("<EventID>1", "<EventID>7").replace("notepad.exe", "OUTLOOK.EXE")
        xml = xml.replace("</EventData>", r'<Data Name="ImageLoaded">C:\Windows\SysWOW64\spoolvxx32.dll</Data></EventData>')
        log = self.root / "synthetic-module.xml"
        log.write_text(xml, encoding="utf-8")
        tab = self.window.tab_sigma
        tab.builtin.setChecked(False)
        tab.course.setChecked(True)
        tab.log_path.setText(str(log))
        tab.btn_run.click()
        self._wait_for_sigma()
        self.assertIn("规则 94 条", tab.status.text())
        match, = tab.model.records
        self.assertEqual((match["event_record_id"], match["rule_title"]), ("33", "PMA Lab11 02 module"))

    def _wait_for_sigma(self):
        tab = self.window.tab_sigma
        deadline = time.monotonic() + 10
        while tab._worker is not None and time.monotonic() < deadline:
            self.app.processEvents()
            time.sleep(0.01)
        self.assertIsNone(tab._worker)

    @staticmethod
    def _log_event(record_id):
        return (f'<Event><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID>'
                f'<EventRecordID>{record_id}</EventRecordID></System><EventData>'
                '<Data Name="Image">C:\\Windows\\notepad.exe</Data>'
                '<Data Name="ProcessGuid">{inert-fixture-guid}</Data></EventData></Event>')

    @unittest.skipUnless(importlib.util.find_spec("sigma"), "pysigma not installed")
    def test_sigma_tab_uses_shared_matches_and_exports_record_identity(self):
        from peguard.sigma_events import load_sigma_rules, scan_events
        from peguard.ui.sigma_tab import QFileDialog

        log = self.root / "已有日志.xml"
        log.write_text("<Events>" + self._log_event(27) + "</Events>", encoding="utf-8")
        rule = self.root / "test;rule.yml"
        rule.write_text("title: Benign Notepad fixture\n"
                        "id: 231539f9-9f0c-4bd5-971d-d829ebc7a376\n"
                        "logsource:\n  product: windows\n  category: process_creation\n"
                        "detection:\n  executable:\n    Image|endswith: '\\notepad.exe'\n"
                        "  condition: executable\n", encoding="utf-8")
        tab = self.window.tab_sigma
        with patch.object(QFileDialog, "getOpenFileName", return_value=(str(log), "")):
            tab.btn_browse_log.click()
        with patch.object(QFileDialog, "getOpenFileNames", return_value=([str(rule)], "")):
            tab.btn_rules.click()
        tab.course.setChecked(True)
        tab.btn_run.click()
        self._wait_for_sigma()
        # 2 built-in + 94 course + 1 user-provided rule
        self.assertIn("规则 97 条", tab.status.text())
        expected, = list(scan_events(log, load_sigma_rules([rule])))
        self.assertEqual(tab.model.records, [expected])
        self.assertEqual(tab.model.index(0, 1).data(), "27")
        details = []
        tab.details_requested.disconnect(self.window._show_details_dialog)
        tab.details_requested.connect(details.append)
        tab.table.doubleClicked.emit(tab.model.index(0, 3))
        self.assertEqual(details[0]["rule_id"], "231539f9-9f0c-4bd5-971d-d829ebc7a376")
        self.assertEqual(details[0]["process_guid"], "{inert-fixture-guid}")

        output = self.root / "sigma.jsonl"
        self.assertTrue(tab.btn_export.isEnabled())
        with patch.object(QFileDialog, "getSaveFileName", return_value=(str(output), "")):
            tab.btn_export.click()
        self.assertEqual(json.loads(output.read_text(encoding="utf-8")), expected)

    @unittest.skipUnless(importlib.util.find_spec("sigma"), "pysigma not installed")
    def test_sigma_tab_distinguishes_empty_valid_logs_from_input_errors(self):
        tab = self.window.tab_sigma
        log = self.root / "log.xml"
        tab.log_path.setText(str(log))
        for xml, status, can_export in (
            ("<Events/>", "事件 0 个", True),
            ("<Sysmon/>", "当前为 Sysmon", False),
            ("<Events>" + self._log_event(1), "匹配失败", False),
        ):
            with self.subTest(xml=xml):
                log.write_text(xml, encoding="utf-8")
                tab.btn_run.click()
                self._wait_for_sigma()
                self.assertIn(status, tab.status.text())
                self.assertEqual(tab.btn_export.isEnabled(), can_export)
                self.assertEqual(tab.model.rowCount(), 0)

    @unittest.skipUnless(importlib.util.find_spec("sigma"), "pysigma not installed")
    def test_sigma_tab_stop_does_not_export_partial_results(self):
        tab = self.window.tab_sigma
        log = self.root / "many-events.xml"
        log.write_text("<Events>" + "".join(self._log_event(i) for i in range(10000))
                       + "</Events>", encoding="utf-8")
        tab.log_path.setText(str(log))
        tab.btn_run.click()
        tab.btn_run.click()
        self._wait_for_sigma()
        self.assertIn("匹配已取消", tab.status.text())
        self.assertFalse(tab.btn_export.isEnabled())
        self.assertEqual(tab.model.rowCount(), 0)

    def test_resources_resolve_from_project_even_with_another_cwd(self):
        from peguard.engines import PROJECT_ROOT, resource_path
        previous = Path.cwd()
        try:
            os.chdir(self.root)
            self.assertEqual(resource_path("rules/hashes/malware_hashes.json"),
                             PROJECT_ROOT / "rules/hashes/malware_hashes.json")
            self.window._refresh_engine_status()
        finally:
            os.chdir(previous)
        self.assertTrue(self.window.engine_readiness["sha256"])
        self.assertTrue(self.window.engine_readiness["yara"])
        self.assertTrue(self.window.engine_readiness["fuzzy"])
        model = PROJECT_ROOT / "models/ember-pe.txt"
        self.assertEqual(Path(self.window.edit_ai_path.text()), model)
        self.assertEqual(self.window.engine_readiness["ai"], model.is_file() and
                         model.with_suffix(".txt.json").is_file() and
                         all(importlib.util.find_spec(m) is not None for m in ("lightgbm", "thrember")))
        self.assertFalse(self.window.chk_ai.isChecked())
        self.assertIn("42 条规则", self.window.lbl_yara_status.text())
        self.assertIn("2 条", self.window.lbl_sigma_status.text())

    def test_invalid_selected_model_aborts_without_items_or_success(self):
        model = self.root / "invalid-model.txt"
        model.write_text("not a trained model", encoding="utf-8")
        items, finished, errors = self._worker(ai_model_path=model)
        self.assertEqual(items, [])
        self.assertEqual(finished, [])
        self.assertEqual(len(errors), 1)

    def test_missing_selected_rules_abort(self):
        for options in (
            {"yara_paths": [self.root / "missing.yar"]},
            {"fuzzy_db_path": self.root / "missing.json"},
        ):
            items, finished, errors = self._worker(**options)
            self.assertEqual(items, [])
            self.assertEqual(finished, [])
            self.assertEqual(len(errors), 1)

    def test_empty_directory_and_actual_engines_in_summary(self):
        empty = self.root / "empty"
        empty.mkdir()
        items, finished, errors = self._worker(inputs=[empty])
        self.assertEqual(errors, [])
        self.assertEqual(items, [])
        self.assertEqual(finished[0]["total"], 0)
        self.assertEqual(finished[0]["engines"], ["sha256"])
        self.window._on_scan_finished(finished[0])

    def test_cancelled_scan_does_not_display_100_percent(self):
        self.window.progress_bar.setValue(25)
        self.window._on_scan_finished(dict(files=1, total=4, bytes=512,
            wall_seconds=0.1, malicious=0, suspicious=0, clean=1,
            errors=0, cancelled=True, engines=["sha256"]))
        self.assertEqual(self.window.progress_bar.value(), 25)
        self.assertIn("已取消", self.window.lbl_current_file.text())

    def test_gui_scan_persists_actual_engines_and_threat_details(self):
        self.window.path_edit.setText(str(self.file))
        self.window.edit_hash_path.setText(str(self.hashes))
        self.window.chk_fuzzy.setChecked(False)
        self.window.chk_yara.setChecked(False)
        self.window.chk_ai.setChecked(False)
        self.window._toggle_scan()
        self.addCleanup(self.window.scan_worker.wait)
        deadline = time.monotonic() + 10
        while self.window.scan_worker.isRunning() and time.monotonic() < deadline:
            self.app.processEvents()
            time.sleep(0.01)
        self.assertFalse(self.window.scan_worker.isRunning())
        self.app.processEvents()
        sessions = self.window.history_manager.list_sessions()
        self.assertEqual(len(sessions), 1)
        session = sessions[0]
        self.assertEqual(session.status, "completed")
        self.assertEqual(session.engines_used, ["sha256"])
        self.assertEqual((session.scanned_files, session.malicious_count), (1, 1))
        threats = self.window.history_manager.get_session_threats(session.session_id)
        self.assertEqual(len(threats), 1)
        self.assertEqual(threats[0]["sha256"], self.digest)
        self.assertEqual(threats[0]["evidence"][0]["engine"], "sha256")
        self.assertTrue(self.file.exists())  # Automatic quarantine is opt-in.

    @unittest.skipUnless(importlib.util.find_spec("yara"), "yara-python is not installed")
    def test_public_group_gui_exports_current_scan_with_rule_source(self):
        from peguard.signatures import PUBLIC_PACK
        from peguard.ui.app import MainWindow, QDialog, QPushButton, QTableWidget

        scan_root = self.root / "inputs"
        scan_root.mkdir()
        self.file = scan_root / "match.bin"
        self.file.write_bytes(minimal_pe() + b"\\AsusShellCode\\Release\0")
        (scan_root / "skip.txt").write_text("plain text fixture", encoding="utf-8")
        (scan_root / "clean.bin").write_bytes(minimal_pe())
        self.window.path_edit.setText(str(scan_root))
        self.window.chk_fuzzy.setChecked(False)
        self.window.yara_group_checks["builtin"].setChecked(False)
        self.window.yara_group_checks["public"].setChecked(True)
        manifest = json.loads((PUBLIC_PACK / "manifest.json").read_text(encoding="utf-8"))
        rules = [entry for name, entry in manifest["files"].items() if name.endswith(".yar")]
        self.assertIn(f"{sum(entry['count'] for entry in rules)} 条规则 / {len(rules)} 个文件",
                      self.window.lbl_yara_status.text())
        self.window._toggle_scan()
        self.addCleanup(self.window.scan_worker.wait)
        deadline = time.monotonic() + 10
        while self.window.scan_worker.isRunning() and time.monotonic() < deadline:
            self.app.processEvents()
            time.sleep(0.01)
        self.assertFalse(self.window.scan_worker.isRunning())
        self.app.processEvents()
        self.assertTrue(self.window.btn_export_results.isEnabled())
        export = self.root / "scan.jsonl"
        with patch("peguard.ui.app.QFileDialog.getSaveFileName", return_value=(str(export), "")):
            self.window._export_results()
            self.window._export_results()
        records = [json.loads(line) for line in export.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(records), 3)
        record = next(item for item in records if item["path"] == str(self.file))
        self.assertEqual(record["status"], "scanned")
        evidence, = record["evidence"]
        self.assertEqual(evidence["rule_group"], "public")
        self.assertEqual(evidence["author"], "Florian Roth (Nextron Systems)")
        self.notifications["warning"].assert_called_once()

        reopened = MainWindow(storage_dir=self.root / "state")
        self.addCleanup(reopened.close)
        self.assertEqual(reopened.table_history.item(0, 3).text(), "3 / 3")
        reopened.table_history.selectRow(0)
        history_export = self.root / "history.jsonl"

        def inspect_dialog(dialog):
            table = dialog.findChild(QTableWidget)
            self.assertEqual(table.rowCount(), 3)
            rows = {table.item(row, 0).text(): row for row in range(3)}
            self.assertEqual(table.item(rows["match.bin"], 0).toolTip(), str(self.file))
            self.assertEqual(table.item(rows["skip.txt"], 1).text(), "not_pe")
            self.assertIn("not_pe", table.item(rows["skip.txt"], 3).text())
            self.assertEqual(table.item(rows["clean.bin"], 2).text(), "no_detection")
            with patch.object(reopened, "_show_details_dialog") as details:
                table.itemDoubleClicked.emit(table.item(rows["match.bin"], 0))
                details.assert_called_once_with(record, dialog)
            buttons = {button.text(): button for button in dialog.findChildren(QPushButton)}
            buttons["导出 JSONL"].click()

        with (patch.object(QDialog, "exec", new=inspect_dialog),
              patch("peguard.ui.app.QFileDialog.getSaveFileName", return_value=(str(history_export), ""))):
            reopened.btn_history_results.click()
        self.assertEqual(history_export.read_bytes(), export.read_bytes())

    def test_failed_and_cancelled_sessions_are_distinct(self):
        for state in ("failed", "cancelled"):
            self.window.session_id = state
            self.window.scan_started = time.perf_counter()
            self.window.history_manager.start_session(state, str(self.file), [])
            self.window._on_engines_ready({"engines": ["sha256"]})
            if state == "failed":
                self.window._on_scan_error("invalid engine")
            else:
                self.window._on_item_scanned(dict(path=str(self.file), status="scanned",
                    verdict="no_detection", size=512, sha256=self.digest, evidence=[]))
                self.window._on_scan_finished(dict(files=1, total=2, wall_seconds=0,
                    malicious=0, suspicious=0, clean=1, errors=0, cancelled=True))
        self.assertEqual({session.status for session in
                          self.window.history_manager.list_sessions()}, {"failed", "cancelled"})
        self.assertEqual(self.window.history_manager.get_session_results("failed"), [])
        cancelled, = self.window.history_manager.get_session_results("cancelled")
        self.assertEqual(cancelled["sha256"], self.digest)

    def test_summary_only_history_keeps_threat_detail(self):
        from peguard.ui.app import QDialog, QLabel, QPushButton, QTableWidget

        manager = self.window.history_manager
        manager.start_session("legacy", str(self.file), ["yara"])
        manager.record_threat("legacy", str(self.file), 512, self.digest, "suspicious", 0.6,
                              "medium", "synthetic rule", [{"engine": "yara"}])
        manager.finish_session("legacy", 2, 2, 0, 1, 1, 0, 0.1)
        self.window._refresh_history_list()
        self.window.table_history.selectRow(0)
        dialogs = []

        def inspect_dialog(dialog):
            table = dialog.findChild(QTableWidget)
            self.assertEqual(table.rowCount(), 1)
            self.assertEqual(table.item(0, 3).text(), "synthetic rule")
            self.assertIn("只保存了摘要", dialog.findChild(QLabel).text())
            buttons = {button.text(): button for button in dialog.findChildren(QPushButton)}
            self.assertFalse(buttons["导出 JSONL"].isEnabled())
            dialogs.append(dialog)

        with patch.object(QDialog, "exec", new=inspect_dialog):
            self.window.btn_history_results.click()
        self.assertEqual(len(dialogs), 1)

    def test_auto_quarantine_refuses_file_changed_after_scan_and_shows_error(self):
        self.window.chk_auto_quarantine.setChecked(True)
        self.file.write_bytes(b"a different harmless file")
        self.window._on_item_scanned(dict(path=str(self.file), status="scanned",
            verdict="malicious", size=512, sha256=self.digest, threat_score=1.0,
            summary_reason="synthetic positive", evidence=[]))
        self.assertTrue(self.file.exists())
        self.assertEqual(self.window.quarantine_manager.list_all(), [])
        self.assertIn("SHA-256 mismatch", self.window.current_threats[0]["quarantine_error"])
        self.notifications["warning"].assert_not_called()
        self.assertIn("隔离失败", self.window.table_results.item(0, 4).text())
        self.window._on_scan_finished(dict(files=1, total=1, wall_seconds=0.1,
            malicious=1, suspicious=0, clean=0, errors=0))
        self.assertIn("自动隔离失败: 1", self.notifications["information"].call_args.args[2])

    def test_history_failure_is_visible(self):
        self.window.session_id = "test"
        with patch.object(self.window.history_manager, "set_engines",
                          side_effect=OSError("disk full")):
            self.window._on_engines_ready({"engines": ["sha256"]})
        self.notifications["warning"].assert_called_once()
        self.assertIsNone(self.window.session_id)

    def test_selected_missing_ai_is_not_silently_disabled(self):
        self.window.path_edit.setText(str(self.file))
        self.window.edit_ai_path.setText(str(self.root / "absent-model.txt"))
        self.window.chk_ai.setChecked(True)
        self.window._toggle_scan()
        self.assertIsNone(self.window.scan_worker)
        self.notifications["critical"].assert_called_once()
