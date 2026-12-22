"""Modern PySide6 Desktop Antivirus GUI for PEGuard (Nankai University Edition)."""

from datetime import datetime
import json
import os
from pathlib import Path
import sys
import time
import threading
from typing import Optional

from ..engines import PROJECT_ROOT, resource_path, load_engine, build_scanner
from ..signatures import select_yara_paths

from PySide6.QtCore import QObject, QThread, Qt, Signal
from PySide6.QtGui import QAction, QColor, QFont, QIcon
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QDialog,
    QFileDialog,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSplitter,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from ..history import HistoryManager
from ..quarantine import QuarantineManager
from .sigma_tab import SigmaTab, builtin_sigma_paths


# Nankai Purple Dark Theme Stylesheet
QSS_STYLE = """
QMainWindow, QDialog {
    background-color: #12131C;
    color: #E2E8F0;
}
QWidget {
    font-family: "Segoe UI", "Microsoft YaHei", sans-serif;
    font-size: 13px;
    color: #E2E8F0;
}
QTabWidget::pane {
    border: 1px solid #2D3748;
    background-color: #1A1C29;
    border-radius: 8px;
    top: -1px;
}
QTabBar::tab {
    background-color: #161824;
    color: #A0AEC0;
    padding: 10px 24px;
    margin-right: 4px;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
    border: 1px solid #2D3748;
    font-weight: bold;
}
QTabBar::tab:selected {
    background-color: #70144c;
    color: #FFFFFF;
    border-bottom: 2px solid #D53F8C;
}
QTabBar::tab:hover:!selected {
    background-color: #24283B;
    color: #FFFFFF;
}
QGroupBox {
    border: 1px solid #2D3748;
    border-radius: 8px;
    margin-top: 18px;
    padding-top: 14px;
    font-weight: bold;
    color: #CBD5E0;
}
QGroupBox::title {
    subcontrol-origin: margin;
    subcontrol-position: top left;
    left: 12px;
    padding: 0 6px;
    color: #E2E8F0;
}
QPushButton {
    background-color: #70144c;
    color: #FFFFFF;
    border: none;
    border-radius: 6px;
    padding: 8px 18px;
    font-weight: bold;
}
QPushButton:hover {
    background-color: #8A1551;
}
QPushButton:pressed {
    background-color: #550D38;
}
QPushButton:disabled {
    background-color: #2D3748;
    color: #718096;
}
QPushButton#SecondaryBtn {
    background-color: #2D3748;
    color: #E2E8F0;
}
QPushButton#SecondaryBtn:hover {
    background-color: #4A5568;
}
QPushButton#DangerBtn {
    background-color: #E53E3E;
    color: #FFFFFF;
}
QPushButton#DangerBtn:hover {
    background-color: #C53030;
}
QLineEdit {
    background-color: #161824;
    border: 1px solid #2D3748;
    border-radius: 6px;
    padding: 6px 10px;
    color: #FFFFFF;
}
QLineEdit:focus {
    border: 1px solid #70144c;
}
QTableView {
    background-color: #161824;
    border: 1px solid #2D3748;
    border-radius: 6px;
    gridline-color: #23273A;
    selection-background-color: #70144c;
    selection-color: #FFFFFF;
}
QHeaderView::section {
    background-color: #1E2235;
    color: #CBD5E0;
    padding: 6px;
    border: none;
    font-weight: bold;
}
QProgressBar {
    border: 1px solid #2D3748;
    border-radius: 6px;
    text-align: center;
    background-color: #161824;
    color: #FFFFFF;
    font-weight: bold;
}
QProgressBar::chunk {
    background-color: #70144c;
    border-radius: 5px;
}
QCheckBox::indicator {
    width: 18px;
    height: 18px;
    border-radius: 4px;
    border: 1px solid #4A5568;
    background-color: #161824;
}
QCheckBox::indicator:checked {
    background-color: #70144c;
    border-color: #D53F8C;
}
"""


class ScanWorker(QThread):
    progress_signal = Signal(dict)
    item_scanned_signal = Signal(dict)
    finished_signal = Signal(dict)
    error_signal = Signal(str)
    ready_signal = Signal(dict)

    def __init__(self, inputs, recursive, hash_db_path, yara_paths,
                 fuzzy_db_path, ai_model_path, workers=4):
        super().__init__()
        self.inputs = inputs
        self.recursive = recursive
        self.hash_db_path = hash_db_path
        self.yara_paths = yara_paths
        self.fuzzy_db_path = fuzzy_db_path
        self.ai_model_path = ai_model_path
        self.workers = workers
        self.cancel_event = threading.Event()

    def cancel(self):
        self.cancel_event.set()

    def run(self):
        start = time.perf_counter()
        summary = dict(files=0, total=0, bytes=0, wall_seconds=0.0,
                       malicious=0, suspicious=0, clean=0, errors=0,
                       cancelled=False, engines=[])
        try:
            from ..cli import _paths
            scanner, engines = build_scanner(self.hash_db_path, self.yara_paths,
                                             self.fuzzy_db_path, self.ai_model_path)
            summary["engines"] = engines
            self.ready_signal.emit({"engines": engines})
            candidates = []
            warnings = []
            for path in _paths(self.inputs, self.recursive, None, lambda exc: warnings.append(str(exc))):
                if self.cancel_event.is_set():
                    break
                candidates.append(path)
            summary["walk_errors"] = warnings
            summary["total"] = len(candidates)
            for result in scanner.scan_many(candidates, workers=self.workers,
                                            cancel_event=self.cancel_event):
                if self.cancel_event.is_set():
                    break
                summary["files"] += 1
                summary["bytes"] += result.size or 0
                if result.status == "scanned":
                    key = {"malicious": "malicious", "suspicious": "suspicious",
                           "no_detection": "clean"}.get(result.verdict, "errors")
                else:
                    key = "errors"
                summary[key] += 1
                item = result.as_dict()
                item["engines_enabled"] = engines
                self.item_scanned_signal.emit(item)
                self.progress_signal.emit({
                    "current": summary["files"], "total": summary["total"],
                    "current_file": result.path, **{key: summary[key] for key in
                        ("malicious", "suspicious", "clean", "errors")},
                })
            summary["cancelled"] = self.cancel_event.is_set()
            summary["wall_seconds"] = round(time.perf_counter() - start, 3)
            self.finished_signal.emit(summary)
        except Exception as exc:
            self.error_signal.emit(f"{type(exc).__name__}: {exc}")


class MainWindow(QMainWindow):
    def __init__(self, storage_dir: Optional[Path] = None):
        super().__init__()
        self.setWindowTitle("PEGuard 杀毒软件 - 南开大学反病毒实验室 (Nankai Antivirus Lab)")
        self.resize(1180, 780)
        self.setMinimumSize(960, 640)

        self.quarantine_manager = QuarantineManager(storage_dir / "quarantine" if storage_dir else None)
        self.history_manager = HistoryManager(storage_dir / "history.db" if storage_dir else None)
        self.session_id = None
        self.scan_target = ""
        self.scan_started = 0.0
        self.last_progress = {}
        self.engine_readiness = {}
        self.scan_worker: Optional[ScanWorker] = None
        self.current_threats: list[dict] = []

        self._init_ui()
        self._load_defaults()

    def _init_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        main_layout = QVBoxLayout(central)
        main_layout.setContentsMargins(16, 16, 16, 16)
        main_layout.setSpacing(12)

        # Header Title Banner
        header = QFrame()
        header.setStyleSheet("background-color: #1A1C29; border: 1px solid #2D3748; border-radius: 8px; padding: 6px;")
        h_layout = QHBoxLayout(header)
        title_box = QVBoxLayout()
        title = QLabel("🛡️ PEGuard 杀毒防护系统")
        title.setStyleSheet("font-size: 20px; font-weight: bold; color: #FFFFFF;")
        subtitle = QLabel("南开大学 恶意代码分析与防治课程 · PE 多引擎扫描与证据记录 · 动态日志离线分析")
        subtitle.setStyleSheet("font-size: 12px; color: #A0AEC0;")
        title_box.addWidget(title)
        title_box.addWidget(subtitle)
        h_layout.addLayout(title_box)
        h_layout.addStretch()

        badge = QLabel("NKU 2026")
        badge.setStyleSheet("background-color: #70144c; color: white; padding: 4px 12px; border-radius: 4px; font-weight: bold;")
        h_layout.addWidget(badge)
        main_layout.addWidget(header)

        # Tabs
        self.tabs = QTabWidget()
        self.tab_scan = QWidget()
        self.tab_quarantine = QWidget()
        self.tab_engines = QWidget()
        self.tab_history = QWidget()
        self.tab_sigma = SigmaTab()

        self.tabs.addTab(self.tab_scan, "查杀中心")
        self.tabs.addTab(self.tab_quarantine, "隔离区")
        self.tabs.addTab(self.tab_engines, "引擎资源")
        self.tabs.addTab(self.tab_history, "历史记录")
        self.tabs.addTab(self.tab_sigma, "Sysmon 日志")
        self.tab_sigma.details_requested.connect(self._show_details_dialog)
        self.tab_sigma.export_requested.connect(
            lambda records: self._export_result_records(records, "sigma-results.jsonl", self))

        main_layout.addWidget(self.tabs)

        self._build_scan_tab()
        self._build_quarantine_tab()
        self._build_engines_tab()
        self._build_history_tab()

    def _build_scan_tab(self):
        layout = QVBoxLayout(self.tab_scan)
        layout.setSpacing(12)

        # Scan Config Card
        config_group = QGroupBox("扫描目标与配置 (Scan Options)")
        cg_layout = QVBoxLayout(config_group)

        # Path Selection
        path_row = QHBoxLayout()
        self.path_edit = QLineEdit()
        self.path_edit.setPlaceholderText("选择待扫描的 PE 文件或目录路径...")
        btn_browse_file = QPushButton("选择文件")
        btn_browse_file.setObjectName("SecondaryBtn")
        btn_browse_file.clicked.connect(self._browse_file)
        btn_browse_dir = QPushButton("选择文件夹")
        btn_browse_dir.setObjectName("SecondaryBtn")
        btn_browse_dir.clicked.connect(self._browse_dir)

        path_row.addWidget(self.path_edit)
        path_row.addWidget(btn_browse_file)
        path_row.addWidget(btn_browse_dir)
        cg_layout.addLayout(path_row)

        # Options Row
        opt_row = QHBoxLayout()
        self.chk_recursive = QCheckBox("递归子目录扫描 (Recursive)")
        self.chk_recursive.setChecked(True)
        self.chk_fuzzy = QCheckBox("启用模糊指纹候选检索 (SSDeep / TLSH)")
        self.chk_fuzzy.setChecked(True)
        self.chk_yara = QCheckBox("启用 YARA 静态规则库")
        self.chk_yara.setChecked(True)
        self.chk_ai = QCheckBox("启用 EMBER2024 AI 智能研判")
        self.chk_ai.setChecked(False)
        self.chk_auto_quarantine = QCheckBox("自动隔离高危恶意文件")
        self.chk_auto_quarantine.setChecked(False)

        opt_row.addWidget(self.chk_recursive)
        opt_row.addWidget(self.chk_fuzzy)
        opt_row.addWidget(self.chk_yara)
        opt_row.addWidget(self.chk_ai)
        opt_row.addWidget(self.chk_auto_quarantine)
        opt_row.addStretch()

        self.btn_scan = QPushButton("🚀 开始全面扫描")
        self.btn_scan.setMinimumWidth(140)
        self.btn_scan.clicked.connect(self._toggle_scan)
        opt_row.addWidget(self.btn_scan)

        cg_layout.addLayout(opt_row)
        layout.addWidget(config_group)

        # Progress and Counters Bar
        metric_frame = QFrame()
        metric_frame.setStyleSheet("background-color: #161824; border: 1px solid #2D3748; border-radius: 8px; padding: 10px;")
        mf_layout = QHBoxLayout(metric_frame)

        self.lbl_metric_total = QLabel("扫描文件: 0")
        self.lbl_metric_malicious = QLabel("恶意样本: 0")
        self.lbl_metric_malicious.setStyleSheet("color: #F7768E; font-weight: bold;")
        self.lbl_metric_suspicious = QLabel("可疑样本: 0")
        self.lbl_metric_suspicious.setStyleSheet("color: #E0AF68; font-weight: bold;")
        self.lbl_metric_clean = QLabel("未检出: 0")
        self.lbl_metric_clean.setStyleSheet("color: #9ECE6A; font-weight: bold;")
        self.lbl_metric_speed = QLabel("耗时: 0.0s")

        mf_layout.addWidget(self.lbl_metric_total)
        mf_layout.addStretch()
        mf_layout.addWidget(self.lbl_metric_malicious)
        mf_layout.addStretch()
        mf_layout.addWidget(self.lbl_metric_suspicious)
        mf_layout.addStretch()
        mf_layout.addWidget(self.lbl_metric_clean)
        mf_layout.addStretch()
        mf_layout.addWidget(self.lbl_metric_speed)
        layout.addWidget(metric_frame)

        # Progress Bar & File status
        self.progress_bar = QProgressBar()
        self.progress_bar.setValue(0)
        self.progress_bar.setFixedHeight(18)
        layout.addWidget(self.progress_bar)

        self.lbl_current_file = QLabel("等待扫描...")
        self.lbl_current_file.setStyleSheet("color: #718096; font-size: 11px;")
        layout.addWidget(self.lbl_current_file)

        # Results Table
        self.table_results = QTableWidget()
        self.table_results.setColumnCount(7)
        self.table_results.setHorizontalHeaderLabels([
            "文件名", "判定结论 (Verdict)", "风险分 (0–100)", "威胁等级", "检出原因与证据", "文件大小", "完整路径"
        ])
        header = self.table_results.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.Interactive)
        for column, width in enumerate((155, 128, 110, 90, 250, 105, 180)):
            self.table_results.setColumnWidth(column, width)
        header.setSectionResizeMode(4, QHeaderView.Stretch)
        self.alerts_only = QCheckBox("仅显示告警和未完成项")
        self.alerts_only.toggled.connect(self._filter_results)
        layout.addWidget(self.alerts_only)
        self.table_results.itemDoubleClicked.connect(self._show_result_details)
        layout.addWidget(self.table_results)

        # Bottom Action Bar
        action_bar = QHBoxLayout()
        btn_isolate_selected = QPushButton("🔒 隔离选中威胁")
        btn_isolate_selected.setObjectName("DangerBtn")
        btn_isolate_selected.clicked.connect(self._isolate_selected_result)
        btn_details = QPushButton("📄 查看证据链详情")
        btn_details.setObjectName("SecondaryBtn")
        btn_details.clicked.connect(self._show_selected_details)
        self.btn_export_results = QPushButton("导出扫描结果")
        self.btn_export_results.setEnabled(False)
        self.btn_export_results.clicked.connect(self._export_results)
        self.btn_clear_results = QPushButton("清空表格")
        self.btn_clear_results.setObjectName("SecondaryBtn")
        self.btn_clear_results.clicked.connect(self._clear_results)

        action_bar.addWidget(btn_isolate_selected)
        action_bar.addWidget(btn_details)
        action_bar.addWidget(self.btn_export_results)
        action_bar.addStretch()
        action_bar.addWidget(self.btn_clear_results)
        layout.addLayout(action_bar)

    def _build_quarantine_tab(self):
        layout = QVBoxLayout(self.tab_quarantine)

        top_bar = QHBoxLayout()
        lbl_info = QLabel("已隔离文件以混淆封装保存，可防止直接误触执行；恢复前请核对检测证据：")
        lbl_info.setStyleSheet("color: #CBD5E0; font-weight: bold;")
        top_bar.addWidget(lbl_info)
        top_bar.addStretch()

        btn_refresh = QPushButton("刷新列表")
        btn_refresh.setObjectName("SecondaryBtn")
        btn_refresh.clicked.connect(self._refresh_quarantine_list)
        top_bar.addWidget(btn_refresh)
        layout.addLayout(top_bar)

        self.table_quarantine = QTableWidget()
        self.table_quarantine.setColumnCount(6)
        self.table_quarantine.setHorizontalHeaderLabels([
            "隔离ID", "原始文件名", "威胁等级", "检出原因", "隔离时间 (UTC)", "原始完整路径"
        ])
        self.table_quarantine.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table_quarantine.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table_quarantine.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.table_quarantine.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        self.table_quarantine.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeToContents)
        self.table_quarantine.horizontalHeader().setSectionResizeMode(5, QHeaderView.Interactive)
        layout.addWidget(self.table_quarantine)

        quar_action_bar = QHBoxLayout()
        btn_restore = QPushButton("♻️ 还原至原路径")
        btn_restore.clicked.connect(self._restore_quarantined)
        btn_restore_as = QPushButton("还原到指定位置...")
        btn_restore_as.setObjectName("SecondaryBtn")
        btn_restore_as.clicked.connect(self._restore_quarantined_as)
        btn_delete_quar = QPushButton("🗑️ 永久删除封装")
        btn_delete_quar.setObjectName("DangerBtn")
        btn_delete_quar.clicked.connect(self._delete_quarantined)
        btn_clear_vault = QPushButton("清空整个隔离区")
        btn_clear_vault.setObjectName("SecondaryBtn")
        btn_clear_vault.clicked.connect(self._clear_vault)

        quar_action_bar.addWidget(btn_restore)
        quar_action_bar.addWidget(btn_restore_as)
        quar_action_bar.addWidget(btn_delete_quar)
        quar_action_bar.addStretch()
        quar_action_bar.addWidget(btn_clear_vault)
        layout.addLayout(quar_action_bar)

    def _build_engines_tab(self):
        layout = QVBoxLayout(self.tab_engines)

        grid = QGridLayout()

        # Engine 1: Exact Hash
        box_hash = QGroupBox("1. 精确哈希匹配引擎 (SHA-256)")
        bh_layout = QVBoxLayout(box_hash)
        self.lbl_hash_status = QLabel("等待验证")
        self.edit_hash_path = QLineEdit(str(PROJECT_ROOT / "rules/hashes/malware_hashes.json"))
        self.chk_hash = QCheckBox("启用 SHA-256 库")
        self.chk_hash.setChecked(True)
        bh_layout.addWidget(self.chk_hash)
        bh_layout.addWidget(self.lbl_hash_status)
        bh_layout.addWidget(self.edit_hash_path)
        grid.addWidget(box_hash, 0, 0)

        # Engine 2: Fuzzy Hashes
        box_fuzzy = QGroupBox("2. 模糊指纹快速候选检索 (SSDeep & TLSH)")
        bf_layout = QVBoxLayout(box_fuzzy)
        self.lbl_fuzzy_status = QLabel("等待验证")
        self.edit_fuzzy_path = QLineEdit(str(PROJECT_ROOT / "rules/fuzzy/fuzzy_signatures.json"))
        bf_layout.addWidget(self.lbl_fuzzy_status)
        bf_layout.addWidget(self.edit_fuzzy_path)
        grid.addWidget(box_fuzzy, 0, 1)

        # Engine 3: YARA Rules
        box_yara = QGroupBox("3. 静态特征与威胁规则库 (YARA)")
        by_layout = QVBoxLayout(box_yara)
        self.lbl_yara_status = QLabel("等待验证")
        self.yara_group_checks = {
            "builtin": QCheckBox("内置实验规则"),
            "course": QCheckBox("课程自编规则"),
            "public": QCheckBox("公开规则 (Signature-Base)"),
        }
        self.yara_group_checks["builtin"].setChecked(True)
        self.yara_group_checks["public"].setChecked(True)
        for checkbox in self.yara_group_checks.values():
            by_layout.addWidget(checkbox)
            checkbox.toggled.connect(self._refresh_engine_status)
        self.edit_yara_path = QLineEdit()
        self.edit_yara_path.setPlaceholderText("附加规则文件，多个路径用分号隔开")
        by_layout.addWidget(self.lbl_yara_status)
        by_layout.addWidget(self.edit_yara_path)
        grid.addWidget(box_yara, 1, 0)

        # Engine 4: AI Model
        box_ai = QGroupBox("4. 机器学习恶意代码分类 (EMBER2024 LightGBM)")
        ba_layout = QVBoxLayout(box_ai)
        self.lbl_ai_status = QLabel("等待验证")
        self.edit_ai_path = QLineEdit(str(PROJECT_ROOT / "models/ember-pe.txt"))
        ba_layout.addWidget(self.lbl_ai_status)
        ba_layout.addWidget(self.edit_ai_path)
        grid.addWidget(box_ai, 1, 1)

        layout.addLayout(grid)

        # Dynamic Engine Info
        box_dynamic = QGroupBox("5. Sysmon 离线日志匹配 (Sigma)")
        bd_layout = QVBoxLayout(box_dynamic)
        self.lbl_sigma_status = QLabel("等待验证")
        bd_layout.addWidget(self.lbl_sigma_status)
        bd_layout.addWidget(QLabel("在“Sysmon 日志”页导入事件 XML。样本与进程树关联使用 correlate 命令。"))
        layout.addWidget(box_dynamic)
        btn_refresh = QPushButton("验证引擎资源")
        btn_refresh.clicked.connect(self._refresh_engine_status)
        layout.addWidget(btn_refresh)
        self.resource_buttons = []
        for edit, container in ((self.edit_hash_path, bh_layout), (self.edit_fuzzy_path, bf_layout),
                                (self.edit_yara_path, by_layout), (self.edit_ai_path, ba_layout)):
            button = QPushButton("浏览…")
            button.clicked.connect(lambda checked=False, target=edit: self._browse_resource(target))
            self.resource_buttons.append(button)
            container.addWidget(button)
            edit.editingFinished.connect(self._refresh_engine_status)
        for label in (self.lbl_hash_status, self.lbl_fuzzy_status, self.lbl_yara_status,
                      self.lbl_ai_status, self.lbl_sigma_status):
            label.setWordWrap(True)
        layout.addStretch()

    def _browse_resource(self, edit):
        if edit is self.edit_yara_path:
            files, _ = QFileDialog.getOpenFileNames(self, "选择附加规则", "", "YARA (*.yar *.yara)")
            value = ";".join(files)
        else:
            value, _ = QFileDialog.getOpenFileName(self, "选择引擎资源")
        if value:
            edit.setText(value)
            self._refresh_engine_status()

    def _build_history_tab(self):
        layout = QVBoxLayout(self.tab_history)

        top_row = QHBoxLayout()
        lbl_hist = QLabel("最近 30 次扫描会话")
        lbl_hist.setStyleSheet("color: #CBD5E0; font-weight: bold;")
        self.btn_history_results = QPushButton("查看结果")
        self.btn_history_results.setEnabled(False)
        self.btn_history_results.clicked.connect(self._show_history_results)
        btn_refresh_hist = QPushButton("刷新历史")
        btn_refresh_hist.setObjectName("SecondaryBtn")
        btn_refresh_hist.clicked.connect(self._refresh_history_list)
        top_row.addWidget(lbl_hist)
        top_row.addStretch()
        top_row.addWidget(self.btn_history_results)
        top_row.addWidget(btn_refresh_hist)
        layout.addLayout(top_row)

        self.table_history = QTableWidget()
        self.table_history.setColumnCount(9)
        self.table_history.setHorizontalHeaderLabels([
            "会话编号", "开始时间", "扫描路径", "已处理 / 候选", "恶意 / 可疑", "未检出", "耗时(秒)", "会话状态", "已启用引擎"
        ])
        self.table_history.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table_history.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table_history.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table_history.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table_history.itemSelectionChanged.connect(
            lambda: self.btn_history_results.setEnabled(bool(self.table_history.selectedItems())))
        self.table_history.itemDoubleClicked.connect(self._show_history_results)
        layout.addWidget(self.table_history)

    def _load_defaults(self):
        self._refresh_engine_status()
        self._refresh_quarantine_list()
        self._refresh_history_list()

    def _browse_file(self):
        file_path, _ = QFileDialog.getOpenFileName(self, "选择待扫描 PE 文件", "", "PE Executables (*.exe *.dll *.sys *.scr);;All Files (*)")
        if file_path:
            self.path_edit.setText(file_path)

    def _browse_dir(self):
        dir_path = QFileDialog.getExistingDirectory(self, "选择待扫描目录")
        if dir_path:
            self.path_edit.setText(dir_path)

    def _toggle_scan(self):
        if self.scan_worker and self.scan_worker.isRunning():
            self.scan_worker.cancel()
            self.btn_scan.setText("正在停止...")
            self.btn_scan.setEnabled(False)
            return

        target_str = self.path_edit.text().strip()
        if not target_str:
            QMessageBox.warning(self, "提示", "请先选择待扫描的文件或目录！")
            return
        target_path = Path(target_str)
        if not target_path.exists():
            QMessageBox.warning(self, "错误", f"指定的目标路径不存在：{target_path}")
            return

        try:
            hash_db = resource_path(self.edit_hash_path.text()) if self.chk_hash.isChecked() else None
            fuzzy_db = resource_path(self.edit_fuzzy_path.text()) if self.chk_fuzzy.isChecked() else None
            ai_path = resource_path(self.edit_ai_path.text()) if self.chk_ai.isChecked() else None
            yara_list = self._selected_yara_paths() if self.chk_yara.isChecked() else []
            if self.chk_yara.isChecked() and not yara_list:
                raise ValueError("启用 YARA 时必须提供规则文件")
            for path in [hash_db, fuzzy_db, ai_path, *yara_list]:
                if path is not None and not path.is_file():
                    raise ValueError(f"已启用引擎的资源不存在：{path}")
        except Exception as exc:
            QMessageBox.critical(self, "引擎配置错误", str(exc))
            return

        self.table_results.setRowCount(0)
        self.current_threats.clear()
        self.progress_bar.setValue(0)
        self.lbl_metric_total.setText("扫描文件: 0")
        self.lbl_metric_malicious.setText("恶意样本: 0")
        self.lbl_metric_suspicious.setText("可疑样本: 0")
        self.lbl_metric_clean.setText("未检出: 0")
        self.lbl_metric_speed.setText("耗时: 0.0s")
        self.lbl_current_file.setText("正在加载已选引擎...")
        self.btn_scan.setText("⏹ 停止扫描")
        self.btn_scan.setObjectName("DangerBtn")
        self.btn_scan.setStyle(self.btn_scan.style())
        self.last_progress = {}
        self.scan_target = str(target_path.absolute())
        self.scan_started = time.perf_counter()
        self.session_id = f"SCAN-{uuid_hex()}"
        try:
            self.history_manager.start_session(self.session_id, self.scan_target, [])
        except Exception as exc:
            self._history_error(exc)
        self._set_scan_controls(False)
        self.scan_worker = ScanWorker(
            inputs=[target_path], recursive=self.chk_recursive.isChecked(),
            hash_db_path=hash_db, yara_paths=yara_list,
            fuzzy_db_path=fuzzy_db, ai_model_path=ai_path,
        )
        self.scan_worker.ready_signal.connect(self._on_engines_ready)
        self.scan_worker.progress_signal.connect(self._on_scan_progress)
        self.scan_worker.item_scanned_signal.connect(self._on_item_scanned)
        self.scan_worker.finished_signal.connect(self._on_scan_finished)
        self.scan_worker.error_signal.connect(self._on_scan_error)
        self.scan_worker.start()

    def _set_scan_controls(self, enabled):
        for widget in (self.path_edit, self.edit_hash_path, self.edit_fuzzy_path,
                       self.edit_yara_path, self.edit_ai_path, self.chk_recursive,
                       self.chk_fuzzy, self.chk_yara, self.chk_ai, self.chk_auto_quarantine,
                       self.btn_clear_results, self.chk_hash, *self.resource_buttons, *self.yara_group_checks.values()):
            widget.setEnabled(enabled)
        self.btn_export_results.setEnabled(enabled and bool(self.current_threats))

    def _selected_yara_paths(self):
        groups = [group for group, checkbox in self.yara_group_checks.items() if checkbox.isChecked()]
        paths = [resource_path(value) for value in self.edit_yara_path.text().split(";") if value.strip()]
        return select_yara_paths(groups, paths)

    def _refresh_engine_status(self):
        resources = {
            "sha256": (self.lbl_hash_status, self.edit_hash_path.text()),
            "fuzzy": (self.lbl_fuzzy_status, self.edit_fuzzy_path.text()),
            "yara": (self.lbl_yara_status, self.edit_yara_path.text()),
            "ai": (self.lbl_ai_status, self.edit_ai_path.text()),
        }
        for name, (label, value) in resources.items():
            try:
                paths = (self._selected_yara_paths() if name == "yara"
                         else [resource_path(v) for v in value.split(";") if v.strip()])
                engine = load_engine(name, paths)
                if name == "sha256":
                    status = f"资源验证通过：{len(engine)} 条哈希（标签来源待核验）"
                elif name == "fuzzy":
                    status = f"资源验证通过：{len(engine.signatures)} 条指纹（标签来源待核验）"
                elif name == "yara":
                    status = f"编译通过：{len(list(engine))} 条规则 / {len(paths)} 个文件"
                else:
                    status = f"模型加载通过；阈值 {engine.threshold:.4f}（误报率须实测）"
                label.setText(status)
                label.setToolTip("")
                self.engine_readiness[name] = True
            except Exception as exc:
                label.setText("尚未就绪：" + str(exc)[:100])
                label.setToolTip(str(exc))
                self.engine_readiness[name] = False
        try:
            from ..sigma_events import load_sigma_rules
            rules = load_sigma_rules(builtin_sigma_paths())
            self.lbl_sigma_status.setText(f"内置 Sigma 规则加载通过：{len(rules)} 条")
        except Exception as exc:
            self.lbl_sigma_status.setText(f"Sigma 加载失败：{exc}")

    def _history_error(self, exc):
        self.session_id = None
        QMessageBox.warning(self, "历史记录写入失败", f"本次审计记录未完整保存：{exc}")

    def _on_engines_ready(self, data):
        if self.session_id:
            try:
                self.history_manager.set_engines(self.session_id, data["engines"])
            except Exception as exc:
                self._history_error(exc)

    def _finish_history(self, summary, status):
        if not self.session_id:
            return
        try:
            self.history_manager.finish_session(
                self.session_id, summary.get("total", 0),
                summary.get("files", 0) - summary.get("errors", 0),
                summary.get("malicious", 0), summary.get("suspicious", 0),
                summary.get("clean", 0), summary.get("errors", 0),
                summary.get("wall_seconds", 0.0), status=status, results=self.current_threats,
            )
            self.session_id = None
            self._refresh_history_list()
        except Exception as exc:
            self._history_error(exc)

    def _on_scan_progress(self, data: dict):
        self.last_progress = data.copy()
        current = data["current"]
        total = data["total"]
        pct = int((current / total) * 100) if total > 0 else 0
        self.progress_bar.setValue(pct)
        self.lbl_current_file.setText(f"正在扫描 ({current}/{total}): {data['current_file']}")
        self.lbl_metric_total.setText(f"扫描文件: {current}/{total}")
        self.lbl_metric_malicious.setText(f"恶意样本: {data['malicious']}")
        self.lbl_metric_suspicious.setText(f"可疑样本: {data['suspicious']}")
        self.lbl_metric_clean.setText(f"未检出: {data['clean']}")

    def _filter_results(self, enabled):
        for row, item in enumerate(self.current_threats):
            self.table_results.setRowHidden(row, enabled and item.get("verdict") == "no_detection")

    def _on_item_scanned(self, item: dict):
        self.current_threats.append(item)
        verdict = item.get("verdict", "unknown")

        row = self.table_results.rowCount()
        self.table_results.insertRow(row)
        self.table_results.setRowHidden(row, self.alerts_only.isChecked() and verdict == "no_detection")

        path_obj = Path(item["path"])
        name_item = QTableWidgetItem(path_obj.name)

        verdict_item = QTableWidgetItem(verdict.upper())
        if verdict == "malicious":
            verdict_item.setForeground(QColor("#F7768E"))
            verdict_item.setFont(QFont("Segoe UI", 9, QFont.Bold))
        elif verdict == "suspicious":
            verdict_item.setForeground(QColor("#E0AF68"))
            verdict_item.setFont(QFont("Segoe UI", 9, QFont.Bold))
        elif verdict == "no_detection":
            verdict_item.setForeground(QColor("#9ECE6A"))
        else:
            verdict_item.setForeground(QColor("#A0AEC0"))

        score_val = item.get("threat_score")
        score_text = f"{score_val * 100:.1f}" if score_val is not None else "--"
        score_item = QTableWidgetItem(score_text)

        sev = item.get("severity") or ("未检出" if verdict == "no_detection" else "Unknown")
        sev_item = QTableWidgetItem(sev.capitalize())

        reason = self._result_reason(item)
        reason_item = QTableWidgetItem(reason)

        size_kb = f"{(item.get('size') or 0) / 1024:.1f} KB"
        size_item = QTableWidgetItem(size_kb)

        full_path_item = QTableWidgetItem(item["path"])

        self.table_results.setItem(row, 0, name_item)
        self.table_results.setItem(row, 1, verdict_item)
        self.table_results.setItem(row, 2, score_item)
        self.table_results.setItem(row, 3, sev_item)
        self.table_results.setItem(row, 4, reason_item)
        self.table_results.setItem(row, 5, size_item)
        self.table_results.setItem(row, 6, full_path_item)

        # Auto-quarantine if requested
        if self.chk_auto_quarantine.isChecked() and verdict == "malicious" and item.get("status") == "scanned":
            try:
                self.quarantine_manager.quarantine_file(
                    Path(item["path"]),
                    reason=reason,
                    verdict=verdict,
                    threat_score=item.get("threat_score") or 1.0,
                    delete_original=True,
                    expected_sha256=item["sha256"],
                )
                self._refresh_quarantine_list()
            except Exception as exc:
                item["quarantine_error"] = str(exc)
                reason_item.setText(f"{reason}; 隔离失败：{exc}")

    @staticmethod
    def _result_reason(item):
        if item.get("status") == "partial_scan":
            return "部分扫描（AI 超限）：" + (item.get("summary_reason") or "未完成判定")
        if item.get("status") == "scanned":
            return item.get("summary_reason") or "未命中规则"
        return f"{item.get('status', 'unknown')}：{item.get('error') or '扫描未完成'}"

    def _on_scan_finished(self, summary: dict):
        self.btn_scan.setText("🚀 开始全面扫描")
        self.btn_scan.setObjectName("")
        self.btn_scan.setEnabled(True)
        self.btn_scan.setStyle(self.btn_scan.style())
        self._set_scan_controls(True)
        cancelled = summary.get("cancelled", False)
        if not cancelled:
            self.progress_bar.setValue(100)
        state = "扫描已取消" if cancelled else "扫描完成"
        self.lbl_current_file.setText(
            f"{state}；已处理 {summary['files']}/{summary['total']}，异常或跳过 {summary['errors']}。")
        self.lbl_metric_speed.setText(f"耗时: {summary['wall_seconds']}s")
        warnings = summary.get("walk_errors", [])
        if warnings and not cancelled:
            state = "部分目录无法读取"
            self.lbl_current_file.setText(f"{state}，详见扫描汇总")
        self._finish_history(summary, "cancelled" if cancelled else ("partial" if warnings else "completed"))
        failures = sum("quarantine_error" in item for item in self.current_threats)
        partial = sum(item.get("status") == "partial_scan" and item.get("verdict") in {"malicious", "suspicious"}
                      for item in self.current_threats)
        QMessageBox.information(
            self, state, f"{state}\n已处理: {summary['files']}/{summary['total']}\n"
            f"恶意: {summary['malicious']}；可疑: {summary['suspicious']}；未检出: {summary['clean']}\n"
            f"异常或跳过: {summary['errors']}；耗时: {summary['wall_seconds']} 秒\n"
            f"部分扫描告警: {partial}；自动隔离失败: {failures}；目录错误: {len(warnings)}\n"
            "未检出仅表示已启用引擎没有告警。" + ("\n" + warnings[0] if warnings else ""),
        )

    def _on_scan_error(self, err_msg: str):
        self.btn_scan.setText("🚀 开始全面扫描")
        self.btn_scan.setObjectName("")
        self.btn_scan.setEnabled(True)
        self.btn_scan.setStyle(self.btn_scan.style())
        self._set_scan_controls(True)
        self.lbl_current_file.setText("扫描失败；请检查引擎配置和异常信息。")
        summary = dict(self.last_progress)
        summary["files"] = summary.get("current", 0)
        summary["wall_seconds"] = round(time.perf_counter() - self.scan_started, 3)
        self._finish_history(summary, "failed")
        QMessageBox.critical(self, "扫描异常", f"扫描任务已中止：\n{err_msg}")

    def closeEvent(self, event):
        scanning = self.scan_worker is not None and self.scan_worker.isRunning()
        if scanning:
            self.scan_worker.cancel()
            self.lbl_current_file.setText("正在停止扫描，等待已运行的任务结束后可关闭窗口。")
        if self.tab_sigma.stop() or scanning:
            event.ignore()
            return
        event.accept()

    def _show_selected_details(self):
        row = self.table_results.currentRow()
        if row < 0 or row >= len(self.current_threats):
            QMessageBox.information(self, "提示", "请先在表格中选择一行！")
            return
        self._show_details_dialog(self.current_threats[row])

    def _show_result_details(self, item: QTableWidgetItem):
        row = item.row()
        if 0 <= row < len(self.current_threats):
            self._show_details_dialog(self.current_threats[row])

    def _show_details_dialog(self, data: dict, parent=None):
        dlg = QDialog(parent or self)
        title = data.get("rule_title") or Path(data.get("path") or data.get("file_path", "")).name
        dlg.setWindowTitle(f"证据链详情 - {title}")
        dlg.resize(680, 520)
        vbox = QVBoxLayout(dlg)

        text = QTextEdit()
        text.setReadOnly(True)
        text.setStyleSheet("background-color: #161824; color: #E2E8F0; font-family: Consolas, monospace; font-size: 12px;")
        text.setPlainText(json.dumps(data, ensure_ascii=False, indent=2))
        vbox.addWidget(text)

        btn_close = QPushButton("关闭")
        btn_close.clicked.connect(dlg.accept)
        vbox.addWidget(btn_close)
        dlg.exec()
        dlg.deleteLater()

    def _isolate_selected_result(self):
        row = self.table_results.currentRow()
        if row < 0 or row >= len(self.current_threats):
            QMessageBox.information(self, "提示", "请先选择需要隔离的威胁！")
            return
        item = self.current_threats[row]
        if item.get("status") != "scanned" or not item.get("sha256"):
            QMessageBox.warning(self, "隔离未执行", "需要成功扫描后的 SHA-256 才能核对文件身份。")
            return
        file_path = Path(item["path"])
        if not file_path.is_file():
            QMessageBox.warning(self, "提示", "该文件不存在或已被移除！")
            return

        reply = QMessageBox.question(
            self, "确认隔离",
            f"确定要将以下文件安全隔离到保险箱吗？\n\n{file_path}\n\n封装完整性验证通过后删除原文件；此操作不等于安全擦除。",
            QMessageBox.Yes | QMessageBox.No
        )
        if reply == QMessageBox.Yes:
            try:
                rec = self.quarantine_manager.quarantine_file(
                    file_path,
                    reason=item.get("summary_reason") or "Manual quarantine from GUI",
                    verdict=item.get("verdict", "malicious"),
                    threat_score=item.get("threat_score") or 1.0,
                    delete_original=True,
                    expected_sha256=item["sha256"],
                )
                self._refresh_quarantine_list()
                QMessageBox.information(self, "成功", f"文件已成功隔离！\n隔离编号: {rec.quarantine_id}")
            except Exception as exc:
                QMessageBox.critical(self, "隔离失败", f"隔离过程出错：{exc}")

    def _clear_results(self):
        self.table_results.setRowCount(0)
        self.current_threats.clear()
        self.btn_export_results.setEnabled(False)

    def _export_results(self):
        if not self.current_threats or (self.scan_worker and self.scan_worker.isRunning()):
            return
        self._export_result_records(self.current_threats, "scan-results.jsonl", self)

    @staticmethod
    def _export_result_records(records, default_name, parent):
        selected, _ = QFileDialog.getSaveFileName(parent, "导出 JSONL", default_name,
                                                  "JSON Lines (*.jsonl)",
                                                  options=QFileDialog.Option.DontConfirmOverwrite)
        if not selected:
            return
        destination = Path(selected)
        if not destination.suffix:
            destination = destination.with_suffix(".jsonl")
        try:
            with destination.open("x", encoding="utf-8", newline="\n") as output:
                for item in records:
                    output.write(json.dumps(item, ensure_ascii=False) + "\n")
        except FileExistsError:
            QMessageBox.warning(parent, "导出失败", "所选文件已存在，请选择新文件名。")
        except OSError as exc:
            QMessageBox.critical(parent, "导出失败", str(exc))
        else:
            QMessageBox.information(parent, "导出完成", f"已写入 {len(records)} 条记录。\n{destination}")

    # --- Quarantine Tab Handlers ---
    def _refresh_quarantine_list(self):
        try:
            records = self.quarantine_manager.list_all()
        except Exception as exc:
            QMessageBox.critical(self, "隔离区读取失败", str(exc))
            return
        self.table_quarantine.setRowCount(0)
        for r in records:
            row = self.table_quarantine.rowCount()
            self.table_quarantine.insertRow(row)
            self.table_quarantine.setItem(row, 0, QTableWidgetItem(r.quarantine_id))
            self.table_quarantine.setItem(row, 1, QTableWidgetItem(r.file_name))
            sev_item = QTableWidgetItem(r.verdict.upper())
            sev_item.setForeground(QColor("#F7768E") if r.verdict == "malicious" else QColor("#E0AF68"))
            self.table_quarantine.setItem(row, 2, sev_item)
            self.table_quarantine.setItem(row, 3, QTableWidgetItem(r.reason))
            self.table_quarantine.setItem(row, 4, QTableWidgetItem(r.quarantine_time[:19]))
            self.table_quarantine.setItem(row, 5, QTableWidgetItem(r.original_path))

    def _restore_quarantined(self):
        row = self.table_quarantine.currentRow()
        if row < 0:
            QMessageBox.information(self, "提示", "请选择要恢复的文件！")
            return
        qid = self.table_quarantine.item(row, 0).text()
        try:
            dest = self.quarantine_manager.restore_file(qid, overwrite=False)
            self._refresh_quarantine_list()
            QMessageBox.information(self, "恢复成功", f"文件已成功恢复至原始路径：\n{dest}")
        except FileExistsError:
            reply = QMessageBox.question(self, "目标已存在", "原始位置已有同名文件存在，是否覆盖？", QMessageBox.Yes | QMessageBox.No)
            if reply == QMessageBox.Yes:
                try:
                    dest = self.quarantine_manager.restore_file(qid, overwrite=True)
                    self._refresh_quarantine_list()
                    QMessageBox.information(self, "恢复成功", f"文件已成功覆盖恢复：\n{dest}")
                except Exception as exc:
                    QMessageBox.critical(self, "恢复失败", str(exc))
        except Exception as exc:
            QMessageBox.critical(self, "恢复失败", f"恢复出错：{exc}")

    def _restore_quarantined_as(self):
        row = self.table_quarantine.currentRow()
        if row < 0:
            QMessageBox.information(self, "提示", "请选择要恢复的文件！")
            return
        qid = self.table_quarantine.item(row, 0).text()
        dest_str, _ = QFileDialog.getSaveFileName(self, "恢复文件至指定位置", self.table_quarantine.item(row, 1).text())
        if dest_str:
            try:
                dest = self.quarantine_manager.restore_file(qid, Path(dest_str), overwrite=True)
                self._refresh_quarantine_list()
                QMessageBox.information(self, "恢复成功", f"文件已成功恢复至：\n{dest}")
            except Exception as exc:
                QMessageBox.critical(self, "恢复失败", f"恢复出错：{exc}")

    def _delete_quarantined(self):
        row = self.table_quarantine.currentRow()
        if row < 0:
            QMessageBox.information(self, "提示", "请选择要彻底删除的文件！")
            return
        qid = self.table_quarantine.item(row, 0).text()
        reply = QMessageBox.question(self, "确认删除", f"确定永久删除隔离封装 {qid} 吗？\n此操作不可逆！", QMessageBox.Yes | QMessageBox.No)
        if reply == QMessageBox.Yes:
            try:
                self.quarantine_manager.delete_record(qid)
                self._refresh_quarantine_list()
            except Exception as exc:
                QMessageBox.critical(self, "隔离区删除失败", str(exc))

    def _clear_vault(self):
        reply = QMessageBox.question(self, "确认清空", "确定清空整个隔离区吗？所有被隔离的样本都将被永久清除！", QMessageBox.Yes | QMessageBox.No)
        if reply == QMessageBox.Yes:
            try:
                count = self.quarantine_manager.clear_all()
                self._refresh_quarantine_list()
                QMessageBox.information(self, "完成", f"已删除 {count} 个隔离封装。")
            except Exception as exc:
                self._refresh_quarantine_list()
                QMessageBox.critical(self, "隔离区清空失败", str(exc))

    # --- History Tab Handlers ---
    def _refresh_history_list(self):
        try:
            sessions = self.history_manager.list_sessions(30)
        except Exception as exc:
            QMessageBox.warning(self, "历史记录读取失败", str(exc))
            return
        self.table_history.setRowCount(0)
        for s in sessions:
            row = self.table_history.rowCount()
            self.table_history.insertRow(row)
            self.table_history.setItem(row, 0, QTableWidgetItem(s.session_id))
            self.table_history.setItem(row, 1, QTableWidgetItem(s.start_time[:19]))
            self.table_history.setItem(row, 2, QTableWidgetItem(s.target_path))
            processed = s.scanned_files + s.error_count
            self.table_history.setItem(row, 3, QTableWidgetItem(f"{processed} / {s.total_files}"))
            mal_item = QTableWidgetItem(f"{s.malicious_count} / {s.suspicious_count}")
            if s.malicious_count > 0:
                mal_item.setForeground(QColor("#F7768E"))
            self.table_history.setItem(row, 4, mal_item)
            self.table_history.setItem(row, 5, QTableWidgetItem(str(s.clean_count)))
            self.table_history.setItem(row, 6, QTableWidgetItem(f"{s.wall_seconds:.2f}s"))
            self.table_history.setItem(row, 7, QTableWidgetItem(s.status))
            self.table_history.setItem(row, 8, QTableWidgetItem(", ".join(s.engines_used)))

    def _show_history_results(self, selected=None):
        row = selected.row() if isinstance(selected, QTableWidgetItem) else self.table_history.currentRow()
        cell = self.table_history.item(row, 0)
        if cell is None:
            return
        session_id = cell.text()
        try:
            records = self.history_manager.get_session_results(session_id)
            summary_only = records is None
            if summary_only:
                records = self.history_manager.get_session_threats(session_id)
        except Exception as exc:
            QMessageBox.warning(self, "历史结果读取失败", str(exc))
            return

        dlg = QDialog(self)
        dlg.setWindowTitle(f"历史扫描结果 - {session_id}")
        dlg.resize(900, 550)
        layout = QVBoxLayout(dlg)
        description = (f"此会话只保存了摘要及 {len(records)} 条告警记录。" if summary_only
                       else f"本次已保存 {len(records)} 条文件结果。双击一行查看完整证据。")
        layout.addWidget(QLabel(description))
        table = QTableWidget(len(records), 4)
        table.setHorizontalHeaderLabels(["文件", "扫描状态", "判定", "结果说明"])
        header = table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.Interactive)
        header.setStretchLastSection(True)
        table.setColumnWidth(0, 260)
        table.setColumnWidth(1, 130)
        table.setColumnWidth(2, 130)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        for index, item in enumerate(records):
            path = item["file_path"] if summary_only else item["path"]
            status = "摘要记录" if summary_only else item["status"]
            reason = item["summary_reason"] if summary_only else self._result_reason(item)
            for col, value in enumerate((Path(path).name, status, item.get("verdict") or "—", reason)):
                cell = QTableWidgetItem(value or "")
                cell.setToolTip(path if col == 0 else value or "")
                table.setItem(index, col, cell)
        table.itemDoubleClicked.connect(lambda item: self._show_details_dialog(records[item.row()], dlg))
        layout.addWidget(table)
        buttons = QHBoxLayout()
        buttons.addStretch()
        export = QPushButton("导出 JSONL")
        export.setEnabled(bool(records) and not summary_only)
        export.clicked.connect(lambda: self._export_result_records(records, f"{session_id}.jsonl", dlg))
        buttons.addWidget(export)
        close = QPushButton("关闭")
        close.clicked.connect(dlg.accept)
        buttons.addWidget(close)
        layout.addLayout(buttons)
        dlg.exec()
        dlg.deleteLater()


def uuid_hex():
    import uuid
    return uuid.uuid4().hex[:8].upper()


def run_gui():
    app = QApplication(sys.argv)
    app.setStyleSheet(QSS_STYLE)
    window = MainWindow()
    window.show()
    return app.exec()
