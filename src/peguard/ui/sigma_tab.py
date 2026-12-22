"""Read-only Sysmon and Sigma workflow for the desktop interface."""

from pathlib import Path

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QThread, Qt, Signal
from PySide6.QtWidgets import (QAbstractItemView, QCheckBox, QFileDialog, QGroupBox, QHBoxLayout,
                               QHeaderView, QLabel, QLineEdit, QPushButton, QTableView, QVBoxLayout,
                               QWidget)

from ..engines import PROJECT_ROOT, resource_path
from ..sigma_events import iter_event_matches, iter_sysmon_xml, load_sigma_rules


def builtin_sigma_paths():
    return sorted((PROJECT_ROOT / "rules/sigma").glob("*.yml"))


class _MatchTable(QAbstractTableModel):
    columns = (("event_id", "事件 ID"), ("event_record_id", "记录号"), ("time_utc", "UTC 时间"),
               ("rule_title", "规则"), ("image", "进程映像"))

    def __init__(self, parent):
        super().__init__(parent)
        self.records = []

    def replace(self, records):
        self.beginResetModel()
        self.records = records
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.records)

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.columns)

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if index.isValid() and role in (Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.ToolTipRole):
            value = self.records[index.row()].get(self.columns[index.column()][0])
            return str(value) if value is not None else "—"
        return None

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return self.columns[section][1]
        return super().headerData(section, orientation, role)


class _SigmaWorker(QThread):
    progress = Signal(int)

    def __init__(self, xml_path, rule_paths, parent):
        super().__init__(parent)
        self.xml_path = xml_path
        self.rule_paths = rule_paths
        self.event_count = 0
        self.rule_count = 0
        self.records = []
        self.error = None
        self.cancelled = False

    def run(self):
        try:
            rules = load_sigma_rules(self.rule_paths)
            if not rules:
                raise ValueError("所选文件未加载到可用规则。")
            self.rule_count = len(rules)
            events = iter_sysmon_xml(self.xml_path, require_event_document=True,
                                     should_stop=self.isInterruptionRequested)
            for matches in iter_event_matches(events, rules):
                self.event_count += 1
                self.records.extend(matches)
                if self.event_count % 256 == 0:
                    self.progress.emit(self.event_count)
            self.cancelled = self.isInterruptionRequested()
        except Exception as exc:
            self.error = str(exc) or type(exc).__name__


class SigmaTab(QWidget):
    details_requested = Signal(dict)
    export_requested = Signal(object)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._worker = None
        self._extra_rules = []
        layout = QVBoxLayout(self)

        options = QGroupBox("Sysmon 日志与规则")
        settings = QVBoxLayout(options)
        xml_row = QHBoxLayout()
        xml_row.addWidget(QLabel("Sysmon XML"))
        self.log_path = QLineEdit()
        self.log_path.setPlaceholderText("选择已导出的事件 XML")
        xml_row.addWidget(self.log_path, 1)
        self.btn_browse_log = QPushButton("选择日志")
        self.btn_browse_log.clicked.connect(self._browse_log)
        xml_row.addWidget(self.btn_browse_log)
        settings.addLayout(xml_row)

        groups = QHBoxLayout()
        self.builtin = QCheckBox("内置 Sigma")
        self.builtin.setChecked(True)
        self.course = QCheckBox("课程 Sigma")
        groups.addWidget(self.builtin)
        groups.addWidget(self.course)
        groups.addStretch()
        settings.addLayout(groups)

        extra = QHBoxLayout()
        self.rule_display = QLineEdit()
        self.rule_display.setReadOnly(True)
        self.rule_display.setPlaceholderText("附加规则文件（可选）")
        extra.addWidget(self.rule_display, 1)
        self.btn_rules = QPushButton("选择 YAML")
        self.btn_rules.clicked.connect(self._browse_rules)
        extra.addWidget(self.btn_rules)
        self.btn_clear_rules = QPushButton("清空附件")
        self.btn_clear_rules.clicked.connect(lambda: self._set_extra_rules([]))
        extra.addWidget(self.btn_clear_rules)
        settings.addLayout(extra)
        layout.addWidget(options)

        controls = QHBoxLayout()
        self.status = QLabel("支持 Sysmon 事件 1、6、7、11、13。")
        self.status.setWordWrap(True)
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        controls.addWidget(self.status, 1)
        self.btn_run = QPushButton("匹配日志")
        self.btn_run.clicked.connect(self._run_or_cancel)
        controls.addWidget(self.btn_run)
        self.btn_export = QPushButton("导出 JSONL")
        self.btn_export.setEnabled(False)
        self.btn_export.clicked.connect(lambda: self.export_requested.emit(self.model.records))
        controls.addWidget(self.btn_export)
        layout.addLayout(controls)

        self.model = _MatchTable(self)
        self.table = QTableView()
        self.table.setModel(self.model)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.verticalHeader().hide()
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setStretchLastSection(True)
        for index, width in enumerate((75, 85, 195, 300)):
            self.table.setColumnWidth(index, width)
        self.table.doubleClicked.connect(self._show_match)
        layout.addWidget(self.table, 1)
        layout.addWidget(QLabel("双击命中行查看规则 ID 和进程 GUID。"))

    def _browse_log(self):
        selected, _ = QFileDialog.getOpenFileName(self, "选择 Sysmon XML", "", "XML 文件 (*.xml)")
        if selected:
            self.log_path.setText(selected)

    def _browse_rules(self):
        selected, _ = QFileDialog.getOpenFileNames(self, "选择 Sigma 规则", "", "YAML 文件 (*.yml *.yaml)")
        if selected:
            self._set_extra_rules([Path(path) for path in selected])

    def _set_extra_rules(self, paths):
        self._extra_rules = paths
        self.rule_display.setText(" · ".join(path.name for path in paths))
        self.rule_display.setToolTip("\n".join(map(str, paths)))

    def _show_match(self, index):
        if index.isValid():
            self.details_requested.emit(self.model.records[index.row()])

    def stop(self):
        if self._worker is None or not self._worker.isRunning():
            return False
        self._worker.requestInterruption()
        self.status.setText("正在停止匹配……")
        self.btn_run.setEnabled(False)
        return True

    def _run_or_cancel(self):
        if self._worker is not None:
            self.stop()
            return
        self.btn_export.setEnabled(False)
        self.model.replace([])
        try:
            xml_path = resource_path(self.log_path.text())
            readable = xml_path.is_file()
        except (ValueError, OSError):
            readable = False
        if not readable:
            self.status.setText("请选择可读取的 Sysmon XML 文件。")
            return
        rules = []
        for selected, available, name in (
            (self.builtin.isChecked(), builtin_sigma_paths(), "内置"),
            (self.course.isChecked(), sorted((PROJECT_ROOT / "rules/course/sigma").rglob("*.yml")), "课程"),
        ):
            if not selected:
                continue
            if not available:
                self.status.setText(f"找不到{name} Sigma 规则。")
                return
            rules.extend(available)
        rules.extend(self._extra_rules)
        paths = list(dict.fromkeys(path.resolve() for path in rules))
        if not paths:
            self.status.setText("请选择至少一组 Sigma 规则或一个 YAML 文件。")
            return

        self._set_running(True)
        self.status.setText("正在加载规则并读取日志……")
        self._worker = _SigmaWorker(xml_path, paths, self)
        self._worker.progress.connect(self._on_progress)
        self._worker.finished.connect(self._on_finished)
        self._worker.start()

    def _on_progress(self, count):
        if self.btn_run.isEnabled():
            self.status.setText(f"已读取 {count} 个 Sysmon 事件……")

    def _on_finished(self):
        worker = self._worker
        self._worker = None
        self._set_running(False)
        if worker.error is not None:
            self.status.setText(f"匹配失败：{worker.error}")
        elif worker.cancelled:
            self.status.setText(f"匹配已取消，已读取 {worker.event_count} 个 Sysmon 事件。")
        else:
            self.model.replace(worker.records)
            self.btn_export.setEnabled(True)
            self.status.setText(f"匹配完成 · 事件 {worker.event_count} 个 · 规则 {worker.rule_count} 条"
                                f" · 命中 {len(worker.records)} 条")
        worker.deleteLater()

    def _set_running(self, running):
        for widget in (self.log_path, self.btn_browse_log, self.builtin, self.course,
                       self.btn_rules, self.btn_clear_rules):
            widget.setEnabled(not running)
        self.btn_run.setText("停止匹配" if running else "匹配日志")
        self.btn_run.setEnabled(True)
