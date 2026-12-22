"""Reproduce correctness checks without malware, real models or VM operations."""

from datetime import datetime, timezone
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
from time import monotonic, sleep
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "results" / "stage1-2026-10-12"


def write_json(name, value):
    (OUTPUT / name).write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n",
                               encoding="utf-8")


def main():
    OUTPUT.mkdir(parents=True, exist_ok=True)
    temporary = OUTPUT / "tmp"
    temporary.mkdir(exist_ok=True)
    env = os.environ.copy()
    env.update(TEMP=str(temporary), TMP=str(temporary), TMPDIR=str(temporary),
               PYTHONUTF8="1", QT_QPA_PLATFORM="offscreen",
               PYTHONPATH=os.pathsep.join([str(ROOT / "src"), str(ROOT)]))
    summary = {"time_utc": datetime.now(timezone.utc).isoformat(),
               "scope": "synthetic correctness checks only; no detection or throughput benchmark"}
    for name, args in (
        ("tests", ["-m", "unittest", "discover", "-s", str(ROOT / "tests"), "-v"]),
        ("pip-check", ["-m", "pip", "check"]),
    ):
        result = subprocess.run([sys.executable, *args], cwd=ROOT, env=env,
            capture_output=True, text=True, encoding="utf-8", errors="replace")
        log = result.stdout + result.stderr
        (OUTPUT / f"{name}.log").write_text(log, encoding="utf-8")
        summary[name] = {"returncode": result.returncode}
        if name == "tests":
            count = re.search(r"Ran (\d+) tests", log)
            summary[name]["count"] = int(count.group(1)) if count else None
            summary[name]["skipped"] = sum("... skipped" in line for line in log.splitlines())
        if result.returncode:
            write_json("validation.json", summary)
            print(log)
            return result.returncode

    sys.path.insert(0, str(ROOT / "src"))
    from peguard.signatures import load_hash_db, load_yara_rules
    from peguard.fuzzy import FuzzyDatabase
    from peguard.sigma_events import load_sigma_rules
    yara_paths = sorted((ROOT / "rules/yara").glob("*.yar"))
    sigma_paths = sorted((ROOT / "rules/sigma").glob("*.yml"))
    summary["resources"] = {
        "sha256_entries": len(load_hash_db(ROOT / "rules/hashes/malware_hashes.json")),
        "fuzzy_entries": len(FuzzyDatabase.from_file(ROOT / "rules/fuzzy/fuzzy_signatures.json").signatures),
        "yara_rules": len(list(load_yara_rules(yara_paths))),
        "sigma_rules": len(load_sigma_rules(sigma_paths)),
        "real_ai_model_present": (ROOT / "models/ember-pe.txt").exists(),
    }
    summary["versions"] = {package: importlib.metadata.version(package) for package in
        ("yara-python", "py-tlsh", "ssdeep-wheel", "PySide6", "pySigma", "lightgbm", "thrember")}

    # Minimal format-gate fixture: deliberately incomplete/non-executable PE.
    data = bytearray(512)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    for offset, value in ((0x84, 0x8664), (0x86, 1), (0x94, 0xF0), (0x98, 0x20B)):
        struct.pack_into("<H", data, offset, value)
    with tempfile.TemporaryDirectory(dir=temporary) as directory:
        inputs = Path(directory) / "fixtures"
        inputs.mkdir()
        (inputs / "no-indicator.bin").write_bytes(data)
        (inputs / "upx-indicator.bin").write_bytes(data + b"UPX0 UPX1")
        scan_args = ["scan", str(inputs), "--recursive", "--workers", "2", "--hash-db",
            str(ROOT / "rules/hashes/malware_hashes.json"), "--fuzzy-db",
            str(ROOT / "rules/fuzzy/fuzzy_signatures.json"), "--output", str(OUTPUT / "scan.jsonl")]
        for path in yara_paths:
            scan_args.extend(["--yara-rule", str(path)])
        result = subprocess.run([sys.executable, "-m", "peguard", *scan_args], cwd=ROOT,
            env=env, capture_output=True, text=True, encoding="utf-8")
        (OUTPUT / "scan-cli.log").write_text(result.stdout + result.stderr, encoding="utf-8")
        if result.returncode:
            raise RuntimeError(result.stderr)
        records = [json.loads(line) for line in (OUTPUT / "scan.jsonl").read_text(encoding="utf-8").splitlines()]
        assert sorted(record["verdict"] for record in records) == ["no_detection", "suspicious"]
        assert all(record["status"] == "scanned" for record in records)
        summary["static_smoke"] = {"files": len(records), "verdicts": [r["verdict"] for r in records]}

        cases = [
            ("vssadmin.exe", "vssadmin delete shadows /all"),
            ("vssadmin.exe", "vssadmin list shadows"),
            ("powershell.exe", "powershell -enc harmless"),
            ("powershell.exe", "powershell -File benign.ps1"),
        ]
        fragments = [f'<Event><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID>'
            f'<EventRecordID>{i}</EventRecordID></System><EventData>'
            f'<Data Name="Image">C:\\Windows\\{image}</Data>'
            f'<Data Name="CommandLine">{escape(command)}</Data></EventData></Event>'
            for i, (image, command) in enumerate(cases)]
        events = OUTPUT / "synthetic-sysmon.xml"
        events.write_text("<Events>" + "".join(fragments) + "</Events>", encoding="utf-8")
        sigma_args = ["sigma-scan", "--events", str(events), "--output", str(OUTPUT / "sigma.jsonl")]
        for path in sigma_paths:
            sigma_args.extend(["--rule", str(path)])
        result = subprocess.run([sys.executable, "-m", "peguard", *sigma_args], cwd=ROOT,
            env=env, capture_output=True, text=True, encoding="utf-8")
        (OUTPUT / "sigma-cli.log").write_text(result.stdout + result.stderr, encoding="utf-8")
        if result.returncode:
            raise RuntimeError(result.stderr)
        matches = [json.loads(line) for line in (OUTPUT / "sigma.jsonl").read_text(encoding="utf-8").splitlines()]
        assert {match["event_record_id"] for match in matches} == {"0", "2"}
        summary["sigma_smoke"] = {"synthetic_events": 4, "matches": len(matches)}

        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        from PySide6.QtWidgets import QApplication
        from PySide6.QtGui import QFont, QFontDatabase
        from peguard.ui.app import MainWindow, QSS_STYLE
        application = QApplication.instance() or QApplication([])
        # The offscreen platform has no native Windows font discovery.
        font_dir = Path(os.environ.get("WINDIR", "C:/Windows")) / "Fonts"
        for name in ("msyh.ttc", "segoeui.ttf"):
            font = font_dir / name
            if font.is_file():
                QFontDatabase.addApplicationFont(str(font))
        application.setFont(QFont("Microsoft YaHei"))
        application.setStyleSheet(QSS_STYLE)
        window = MainWindow(storage_dir=Path(directory) / "gui-state")
        window.tabs.setCurrentIndex(2)
        window.show()
        application.processEvents()
        if not window.grab().save(str(OUTPUT / "gui-engines.png")):
            raise RuntimeError("GUI screenshot could not be saved")
        sigma_tab = window.tab_sigma
        window.tabs.setCurrentWidget(sigma_tab)
        sigma_tab.log_path.setText(str(events))
        sigma_tab.btn_run.click()
        deadline = monotonic() + 10
        while sigma_tab._worker is not None and monotonic() < deadline:
            application.processEvents()
            sleep(0.01)
        if sigma_tab._worker is not None:
            sigma_tab.stop()
            sigma_tab._worker.wait(5000)
            raise RuntimeError("GUI Sigma worker did not finish the synthetic smoke check")
        assert sigma_tab.model.records == matches and sigma_tab.btn_export.isEnabled(), sigma_tab.status.text()
        if not window.grab().save(str(OUTPUT / "gui-sigma.png")):
            raise RuntimeError("GUI Sigma screenshot could not be saved")
        summary["gui_sigma_smoke"] = {"matches_equal_to_cli": True, "matches": len(matches)}
        window.close()
    summary["source_sha256"] = {
        str(path.relative_to(ROOT)).replace("\\", "/"): hashlib.sha256(path.read_bytes()).hexdigest()
        for folder in ("src/peguard", "rules", "tests")
        for path in sorted((ROOT / folder).rglob("*"))
        if path.is_file() and path.suffix in {".py", ".yar", ".yml", ".json"}
    }
    write_json("validation.json", summary)
    print(json.dumps({key: value for key, value in summary.items() if key != "source_sha256"},
                     ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=OUTPUT)
    arguments = parser.parse_args()
    OUTPUT = arguments.output_dir.resolve()
    raise SystemExit(main())
