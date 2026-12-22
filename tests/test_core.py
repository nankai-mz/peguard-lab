import csv
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import struct
import tempfile
import unittest

from peguard.benchmark import evaluate
from peguard.cli import main
from peguard.pe import InvalidPE, identify_pe
from peguard.scanner import Scanner
from peguard.signatures import load_hash_db
from peguard.fuzzy import FuzzyMatch
from peguard.fusion import DecisionEngine


def minimal_pe() -> bytes:
    """Non-executable bytes with the header layout needed by the format gate."""
    data = bytearray(0x200)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", data, 0x84, 0x8664)
    struct.pack_into("<H", data, 0x86, 1)
    struct.pack_into("<H", data, 0x94, 0xF0)
    struct.pack_into("<H", data, 0x98, 0x20B)
    return bytes(data)


class ScannerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.pe = self.root / "sample.exe"
        self.pe.write_bytes(minimal_pe())

    def test_pe_format_and_clean_scan(self):
        info = identify_pe(self.pe)
        self.assertEqual((info.kind, info.machine, info.sections), ("PE32+", 0x8664, 1))
        result = Scanner().scan(self.pe)
        self.assertEqual((result.status, result.verdict), ("scanned", "no_detection"))
        self.assertEqual(result.sha256, hashlib.sha256(minimal_pe()).hexdigest())

    def test_exact_hash_match(self):
        digest = hashlib.sha256(minimal_pe()).hexdigest()
        database = self.root / "hashes.json"
        database.write_text(json.dumps({"schema_version": 1, "signatures": {digest: "test-fixture"}}), encoding="utf-8")
        result = Scanner(hash_db=load_hash_db(database)).scan(self.pe)
        self.assertEqual(result.verdict, "malicious")
        self.assertEqual(result.evidence[0].name, "test-fixture")

    @unittest.skipUnless(importlib.util.find_spec("yara"), "yara-python is not installed")
    def test_scan_public_group_keeps_attribution_for_same_named_rules(self):
        self.pe.write_bytes(minimal_pe() + b"\\AsusShellCode\\Release\0")
        custom = self.root / "local.yar"
        custom.write_text('rule MAL_APT_Operation_ShadowHammer_MalSetup { condition: true }', encoding="utf-8")
        output = self.root / "scan.jsonl"
        with redirect_stderr(io.StringIO()):
            status = main(["scan", str(self.pe), "--yara-group", "public", "--yara-rule", str(custom),
                           "--output", str(output)])
        self.assertEqual(status, 0)
        hits = json.loads(output.read_text(encoding="utf-8"))["evidence"]
        groups = {hit["rule_group"]: hit for hit in hits}
        self.assertEqual(set(groups), {"public", "custom"})
        public, local = groups["public"], groups["custom"]
        self.assertEqual(public["name"], local["name"])
        self.assertNotEqual(public["namespace"], local["namespace"])
        self.assertEqual(public["author"], "Florian Roth (Nextron Systems)")
        self.assertIn("/a09dc48ba4078e10d725169e860ef6a7fa598d79/", public["source_url"])
        self.assertEqual(public["rule_file_sha256"], hashlib.sha256(Path(public["rule_file"]).read_bytes()).hexdigest())

    def test_scanner_and_fusion_agree_on_fuzzy_levels(self):
        from unittest.mock import Mock
        matches = [FuzzyMatch(engine, "id", "name", "fixture", "high", score, 99, "")
                   for engine, score in (("tlsh", 10), ("tlsh", 80), ("ssdeep", 90), ("ssdeep", 60))]
        database = Mock()
        database.match.return_value = matches
        decision = DecisionEngine()
        result = Scanner(fuzzy_db=database, decision_engine=decision).scan(self.pe)
        self.assertEqual(result.status, "scanned", result.error)
        self.assertEqual([ev.level for ev in result.evidence],
                         [decision.fuzzy_level(m.engine, m.score) for m in matches])

    def test_low_variation_input_retains_other_engine_results(self):
        digest = hashlib.sha256(minimal_pe()).hexdigest()
        result = Scanner(hash_db={digest: "synthetic fixture"}, fuzzy_hashes=True).scan(self.pe)
        self.assertEqual((result.status, result.verdict), ("scanned", "malicious"))
        self.assertEqual(result.sha256, digest)
        self.assertIsNone(result.tlsh)

    def test_cancel_event_stops_queued_scans(self):
        import threading
        from unittest.mock import Mock
        cancellation = threading.Event()
        scanner = Scanner()
        def first(path):
            cancellation.set()
            return scanner_result
        scanner_result = scanner.scan(self.pe)
        scanner.scan = Mock(side_effect=first)
        list(scanner.scan_many([self.pe] * 100, workers=1, cancel_event=cancellation))
        self.assertEqual(scanner.scan.call_count, 1)

    def test_cli_cancel_and_failure_persist_session_status(self):
        from unittest.mock import patch
        from peguard.history import HistoryManager
        for exception, status, expected_code in (
            (KeyboardInterrupt(), "cancelled", 130),
            (OSError("test failure"), "failed", 2),
        ):
            history = HistoryManager(self.root / f"{status}.db")
            with patch("peguard.cli.HistoryManager", return_value=history), patch(
                    "peguard.cli.Scanner.scan_many", side_effect=exception), redirect_stderr(io.StringIO()):
                code = main(["scan", str(self.pe), "--record-history",
                             "--output", str(self.root / f"{status}.jsonl")])
            self.assertEqual(code, expected_code)
            self.assertEqual(history.list_sessions()[0].status, status)

    def test_invalid_yara_is_a_clear_cli_error(self):
        rule = self.root / "invalid.yar"
        rule.write_text("not a yara rule", encoding="utf-8")
        errors = io.StringIO()
        with redirect_stderr(errors):
            code = main(["scan", str(self.pe), "--yara-rule", str(rule)])
        self.assertEqual(code, 2)
        self.assertIn("Invalid YARA rules", errors.getvalue())

    def test_all_shipped_yara_rules_have_synthetic_positive_and_negative_cases(self):
        from peguard.signatures import load_yara_rules
        project = Path(__file__).resolve().parents[1]
        rules = load_yara_rules(sorted((project / "rules/yara").glob("*.yar")))
        positives = {
            "Mimikatz_Credentials_Dump": b"sekurlsa::logonpasswords",
            "Suspicious_Process_Injection": b"VirtualAllocEx WriteProcessMemory CreateRemoteThread",
            "UPX_Compressed_PE": b"UPX0 UPX1",
            "Suspicious_Anti_Debug": b"IsDebuggerPresent CheckRemoteDebuggerPresent NtQueryInformationProcess",
            "Ransomware_Common_Strings": b"vssadmin.exe Delete Shadows",
            "WannaCry_Indicators": b"WNcry@2ol7 taskse.exe",
        }
        scanner = Scanner(yara_rules=rules)
        for name, payload in positives.items():
            with self.subTest(rule=name):
                self.pe.write_bytes(minimal_pe() + payload)
                result = scanner.scan(self.pe)
                self.assertEqual(result.status, "scanned")
                self.assertIn(name, [ev.name for ev in result.evidence])
                self.assertEqual(result.verdict, "suspicious")
        self.pe.write_bytes(minimal_pe() + b"benign synthetic negative fixture")
        self.assertEqual(scanner.scan(self.pe).evidence, [])

    @unittest.skipUnless(importlib.util.find_spec("yara"), "yara-python not installed")
    def test_real_course_yara_requires_all_markers_and_x86_pe(self):
        from peguard.signatures import load_yara_rules

        project = Path(__file__).resolve().parents[1]
        rules = load_yara_rules([project / "rules/course/yara/real_lab5.yar"])
        x86 = bytearray(minimal_pe())
        struct.pack_into("<H", x86, 0x84, 0x14C)
        struct.pack_into("<H", x86, 0x94, 0xE0)
        struct.pack_into("<H", x86, 0x98, 0x10B)
        samples = {
            "Lab5_HRTG_BeiGuo_Indicators": (
                br"software\microsoft\windows\CurrentVersion\Run\BeiGuo", b"explorer.exe", b"search?q=virus.exe",
            ),
            "Lab5_BUG32_Path_Indicators": (
                br"C:\bug32\jaq.vbs", br"C:\bug32\runner.vbs", br"C:\bug32\fst.msi",
            ),
            "Lab5_YHZLL_Syste2_Indicators": (
                br"software\microsoft\windows\CurrentVersion\Run\Syste2.exe", b"explorer.exe", b"taskmgr.exe",
            ),
            "Lab5_BossDaMajor_Path_Indicators": (
                br"\mrsmajor\Launcher.vbs", br"\mrsmajor\mrsmajorlauncher.vbs", br"\mrsmajor\mrsmjrgui.exe",
            ),
        }
        scanner = Scanner(yara_rules=rules)
        for rule, markers in samples.items():
            with self.subTest(rule=rule):
                self.pe.write_bytes(x86 + b"\0".join(markers))
                result = scanner.scan(self.pe)
                self.assertEqual(result.status, "scanned")
                self.assertEqual([ev.name for ev in result.evidence], [rule])
                self.assertEqual(result.verdict, "suspicious")
                for omitted in range(len(markers)):
                    self.pe.write_bytes(x86 + b"\0".join(markers[:omitted] + markers[omitted + 1:]))
                    self.assertFalse(scanner.scan(self.pe).evidence)
                self.pe.write_bytes(minimal_pe() + b"\0".join(markers))
                self.assertFalse(scanner.scan(self.pe).evidence)

    @unittest.skipUnless(importlib.util.find_spec("yara"), "yara-python not installed")
    def test_chapters_3_and_7_yara_require_the_recorded_string_combinations(self):
        from peguard.signatures import load_yara_rules

        directory = Path(__file__).resolve().parents[1] / "rules/course/yara"
        scanner = Scanner(yara_rules=load_yara_rules([directory / "chapter3.yar", directory / "chapter7.yar"]))
        x86 = bytearray(minimal_pe())
        struct.pack_into("<H", x86, 0x84, 0x14C)
        struct.pack_into("<H", x86, 0x94, 0xE0)
        struct.pack_into("<H", x86, 0x98, 0x10B)
        cases = {
            "PMA_Lab03_01_WinVMX_Indicators": (False, (b"VideoDriver", b"WinVMX32-", b"vmx32to64.exe")),
            "PMA_Lab03_02_IPRIP_DLL_Indicators": (True, (b"ServiceMain", b"installA", b"IPRIP")),
            "PMA_Lab03_03_Localization_Indicators": (False, (b"LOCALIZATION", br"\svchost.exe", b"SetThreadContext")),
            "PMA_Lab03_04_XPS_Indicators": (False, (
                br"SOFTWARE\Microsoft \XPS", b"DOWNLOAD", b"www.practicalmalwareanalysis.com",
            )),
            "PMA_Lab07_01_MalService_Indicators": (False, (
                b"MalService", b"StartServiceCtrlDispatcherA", b"www.malwareanalysisbook.com",
            )),
            "PMA_Lab07_02_BrowserPage_Indicators": (False, (
                "www.malwareanalysisbook.com/ad.html".encode("utf-16le"), b"CoCreateInstance",
            )),
            "PMA_Lab07_03_Companion_Indicators": (False, (
                br"\system32\kerne132.dll", b"Lab07-03.dll", b"FindFirstFileA",
            )),
        }
        for rule, (is_dll, markers) in cases.items():
            with self.subTest(rule=rule):
                struct.pack_into("<H", x86, 0x96, 0x2000 if is_dll else 0)
                self.pe.write_bytes(x86 + b"\0\0".join(markers))
                found = scanner.scan(self.pe)
                self.assertEqual(found.verdict, "suspicious")
                self.assertEqual([item.name for item in found.evidence], [rule])
                self.pe.write_bytes(x86 + b"\0\0".join(markers[1:]))
                self.assertFalse(scanner.scan(self.pe).evidence)

    def test_non_pe_is_not_clean(self):
        other = self.root / "text.exe"
        other.write_bytes(b"not a PE")
        with self.assertRaises(InvalidPE):
            identify_pe(other)
        result = Scanner().scan(other)
        self.assertEqual((result.status, result.verdict), ("not_pe", "unknown"))

    def test_yara_evidence_without_real_dependency(self):
        class Match:
            rule = "fixture_rule"
            meta = {"confidence": "high"}

        class Rules:
            def match(self, data, timeout):
                assert data[:2] == b"MZ" and timeout == 2
                return [Match()]

        result = Scanner(yara_rules=Rules(), yara_timeout=2).scan(self.pe)
        self.assertEqual((result.status, result.verdict), ("scanned", "suspicious"), result.error)
        self.assertEqual(result.evidence[0].name, "fixture_rule")

    @unittest.skipUnless(importlib.util.find_spec("yara"), "yara-python not installed")
    def test_real_yara_rule(self):
        from peguard.signatures import load_yara_rules

        rule = self.root / "fixture.yar"
        rule.write_text('rule fixture { strings: $a = "MZ" condition: $a at 0 }', encoding="utf-8")
        result = Scanner(yara_rules=load_yara_rules([rule])).scan(self.pe)
        self.assertEqual((result.status, result.verdict), ("scanned", "suspicious"), result.error)
        self.assertEqual(result.evidence[0].name, "fixture")

    @unittest.skipUnless(importlib.util.find_spec("ssdeep") and importlib.util.find_spec("tlsh"), "fuzzy libraries not installed")
    def test_fuzzy_hashes(self):
        self.pe.write_bytes(minimal_pe() + bytes((i * 73 + i // 17) % 256 for i in range(4096)))
        result = Scanner(fuzzy_hashes=True).scan(self.pe)
        self.assertEqual(result.status, "scanned")
        self.assertIsNotNone(result.ssdeep)
        self.assertTrue(result.tlsh and result.tlsh.startswith("T1"))

    def test_bounded_parallel_scan(self):
        other = self.root / "other.bin"
        other.write_bytes(b"ordinary text")
        items = list(Scanner().scan_many([self.pe, other], workers=2))
        self.assertEqual([item.status for item in items], ["scanned", "not_pe"])

    def test_cli_scan_and_output_guard(self):
        output = self.root / "scan.jsonl"
        with redirect_stderr(io.StringIO()):
            self.assertEqual(main(["scan", str(self.pe), "--output", str(output)]), 0)
        row = json.loads(output.read_text(encoding="utf-8").strip())
        self.assertEqual(row["status"], "scanned")
        original = self.pe.read_bytes()
        with redirect_stderr(io.StringIO()):
            self.assertEqual(main(["scan", str(self.pe), "--output", str(self.pe)]), 2)
        self.assertEqual(self.pe.read_bytes(), original)

    @unittest.skipUnless(importlib.util.find_spec("ssdeep") and importlib.util.find_spec("tlsh"), "fuzzy libraries not installed")
    def test_cli_compare_identical_files(self):
        self.pe.write_bytes(minimal_pe() + bytes((i * 73 + i // 17) % 256 for i in range(4096)))
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            self.assertEqual(main(["compare", str(self.pe), str(self.pe)]), 0)
        report = json.loads(stdout.getvalue())
        self.assertEqual(report["ssdeep_score"], 100)
        self.assertEqual(report["tlsh_distance"], 0)

    def test_benchmark_counts_incomplete_without_hiding_it(self):
        other = self.root / "other.exe"
        other.write_bytes(b"ordinary text")
        manifest = self.root / "labels.csv"
        with manifest.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=["path", "label"])
            writer.writeheader()
            writer.writerow({"path": self.pe, "label": "malicious"})
            writer.writerow({"path": other, "label": "benign"})
        digest = hashlib.sha256(minimal_pe()).hexdigest()
        results = self.root / "results.jsonl"
        scanner = Scanner(hash_db={digest: "fixture"})
        with results.open("w", encoding="utf-8") as stream:
            for item in scanner.scan_many([self.pe, other]):
                stream.write(json.dumps(item.as_dict()) + "\n")
        report = evaluate(manifest, results)
        self.assertEqual(report["counts"]["tp"], 1)
        self.assertEqual(report["counts"]["incomplete"], 1)
        self.assertEqual(report["scan_coverage"], 0.5)
        self.assertEqual(report["effective_recall_all_malicious"], 1.0)
        self.assertEqual(report["scanned_accuracy"], 1.0)
        self.assertEqual(report["scanned_fnr"], 0.0)
        self.assertIsNone(report["scanned_fpr"])


if __name__ == "__main__":
    unittest.main()
