"""Association checks use inert PE headers and nonexecuted synthetic XML only."""

import base64
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from xml.sax.saxutils import escape

from peguard.cli import main
from peguard.correlation import correlate_sample
from peguard.scanner import Scanner
from test_core import minimal_pe


ROOT_GUID = "00000001-0000-4000-8000-000000000001"
CHILD_GUID = "00000002-0000-4000-8000-000000000002"
GRANDCHILD_GUID = "00000003-0000-4000-8000-000000000003"
OTHER_GUID = "00000004-0000-4000-8000-000000000004"
EXTERNAL_GUID = "00000005-0000-4000-8000-000000000005"


class CorrelationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.sample = self.root / "inert.bin"
        self.sample.write_bytes(minimal_pe())
        self.sample_hash = hashlib.sha256(self.sample.read_bytes()).hexdigest()
        self.static = self.root / "static.jsonl"
        self.static.write_text(json.dumps(Scanner().scan(self.sample).as_dict()) + "\n", encoding="utf-8")
        self.events = self.root / "events.xml"
        self.manifest = self.root / "analysis.json"
        project = Path(__file__).resolve().parents[1]
        self.rules = sorted((project / "rules/sigma").glob("*.yml"))
        self.data = {"schema_version": 1, "source_kind": "synthetic_fixture", "run_id": "a" * 32,
                     "sample_sha256": self.sample_hash, "root_process_guid": ROOT_GUID,
                     "guest_image": "C:\\Lab\\inert.exe", "computer_name": "TESTVM",
                     "start_utc": "2026-10-13T10:00:00Z", "end_utc": "2026-10-13T10:01:00Z"}
        encoded = base64.b64encode("Write-Output 'harmless marker'".encode("utf-16-le")).decode()
        self.fragments = [
            self.event(1, ROOT_GUID, EXTERNAL_GUID, "C:\\Lab\\inert.exe", "inert.exe", 7, self.sample_hash, 10),
            self.event(2, CHILD_GUID, ROOT_GUID, "C:\\Windows\\powershell.exe", f"powershell -EncodedCommand {encoded}", 8, "f" * 64, 11),
            self.event(3, GRANDCHILD_GUID, CHILD_GUID, "C:\\Windows\\vssadmin.exe", "vssadmin delete shadows /all", 9, "e" * 64, 12),
            # Reused PID and matching alert in a different tree must not associate.
            self.event(4, OTHER_GUID, EXTERNAL_GUID, "C:\\Windows\\powershell.exe", f"powershell -EncodedCommand {encoded}", 8, "d" * 64, 13),
        ]
        self.save()

    def event(self, record, guid, parent, image, command, pid, digest, second):
        fields = {"ProcessGuid": "{" + guid + "}", "ParentProcessGuid": "{" + parent + "}", "ProcessId": str(pid),
                  "Image": image, "CommandLine": command, "Hashes": "SHA256=" + digest,
                  "UtcTime": f"2026-10-13 10:00:{second:02d}.000"}
        data = "".join(f'<Data Name="{key}">{escape(value)}</Data>' for key, value in fields.items())
        return ('<Event><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID>'
                f'<EventRecordID>{record}</EventRecordID><TimeCreated SystemTime="2026-10-13T10:00:{second:02d}Z"/>'
                f'<Computer>TESTVM</Computer></System><EventData>{data}</EventData></Event>')

    def save(self):
        # Reverse order matches real exports and exercises tree building before traversal.
        self.events.write_text("<Events>" + "".join(reversed(self.fragments)) + "</Events>", encoding="utf-8")
        self.data["events_sha256"] = hashlib.sha256(self.events.read_bytes()).hexdigest()
        self.data["static_results_sha256"] = hashlib.sha256(self.static.read_bytes()).hexdigest()
        self.manifest.write_text(json.dumps(self.data), encoding="utf-8")

    def check(self):
        return correlate_sample(self.events, self.manifest, self.static, self.rules, allow_synthetic=True)

    def test_hash_bound_tree_and_pid_reuse_background_excluded(self):
        report = self.check()
        self.assertTrue(report["correlation_passed"], report["issues"])
        self.assertEqual(len(report["process_tree"]), 3)
        self.assertEqual(len(report["associated_sigma_matches"]), 2)
        self.assertEqual({m["event_record_id"] for m in report["associated_sigma_matches"]}, {"2", "3"})
        self.assertEqual(report["unrelated_in_scope_processes"], 1)
        self.assertEqual(report["static_result"]["verdict"], "no_detection")
        self.assertEqual(report["review_recommendation"], "review")
        self.assertEqual(report["automatic_action"], "none")

    def test_no_alert_and_existing_static_verdict_preserved(self):
        self.fragments = self.fragments[:1]
        self.save()
        self.assertEqual(self.check()["review_recommendation"], "no_alert_in_observed_scope")
        item = json.loads(self.static.read_text(encoding="utf-8"))
        item["verdict"] = "malicious"
        self.static.write_text(json.dumps(item), encoding="utf-8")
        self.save()
        report = self.check()
        self.assertTrue(report["correlation_passed"])
        self.assertEqual(report["static_result"]["verdict"], "malicious")
        self.assertEqual(report["review_recommendation"], "review")

    def test_behavior_requires_tree_membership_image_host_and_time(self):
        course = Path(__file__).resolve().parents[1] / "rules/course/sigma/behavior"
        self.rules.extend(sorted(course.glob("*.yml")))

        def behavior(record_id, event_id, guid, image, second, field, value, computer="TESTVM"):
            return (f'<Event><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>{event_id}</EventID>'
                    f'<EventRecordID>{record_id}</EventRecordID><TimeCreated SystemTime="2026-10-13T10:00:{second:02d}Z"/>'
                    f'<Computer>{computer}</Computer></System><EventData><Data Name="ProcessGuid">{guid}</Data>'
                    f'<Data Name="Image">{escape(image)}</Data><Data Name="{field}">{escape(value)}</Data>'
                    '</EventData></Event>')

        image = r"C:\Windows\powershell.exe"
        filename = r"C:\Fixtures\taskdl.exe"
        key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\BeiGuo"
        self.fragments.extend([
            behavior(5, 11, CHILD_GUID, image.upper(), 14, "TargetFilename", filename),
            behavior(6, 13, ROOT_GUID, r"C:\Lab\inert.exe", 15, "TargetObject", key),
            behavior(7, 12, CHILD_GUID, image, 14, "TargetObject", key),
            behavior(8, 11, OTHER_GUID, image, 14, "TargetFilename", filename),
            behavior(9, 11, CHILD_GUID, image, 9, "TargetFilename", filename),
            behavior(10, 11, CHILD_GUID, image, 14, "TargetFilename", filename, computer="OTHER"),
            behavior(11, 11, CHILD_GUID, r"C:\Windows\notepad.exe", 14, "TargetFilename", filename),
            behavior(12, 11, CHILD_GUID, image, 14, "TargetFilename", filename).replace("10:00:14Z", "11:00:14Z"),
        ])
        self.save()
        report = self.check()
        self.assertTrue(report["correlation_passed"], report["issues"])
        matches = {(row["event_record_id"], row["event_id"], row["scope"])
                   for row in report["associated_sigma_matches"]}
        self.assertEqual(matches, {("2", 1, "descendant"), ("3", 1, "descendant"),
                                   ("5", 11, "descendant"), ("6", 13, "root")})
        self.fragments.append(self.fragments[4])
        self.save()
        report = self.check()
        self.assertEqual(report["association_status"], "unbound")
        self.assertEqual(report["associated_sigma_matches"], [])

    def test_synthetic_requires_explicit_opt_in(self):
        with self.assertRaisesRegex(ValueError, "synthetic"):
            correlate_sample(self.events, self.manifest, self.static, self.rules)

    def test_modified_xml_or_static_artifact_cannot_associate(self):
        for path in (self.events, self.static):
            original = path.read_bytes()
            path.write_bytes(original + b" ")
            report = self.check()
            self.assertFalse(report["correlation_passed"])
            self.assertEqual(report["associated_sigma_matches"], [])
            self.assertTrue(any("SHA-256" in issue for issue in report["issues"]))
            path.write_bytes(original)

    def test_root_hash_missing_wrong_or_duplicated(self):
        original = self.fragments[0]
        for value in ("SHA1=" + "f" * 40, "SHA256=" + "f" * 64,
                      "SHA256=" + self.sample_hash + ",SHA256=" + self.sample_hash):
            self.fragments[0] = original.replace("SHA256=" + self.sample_hash, value)
            self.save()
            self.assertFalse(self.check()["correlation_passed"])

    def test_missing_ambiguous_or_incomplete_static_result(self):
        original = self.static.read_text(encoding="utf-8")
        incomplete = json.loads(original)
        incomplete["status"] = "partial_scan"
        for content in ("", original + original, json.dumps(incomplete)):
            self.static.write_text(content, encoding="utf-8")
            self.save()
            self.assertFalse(self.check()["correlation_passed"])
        self.static.write_text(original, encoding="utf-8")

    def test_wrong_root_computer_time_or_image_fails(self):
        original = self.fragments[0]
        for old, new in (("TESTVM", "OTHER"), ("10:00:10Z", "11:00:10Z"),
                         ("C:\\Lab\\inert.exe", "C:\\Lab\\other.exe")):
            self.fragments[0] = original.replace(old, new)
            self.save()
            self.assertFalse(self.check()["correlation_passed"], (old, new))

    def test_duplicate_guid_record_or_field_is_rejected(self):
        original = self.fragments[:]
        for duplicate in (original[0], original[3].replace("<EventRecordID>4", "<EventRecordID>1")):
            self.fragments = original + [duplicate]
            self.save()
            self.assertFalse(self.check()["correlation_passed"])
        self.fragments = original[:]
        self.fragments[0] = original[0].replace("</EventData>", '<Data Name="processGUID">{'+ROOT_GUID+'}</Data></EventData>')
        self.save()
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            self.check()

    def test_child_before_parent_and_cycle_fail(self):
        original = self.fragments[:]
        self.fragments[1] = original[1].replace("10:00:11", "10:00:09")
        self.save()
        self.assertFalse(self.check()["correlation_passed"])
        self.fragments = [original[0].replace(EXTERNAL_GUID, ROOT_GUID)]
        self.save()
        self.assertFalse(self.check()["correlation_passed"])

    def test_creation_time_outside_window_even_if_log_time_is_inside(self):
        self.fragments[0] = self.fragments[0].replace("2026-10-13 10:00:10.000", "2026-10-13 09:00:10.000")
        self.save()
        self.assertFalse(self.check()["correlation_passed"])

    def test_schema_bounds_timezone_and_zero_guid_rejected(self):
        for key, value in (("schema_version", 2), ("start_utc", "2026-10-13T10:00:00"),
                           ("end_utc", "2026-10-13T11:00:00Z"), ("root_process_guid", "0" * 32),
                           ("guest_image", "C:\\Lab\\..\\inert.exe")):
            original = self.data[key]
            self.data[key] = value
            self.save()
            with self.assertRaises(ValueError):
                self.check()
            self.data[key] = original

    def test_cli_exit_codes_and_output_preservation(self):
        output = self.root / "report.json"
        args = ["correlate", "--events", str(self.events), "--analysis-manifest", str(self.manifest),
                "--scan-results", str(self.static), "--allow-synthetic"]
        for rule in self.rules:
            args += ["--rule", str(rule)]
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(main(args + ["--output", str(output)]), 0)
            saved = output.read_bytes()
            self.assertEqual(main(args + ["--output", str(output)]), 2)
            self.assertEqual(output.read_bytes(), saved)
            before = self.static.read_bytes()
            self.assertEqual(main(args + ["--output", str(self.static)]), 2)
            self.assertEqual(self.static.read_bytes(), before)
            self.static.write_text("", encoding="utf-8")
            self.save()
            self.assertEqual(main(args), 1)


if __name__ == "__main__":
    unittest.main()
