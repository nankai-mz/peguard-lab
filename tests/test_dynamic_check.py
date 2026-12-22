"""Synthetic fixtures for the checker; these never claim real guest execution."""

import base64
from contextlib import redirect_stderr
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
import uuid
from xml.sax.saxutils import escape

from peguard.cli import main
from peguard.dynamic_check import ENCODED_RULE_ID, verify_sysmon_run


class DynamicRunCheckTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.events = self.root / "events.xml"
        self.manifest = self.root / "run-manifest.json"
        self.rules = sorted((Path(__file__).resolve().parents[1] / "rules/sigma").glob("*.yml"))
        self.run_id = uuid.uuid4().hex
        marker = f"PEGUARD_SMOKE_{self.run_id}"
        payload = f"Write-Output '{marker}_ENCODED'"
        encoded = base64.b64encode(payload.encode("utf-16-le")).decode("ascii")
        self.cases = [
            ("plain_powershell", 100, "powershell.exe", f"powershell -Command Write-Output '{marker}_PLAIN'"),
            ("encoded_powershell", 101, "powershell.exe", f"powershell -EncodedCommand {encoded}"),
            ("notepad", 102, "notepad.exe", f"notepad C:\\test\\{marker}_NOTEPAD.txt"),
        ]
        self.data = {"schema_version": 2, "source_kind": "synthetic_fixture",
            "run_id": self.run_id, "computer_name": "TESTVM",
            "start_utc": "2026-10-12T10:00:00Z", "end_utc": "2026-10-12T10:00:30Z",
            "cases": [{"name": name, "process_id": pid} for name, pid, _, _ in self.cases]}
        self.fragments = []
        for index, (_, pid, image, command) in enumerate(self.cases):
            self.fragments.append(f'<Event><System><Provider Name="Microsoft-Windows-Sysmon"/>'
                f'<EventID>1</EventID><EventRecordID>{index + 1}</EventRecordID>'
                '<TimeCreated SystemTime="2026-10-12T10:00:10Z"/><Computer>TESTVM</Computer></System>'
                f'<EventData><Data Name="ProcessId">{pid}</Data>'
                f'<Data Name="ProcessGuid">{{{uuid.uuid4()}}}</Data>'
                f'<Data Name="Image">C:\\Windows\\{image}</Data>'
                f'<Data Name="CommandLine">{escape(command)}</Data></EventData></Event>')
        self._save()

    def _save(self):
        self.events.write_text("<Events>" + "".join(self.fragments) + "</Events>", encoding="utf-8")
        self.data["events_sha256"] = hashlib.sha256(self.events.read_bytes()).hexdigest()
        self.manifest.write_text(json.dumps(self.data), encoding="utf-8")

    def _check(self):
        return verify_sysmon_run(self.events, self.manifest, self.rules, allow_synthetic=True)

    def test_positive_and_negative_run_correlates(self):
        result = self._check()
        self.assertTrue(result["passed"], result["issues"])
        self.assertEqual(result["source_kind"], "synthetic_fixture")
        self.assertEqual(result["cases"][1]["matched_rule_ids"], [ENCODED_RULE_ID])
        self.assertEqual(result["cases"][0]["matched_rule_ids"], [])
        self.assertEqual(result["cases"][2]["matched_rule_ids"], [])

    def test_synthetic_requires_explicit_opt_in(self):
        with self.assertRaisesRegex(ValueError, "synthetic"):
            verify_sysmon_run(self.events, self.manifest, self.rules)

    def test_modified_xml_fails_even_when_cases_are_valid(self):
        self.events.write_text(self.events.read_text(encoding="utf-8") + " ", encoding="utf-8")
        self.assertFalse(self._check()["passed"])
        self.assertIn("XML SHA-256", self._check()["issues"][0])

    def test_missing_and_duplicate_pid_events_fail(self):
        for fragments in (self.fragments[:2], self.fragments + [self.fragments[1]]):
            self.events.write_text("<Events>" + "".join(fragments) + "</Events>", encoding="utf-8")
            self.data["events_sha256"] = hashlib.sha256(self.events.read_bytes()).hexdigest()
            self.manifest.write_text(json.dumps(self.data), encoding="utf-8")
            self.assertFalse(self._check()["passed"])

    def test_wrong_machine_time_and_guid_fail(self):
        for old, new in (
            ("<Computer>TESTVM</Computer>", "<Computer>OTHER</Computer>"),
            ("2026-10-12T10:00:10Z", "2026-10-12T11:00:10Z"),
            ('Name="ProcessGuid"', 'Name="MissingGuid"'),
            ('Name="Image">C:\\Windows\\powershell.exe', 'Name="Image">C:\\Windows\\notepad.exe'),
        ):
            original = self.fragments[:]
            self.fragments = [fragment.replace(old, new) for fragment in original]
            self._save()
            self.assertFalse(self._check()["passed"], (old, new))
            self.fragments = original

    def test_encoded_payload_must_be_exact_harmless_run_marker(self):
        wrong = base64.b64encode(b"unrelated".decode().encode("utf-16-le")).decode()
        marker_start = self.fragments[1].index("powershell -EncodedCommand ")
        closing = self.fragments[1].index("</Data>", marker_start)
        self.fragments[1] = self.fragments[1][:marker_start] + f"powershell -EncodedCommand {wrong}" + self.fragments[1][closing:]
        self._save()
        result = self._check()
        self.assertFalse(result["passed"])
        self.assertIn("harmless marker", " ".join(result["issues"]))

    def test_invalid_case_schema_is_rejected(self):
        self.data["cases"][1]["process_id"] = 100
        self._save()
        with self.assertRaisesRegex(ValueError, "unique"):
            self._check()

    def test_invalid_time_window_is_rejected(self):
        self.data["end_utc"] = "2026-10-12T11:00:00Z"
        self._save()
        with self.assertRaisesRegex(ValueError, "five minutes"):
            self._check()

    def test_cli_exit_codes_and_input_overwrite_guard(self):
        output = self.root / "report.json"
        arguments = ["verify-sysmon", "--events", str(self.events),
                     "--run-manifest", str(self.manifest), "--output", str(output)]
        for rule in self.rules:
            arguments.extend(["--rule", str(rule)])
        with redirect_stderr(io.StringIO()):
            self.assertEqual(main(arguments), 2)
            self.assertEqual(main([*arguments, "--allow-synthetic"]), 0)
            self.events.write_text(self.events.read_text(encoding="utf-8") + " ", encoding="utf-8")
            self.assertEqual(main([*arguments, "--allow-synthetic"]), 1)
            replaced = arguments[:]
            replaced[replaced.index(str(output))] = str(self.manifest)
            self.assertEqual(main([*replaced, "--allow-synthetic"]), 2)
        self.assertFalse(json.loads(output.read_text(encoding="utf-8"))["passed"])
