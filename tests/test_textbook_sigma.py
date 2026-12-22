"""Handwritten examples are synthetic and never part of the archive hit counts."""
import csv
import importlib.util
import json
from pathlib import Path
import unittest

from peguard.course_replay import debugger_pairs, procmon_fields
from peguard.sigma_events import iter_event_matches, load_debugger_rules, load_sigma_rules

COURSE = Path(__file__).resolve().parents[1] / "rules/course"
SYSTEM = r"C:\Windows\SysWOW64"
RUN = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
NT = r"HKLM\Software\Microsoft\Windows NT\CurrentVersion"


def matches(rules, event_id, fields):
    event = dict(event_id=event_id, fields=fields, record_id="fixture", time_utc=None)
    return [r["rule_title"] for r in next(iter_event_matches([event], rules))]


@unittest.skipUnless(importlib.util.find_spec("sigma"), "pysigma not installed")
class TextbookSigmaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.behavior = load_sigma_rules(sorted((COURSE / "sigma/textbook").glob("*.yml")))
        cls.identity = load_sigma_rules(sorted((COURSE / "sigma/textbook_identity").glob("*.yml")))
        cls.api_files = sorted((COURSE / "native_sigma").glob("*.yml"))
        cls.api = load_debugger_rules(cls.api_files)

    def test_textbook_hashes_by_event_type_and_alias(self):
        known = set()
        for row in map(json.loads, (COURSE / "textbook-inventory.jsonl").read_text("utf-8").splitlines()):
            name = Path(row["sample_id"])
            eid = {".exe": 1, ".dll": 7, ".sys": 6}.get(name.suffix)
            if not eid:
                continue
            token = "SHA256=" + row["sha256"].upper()
            for value in (token, token + ",MD5=x", "MD5=x," + token, "MD5=x," + token + ",IMPHASH=y"):
                hit, = matches(self.identity, eid, {"Hashes": value})
                self.assertIn(name.name, hit)
                known.add(hit)
            for value in ("X" + token, token + "0", "SHA1=" + row["sha256"]):
                self.assertFalse(matches(self.identity, eid, {"Hashes": value}))
            self.assertFalse(matches(self.identity, 11, {"Hashes": token}))
        self.assertEqual(len(known), 61)
        self.assertEqual(len(self.identity), len(known))

    def test_behavior_positive_wrong_type_and_near_miss(self):
        seen = set()

        def check(key, eid, **fields):
            title = "PMA " + key.replace("_", " ")
            self.assertEqual(matches(self.behavior, eid, fields), [title])
            self.assertFalse(matches(self.behavior, 12, fields))
            for field in fields:
                self.assertFalse(matches(self.behavior, eid, {**fields, field: "unrelated"}))
            seen.add(title)

        def file(key, actor, name):
            fields = {"TargetFilename": SYSTEM + "\\" + name}
            if actor:
                fields["Image"] = SYSTEM + "\\" + actor
            check(key, 11, **fields)

        file("Lab03_01_drop", "Lab03-01.exe", "vmx32to64.exe")
        check("Lab03_01_run", 13, Image=r"C:\Lab03-01.exe", TargetObject=RUN + r"\VideoDriver",
              Details=SYSTEM + r"\vmx32to64.exe")
        check("Lab03_02_service", 13, Image=SYSTEM + r"\rundll32.exe",
              TargetObject=r"HKLM\System\CurrentControlSet\Services\Irmon\Parameters\ServiceDll",
              Details=r"C:\Lab03-02.dll")
        check("Lab03_03_child", 1, ParentImage=r"C:\Lab03-03.exe", Image=SYSTEM + r"\svchost.exe")
        file("Lab03_03_log", "Lab03-03.exe", "practicalmalwareanalysis.log")
        check("Lab03_04_delete_request", 1, Image=SYSTEM + r"\cmd.exe", ParentImage=r"C:\Lab03-04.exe",
              CommandLine=r"cmd.exe /c del C:\Lab03-04.exe")
        check("Lab03_04_config", 13, Image=r"C:\Lab03-04.exe",
              TargetObject=r"HKLM\Software\Microsoft \XPS\Configuration")
        file("Lab03_04_copy", "Lab03-04.exe", "Lab03-04.exe")
        file("Lab11_01_drop", "Lab11-01.exe", "msgina32.dll")
        check("Lab11_01_gina", 13, Image=r"C:\Lab11-01.exe", TargetObject=NT + r"\Winlogon\GinaDLL",
              Details=r"C:\msgina32.dll")
        file("Lab11_02_drop", "rundll32.exe", "spoolvxx32.dll")
        check("Lab11_02_appinit", 13, Image=SYSTEM + r"\rundll32.exe",
              TargetObject=NT + r"\Windows\AppInit_DLLs", Details="spoolvxx32.dll")
        check("Lab11_02_module", 7, Image=r"C:\Outlook.exe", ImageLoaded=SYSTEM + r"\spoolvxx32.dll")
        file("Lab11_03_drop", "Lab11-03.exe", "inet_epar32.dll")
        file("Lab11_03_log", None, "kernel64x.dll")
        check("Lab11_03_harness_log", 11, Image=r"C:\dllloadharness.exe", TargetFilename=r"C:\kernel64x.dll")
        file("Lab01_01_or_07_03_copy", "Lab01-01.exe", "kerne132.dll")
        file("Lab01_04_or_12_04_update", "Lab01-04.exe", "wupdmgrd.exe")
        check("Lab06_03_04_run", 13, Image=r"C:\Lab06-03.exe", TargetObject=RUN + r"\test", Details=r"C:\Temp\cc.exe")
        for number, target in enumerate(("Lab10-01.sys", "Mlwx486.sys", "Lab10-03.sys"), 1):
            file(f"Lab10_0{number}_driver", f"Lab10-0{number}.exe", target)
        check("Lab14_03_file", 11, Image=r"C:\Lab14-03.exe", TargetFilename=r"C:\autobat.exe")
        self.assertEqual(seen, {r.title for r in self.behavior})
        for target in ("inet_epar32.dll", "msgina32.dll", "spoolvxx32.dll", "kernel64x.dll"):
            self.assertFalse(matches(self.behavior, 11, dict(Image=r"C:\powershell.exe",
                                                            TargetFilename="C:\\evidence\\" + target)))

    def test_only_successful_new_files_are_projected(self):
        row = dict(Result="SUCCESS", Operation="CreateFile", Path=r"C:\msgina32.dll",
                   Detail="Options: Non-Directory File, OpenResult: Created")
        row["Process Name"] = "Lab11-01.exe"
        category, fields = procmon_fields(row)
        self.assertEqual(category, "file_event")
        self.assertEqual(matches(self.behavior, 11, fields), ["PMA Lab11 01 drop"])
        for change in (dict(Result="ACCESS DENIED"), dict(Operation="WriteFile"),
                       dict(Detail="Non-Directory File, OpenResult: Opened"),
                       dict(Detail="Directory, OpenResult: Created")):
            self.assertIsNone(procmon_fields({**row, **change}))

    def test_coverage_and_archived_evidence_are_consistent(self):
        with (COURSE / "evidence/textbook-coverage.csv").open(encoding="utf-8-sig", newline="") as stream:
            coverage = list(csv.reader(stream))[1:]
        inventory = {r["sample_id"]: r["sha256"] for r in map(json.loads,
                     (COURSE / "textbook-inventory.jsonl").read_text("utf-8").splitlines())}
        self.assertEqual({row[0]: row[1] for row in coverage}, inventory)
        self.assertEqual(len(coverage), 72)
        files = {path.stem for path in [*self.api_files, *(COURSE / "sigma/textbook").glob("*.yml")]}
        self.assertEqual({s for row in coverage for s in row[4].split()}, files)
        for _, digest, eid, rule_id, _, _ in coverage:
            if eid:
                rule, = [r for r in self.identity if r.rule_id == rule_id]
                self.assertTrue(matches([rule], int(eid), {"Hashes": "SHA256=" + digest}))
        archive = json.loads((COURSE / "evidence/textbook-replay.json").read_text("utf-8"))
        by_kind = lambda kind: [h for h in archive["hits"] if h["kind"] == kind]
        self.assertEqual(len(by_kind("procmon")), 16)
        self.assertEqual(len(by_kind("native_debugger")), 7)
        self.assertEqual([h["record"] for h in by_kind("report_excerpt")], ["3089505"])
        self.assertFalse(by_kind("procmon_control"))
        self.assertFalse(any(h["title"].startswith("PMA ") for h in by_kind("sysmon")))
        self.assertEqual(len(by_kind("sysmon")), 7)
        self.assertFalse(archive["controls"][0]["matched"])

    def test_native_pairing_and_scope(self):
        with self.assertRaises(ValueError):
            load_sigma_rules(self.api_files)
        events = [dict(event=1, kind="run_configuration", pid=None, executable=r"C:\rundll32.exe"),
                  dict(event=2, kind="sample_dll_loaded", pid=4, path=r"C:\Lab07-03.dll"),
                  dict(event=3, kind="api_call", pid=4, tid=2, api="connect", address="127.26.152.13", port=80),
                  dict(event=4, kind="api_return", pid=4, tid=2, api="connect", call_event=3, result_signed=0)]
        for result, count in [(0, 1), (-1, 0)]:
            events[-1]["result_signed"] = result
            _, _, fields = next(debugger_pairs(events, 4))
            self.assertEqual(len(matches(self.api, -1, fields)), count)
        events[-1]["tid"] = 7
        with self.assertRaises(ValueError):
            list(debugger_pairs(events, 4))

    def test_other_native_predicates(self):
        for fields in [
            dict(Image=r"C:\Lab07_01.exe", Api="OpenMutexA", HandleReturned=1, MutexName="HGL345"),
            dict(Image=r"C:\Lab07_01.exe", Api="CreateServiceA", StartType=2, ServiceName="Malservice", Result=0),
            dict(Image=r"C:\Lab07-02.exe", Api="IWebBrowser2::Navigate", Url="http://localhost/ad.html", Result=0),
            dict(Image=r"C:\Lab07-03.exe", Api="CopyFileA", Source="Lab07-03.dll",
                 EffectiveDestination=r"C:\fixture\deploy\kerne132.dll", Result=1),
        ]:
            self.assertEqual(len(matches(self.api, -1, fields)), 1)
            self.assertFalse(matches(self.api, -1, dict(fields, Api="Unrelated")))
