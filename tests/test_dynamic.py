import importlib.util
from pathlib import Path
import tempfile
import unittest

from peguard.vmware import read_vmx
from scripts.prepare_vm_clone import prepare


SYSMON_XML = """<Events>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID>
    <EventRecordID>10</EventRecordID><TimeCreated SystemTime="2026-09-28T01:00:00Z"/></System>
  <EventData><Data Name="ProcessGuid">{demo-guid}</Data>
    <Data Name="Image">C:\\Windows\\System32\\notepad.exe</Data></EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID>
    <EventRecordID>11</EventRecordID></System>
  <EventData><Data Name="Image">C:\\Windows\\System32\\calc.exe</Data></EventData>
</Event>
</Events>"""


class VMwareConfigTests(unittest.TestCase):
    def test_isolation_requires_explicit_hgfs_disable(self):
        from contextlib import nullcontext
        from unittest.mock import patch
        from peguard.vmware import inspect_vm
        with tempfile.TemporaryDirectory() as tmp:
            vmx = Path(tmp) / "test.vmx"
            with patch("peguard.vmware.ascii_alias", return_value=nullcontext(vmx.parent)), \
                    patch("peguard.vmware.shutil.which", return_value=str(vmx)), \
                    patch("peguard.vmware.subprocess.run") as run:
                run.return_value.returncode = 0
                for hgfs in (False, True):
                    flags = ["copy", "paste", "dnd"] + (["hgfs"] if hgfs else [])
                    vmx.write_text("".join(f'isolation.tools.{name}.disable = "TRUE"\n' for name in flags))
                    self.assertEqual(inspect_vm(vmx)["basic_isolation_checks_passed"], hgfs)

    def test_read_vmx(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "test.vmx"
            path.write_text('displayName = "Win10 Test"\nethernet0.connectionType = "nat"\n', encoding="utf-8")
            config = read_vmx(path)
            self.assertEqual(config["displayname"], "Win10 Test")
            self.assertEqual(config["ethernet0.connectiontype"], "nat")

    def test_prepare_clone_isolates_devices_and_preserves_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source_dir = root / "Original"
            clone_dir = root / "PEGuard-Isolated"
            source_dir.mkdir()
            clone_dir.mkdir()
            original = (
                'displayName = "Original"\n'
                'ethernet0.present = "TRUE"\n'
                'sharedFolder0.enabled = "TRUE"\n'
                'sata0:1.deviceType = "cdrom-image"\n'
                'sata0:1.fileName = "external.iso"\n'
                'sata0:1.present = "TRUE"\n'
                'checkpoint.vmState = "saved.vmss"\n'
            )
            source_vmx = source_dir / "test.vmx"
            clone_vmx = clone_dir / "test.vmx"
            source_vmx.write_text(original, encoding="ascii")
            clone_vmx.write_text(original, encoding="ascii")
            (clone_dir / "disk.vmdk").write_bytes(b"disk")
            (clone_dir / "saved.vmss").write_bytes(b"state")
            prepare(source_vmx, clone_vmx)
            settings = read_vmx(clone_vmx)
            self.assertEqual(source_vmx.read_text(encoding="ascii"), original)
            self.assertEqual(settings["ethernet0.present"], "FALSE")
            self.assertEqual(settings["sata0:1.present"], "FALSE")
            self.assertEqual(settings["sharedfolder.maxnum"], "0")
            self.assertNotIn("sata0:1.filename", settings)
            self.assertTrue((clone_dir / "clone-state-backup" / "saved.vmss").exists())
            self.assertTrue((clone_dir / "test.vmx.pre-peguard.bak").exists())


@unittest.skipUnless(importlib.util.find_spec("sigma"), "pysigma not installed")
class SigmaTests(unittest.TestCase):
    def test_shipped_rules_with_positive_and_negative_events(self):
        from xml.sax.saxutils import escape
        from peguard.sigma_events import load_sigma_rules, scan_events
        root = Path(__file__).resolve().parents[1]
        rules = load_sigma_rules(sorted((root / "rules/sigma").glob("*.yml")))
        self.assertEqual(len(rules), 2)
        cases = [
            ("vssadmin.exe", "vssadmin delete shadows /all", 1),
            ("vssadmin.exe", "vssadmin list shadows", 1),
            ("powershell.exe", "powershell -enc harmless", 1),
            ("powershell.exe", "powershell -File benign.ps1", 1),
            ("notepad.exe", "notepad delete shadows -enc", 1),
            ("vssadmin.exe", "vssadmin delete shadows", 3),
        ]
        fragments = []
        for i, (image, command, event_id) in enumerate(cases):
            fragments.append(f'<Event><System><Provider Name="Microsoft-Windows-Sysmon"/>'
                f'<EventID>{event_id}</EventID><EventRecordID>{i}</EventRecordID></System>'
                f'<EventData><Data Name="Image">C:\\Windows\\{image}</Data>'
                f'<Data Name="CommandLine">{escape(command)}</Data></EventData></Event>')
        with tempfile.TemporaryDirectory() as directory:
            events = Path(directory) / "synthetic.xml"
            events.write_text("<Events>" + "".join(fragments) + "</Events>", encoding="utf-8")
            matches = list(scan_events(events, rules))
        self.assertEqual({match["event_record_id"] for match in matches}, {"0", "2"})
        self.assertEqual(len(matches), 2)

    def test_invalid_status_has_file_context_and_cli_error(self):
        import io
        from contextlib import redirect_stderr
        from peguard.cli import main
        from peguard.sigma_events import load_sigma_rules
        with tempfile.TemporaryDirectory() as directory:
            rule = Path(directory) / "invalid.yml"
            rule.write_text("title: Invalid\nstatus: production\nlogsource:\n"
                "  category: process_creation\n  product: windows\ndetection:\n"
                "  selection:\n    Image: test\n  condition: selection\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "invalid.yml"):
                load_sigma_rules([rule])
            output = io.StringIO()
            with redirect_stderr(output):
                code = main(["sigma-scan", "--events", str(rule), "--rule", str(rule)])
            self.assertEqual(code, 2)
            self.assertIn("Invalid Sigma rule", output.getvalue())

    def test_sysmon_rule_matches_only_target_event(self):
        from peguard.sigma_events import iter_sysmon_xml, load_sigma_rules, scan_events

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            events = root / "events.xml"
            events.write_text(SYSMON_XML, encoding="utf-8")
            rule = root / "rule.yml"
            rule.write_text("""title: Demo Notepad
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\notepad.exe'
  condition: selection
""", encoding="utf-8")
            parsed = list(iter_sysmon_xml(events))
            self.assertEqual(len(parsed), 2)
            matches = list(scan_events(events, load_sigma_rules([rule])))
            self.assertEqual(len(matches), 1)
            self.assertEqual(matches[0]["event_record_id"], "10")
            self.assertEqual(matches[0]["process_guid"], "{demo-guid}")

    def test_unsupported_logsource_is_rejected(self):
        from peguard.sigma_events import load_sigma_rules

        with tempfile.TemporaryDirectory() as directory:
            rule = Path(directory) / "rule.yml"
            rule.write_text("""title: Unsupported
logsource:
  category: network_connection
  product: windows
detection:
  selection:
    DestinationPort: 443
  condition: selection
""", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_sigma_rules([rule])

    def test_course_behavior_rules_require_the_correct_event_type(self):
        from xml.etree.ElementTree import Element, SubElement, tostring
        from peguard.sigma_events import load_sigma_rules, scan_events

        course_rules = Path(__file__).resolve().parents[1] / "rules/course/sigma/behavior"
        rules = load_sigma_rules(sorted(course_rules.glob("*.yml")))
        self.assertEqual(len(rules), 5)
        filename = r"C:\Fixtures\TaskDl.exe"
        registry_value = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\BeiGuo"
        cases = [
            (11, "TargetFilename", filename),
            (13, "TargetObject", registry_value),
            (12, "TargetObject", registry_value),
            (13, "TargetFilename", filename),
            (11, "TargetFilename", filename + ".txt"),
        ]
        events = Element("Events")
        for record_id, (event_id, field, value) in enumerate(cases, 1):
            event = SubElement(events, "Event")
            system = SubElement(event, "System")
            SubElement(system, "Provider", Name="Microsoft-Windows-Sysmon")
            SubElement(system, "EventID").text = str(event_id)
            SubElement(system, "EventRecordID").text = str(record_id)
            SubElement(SubElement(event, "EventData"), "Data", Name=field).text = value
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.xml"
            path.write_bytes(tostring(events, encoding="utf-8"))
            matches = list(scan_events(path, rules))
        self.assertEqual([(row["event_record_id"], row["event_id"]) for row in matches], [("1", 11), ("2", 13)])


if __name__ == "__main__":
    unittest.main()
