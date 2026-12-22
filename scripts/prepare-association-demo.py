"""Create a clearly synthetic, nonexecuted association example in a new folder."""

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import struct
import uuid
from xml.sax.saxutils import escape

from peguard.scanner import Scanner


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    output = args.output_dir.resolve()
    output.mkdir(parents=True, exist_ok=False)
    data = bytearray(512)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    for offset, value in ((0x84, 0x8664), (0x86, 1), (0x94, 0xF0), (0x98, 0x20B)):
        struct.pack_into("<H", data, offset, value)
    sample = output / "inert-format-gate.bin"
    sample.write_bytes(data)
    static_path = output / "static.jsonl"
    static_path.write_text(json.dumps(Scanner().scan(sample).as_dict(), ensure_ascii=False) + "\n", encoding="utf-8")
    sample_hash = hashlib.sha256(data).hexdigest()
    root_guid, child_guid, background_guid, external_guid = [str(uuid.uuid4()) for _ in range(4)]
    encoded = base64.b64encode("Write-Output 'harmless synthetic example'".encode("utf-16-le")).decode()
    fragments = []
    for record, guid, parent, pid, image, command, digest in (
        (1, root_guid, external_guid, 101, "C:\\Lab\\inert.exe", "inert.exe", sample_hash),
        (2, child_guid, root_guid, 102, "C:\\Windows\\powershell.exe", "powershell -EncodedCommand " + encoded, "f" * 64),
        (3, background_guid, external_guid, 102, "C:\\Windows\\powershell.exe", "powershell -EncodedCommand " + encoded, "e" * 64),
    ):
        stamp = f"2026-10-13T10:00:{record:02d}Z"
        fields = {"ProcessGuid": "{" + guid + "}", "ParentProcessGuid": "{" + parent + "}",
                  "ProcessId": str(pid), "Image": image, "CommandLine": command, "Hashes": "SHA256=" + digest}
        values = "".join(f'<Data Name="{key}">{escape(value)}</Data>' for key, value in fields.items())
        fragments.append('<Event><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID>'
                         f'<EventRecordID>{record}</EventRecordID><TimeCreated SystemTime="{stamp}"/>'
                         '<Computer>SYNTHETIC_TESTVM</Computer></System>'
                         f'<EventData>{values}</EventData></Event>')
    events = output / "events.xml"
    events.write_text("<Events>" + "".join(reversed(fragments)) + "</Events>", encoding="utf-8")
    manifest = {"schema_version": 1, "source_kind": "synthetic_fixture", "run_id": uuid.uuid4().hex,
                "sample_sha256": sample_hash, "guest_image": "C:\\Lab\\inert.exe",
                "computer_name": "SYNTHETIC_TESTVM", "root_process_guid": root_guid,
                "start_utc": "2026-10-13T10:00:00Z", "end_utc": "2026-10-13T10:01:00Z",
                "events_sha256": hashlib.sha256(events.read_bytes()).hexdigest(),
                "static_results_sha256": hashlib.sha256(static_path.read_bytes()).hexdigest()}
    (output / "analysis-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    preparation = {"created_utc": datetime.now(timezone.utc).isoformat(), "source_kind": "synthetic_fixture",
                   "scope": "inert format-gate header and invented XML; no process was executed; not training or efficacy data",
                   "expected_related_processes": 2, "expected_associated_sigma_matches": 1,
                   "background_reused_pid_must_not_associate": True,
                   "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    (output / "preparation.json").write_text(json.dumps(preparation, indent=2) + "\n", encoding="utf-8")
    (output / "README.txt").write_text("Synthetic association example only. The .bin is an incomplete PE header, not an executable.\n"
                                       "All XML processes are invented and never launched. --allow-synthetic is required.\n", encoding="utf-8")
    print(json.dumps({"output_dir": str(output), "source_kind": "synthetic_fixture"}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
