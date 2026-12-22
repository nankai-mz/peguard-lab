"""Verify the benign Sysmon association using the existing Windows runtime."""

import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import sys
from time import monotonic, sleep
from uuid import uuid4
import winreg
from xml.etree.ElementTree import ParseError

from peguard.correlation import correlate_sample
from peguard.scanner import Scanner
from peguard.sigma_events import iter_sysmon_xml


SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
SIGMA_RULE_ID = "63148151-2c1d-4f11-a499-e8ad71b4a688"
MAX_EVENTS = 2000


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def timestamp(value: datetime) -> str:
    return value.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def write_json(path: Path, data: dict) -> None:
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(data, stream, ensure_ascii=False, indent=2)
        stream.write("\n")


def require_vmware() -> None:
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\BIOS") as key:
        manufacturer = winreg.QueryValueEx(key, "SystemManufacturer")[0]
        model = winreg.QueryValueEx(key, "SystemProductName")[0]
    if "vmware" not in manufacturer.casefold() or "vmware" not in model.casefold():
        raise RuntimeError("Run in the isolated VMware guest.")


def read_capture(wevtutil: Path, start: datetime, end: datetime) -> tuple[bytes, list[dict]]:
    query = (
        "*[System[(EventID=1 or EventID=11 or EventID=13) and "
        f"TimeCreated[@SystemTime >= '{timestamp(start)}' and @SystemTime <= '{timestamp(end)}']]]"
    )
    result = subprocess.run(
        [wevtutil, "qe", SYSMON_CHANNEL, f"/q:{query}", f"/c:{MAX_EVENTS + 1}", "/f:xml", "/e:Events", "/uni:true"],
        capture_output=True, timeout=15, creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if result.returncode:
        description = result.stderr.decode("utf-16-le", errors="replace").strip("\ufeff \r\n")
        raise RuntimeError(f"Sysmon query failed (exit {result.returncode}). {description}")
    if not result.stdout.strip(b"\xff\xfe\x00\r\n\t "):
        return b"<Events/>", []
    events = list(iter_sysmon_xml(BytesIO(result.stdout), strict=True))
    if len(events) > MAX_EVENTS:
        raise RuntimeError("Sysmon window exceeded the capture limit. No partial capture was accepted.")
    return result.stdout, events


def capture_benign_process(image: Path, wevtutil: Path, sample_sha256: str, run_id: str) -> tuple[bytes, dict]:
    marker = f"PEGUARD_BENIGN_ASSOCIATION_{run_id}"
    encoded = base64.b64encode(f"Write-Output '{marker}'".encode("utf-16-le")).decode("ascii")
    start = utc_now() - timedelta(seconds=2)
    # Prove the existing channel is readable before starting the built-in benign control.
    read_capture(wevtutil, start, utc_now())
    with subprocess.Popen(
        [image, "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, creationflags=subprocess.CREATE_NO_WINDOW,
    ) as process:
        try:
            output, _ = process.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            raise RuntimeError("The harmless marker process timed out.") from None
        if process.returncode != 0 or marker.encode("ascii") not in output:
            raise RuntimeError("The harmless marker process did not complete normally.")
        pid = str(process.pid)

    deadline = monotonic() + 12
    while True:
        end = utc_now()
        xml, events = read_capture(wevtutil, start, end)
        roots = [event for event in events if event["event_id"] == 1
                 and event["fields"].get("ProcessId") == pid
                 and event["fields"].get("Image", "").casefold() == str(image).casefold()
                 and encoded in event["fields"].get("CommandLine", "")]
        if roots:
            if len(roots) != 1:
                raise RuntimeError("More than one process event matched the unique benign marker.")
            root = roots[0]
            hashes = root["fields"].get("Hashes", "").casefold().split(",")
            if f"sha256={sample_sha256}" not in {item.strip() for item in hashes}:
                raise RuntimeError("The Sysmon process event lacks the matching SHA-256.")
            return xml, {
                "schema_version": 1, "source_kind": "guest_sysmon_analysis", "run_id": run_id,
                "sample_sha256": sample_sha256, "guest_image": str(image),
                "computer_name": root["computer"], "root_process_guid": root["fields"].get("ProcessGuid"),
                "start_utc": timestamp(start), "end_utc": timestamp(end),
            }
        if monotonic() >= deadline:
            raise RuntimeError("The existing Sysmon channel did not record the benign process creation event.")
        sleep(0.4)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-root", type=Path,
                        default=Path(sys.executable).parent.parent / "project" / "results")
    args = parser.parse_args()
    require_vmware()
    media = Path(__file__).resolve().parent
    system = Path(os.environ["SystemRoot"]) / "System32"
    image = system / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    archived_xml = media / "archived-benign-events.xml"
    archived = json.loads((media / "archived-benign-manifest.json").read_text(encoding="utf-8-sig"))
    if archived["source_kind"] != "existing_guest_capture" or digest(archived_xml) != archived["events_sha256"]:
        raise RuntimeError("The archived Sysmon capture differs from its manifest.")

    run_id = uuid4().hex
    out = (args.output_root / f"benign-association-{run_id}").resolve()
    out.mkdir(parents=True, exist_ok=False)
    report = {
        "time_utc": timestamp(utc_now()), "scope": "built-in Windows PowerShell benign association check",
        "status": "started", "collector_sha256": digest(Path(__file__)),
    }
    try:
        sample_sha256 = digest(image)
        record = Scanner().scan(image).as_dict()
        if record["status"] != "scanned" or record["sha256"] != sample_sha256:
            raise RuntimeError("Expected a complete PE scan with the matching Windows PowerShell SHA-256.")
        report.update(sample_sha256=sample_sha256, archived_sample_sha256=archived["sample_sha256"],
                      static_status=record["status"], static_verdict=record["verdict"])
        static_path = out / "static.jsonl"
        with static_path.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(json.dumps(record, ensure_ascii=False) + "\n")

        if sample_sha256 == archived["sample_sha256"] and str(image).casefold() == archived["guest_image"].casefold():
            report["capture_mode"] = "archived_benign_capture"
            xml = archived_xml.read_bytes()
            manifest = {key: archived[key] for key in (
                "schema_version", "source_kind", "run_id", "sample_sha256", "guest_image",
                "computer_name", "root_process_guid", "start_utc", "end_utc",
            )}
        else:
            report["capture_mode"] = "fresh_benign_capture"
            xml, manifest = capture_benign_process(image, system / "wevtutil.exe", sample_sha256, run_id)
        if digest(image) != sample_sha256:
            raise RuntimeError("The Windows PowerShell image changed during collection.")

        events_path = out / "events.xml"
        with events_path.open("xb") as stream:
            stream.write(xml)
        manifest_path = out / "analysis-manifest.json"
        manifest.update(events_sha256=digest(events_path), static_results_sha256=digest(static_path))
        write_json(manifest_path, manifest)
        rule = media / "proc_creation_suspicious_powershell.yml"
        bound = correlate_sample(events_path, manifest_path, static_path, [rule])
        write_json(out / "correlation.json", bound)

        roots = [row["event_record_id"] for row in bound["process_tree"] if row["is_root"]]
        hits = [{key: row[key] for key in ("rule_id", "event_record_id", "event_id", "scope")}
                for row in bound["associated_sigma_matches"]]
        report.update(source_kind=bound["source_kind"], association_status=bound["association_status"],
                      root_process_guid=bound["root_process_guid"], root_event_record_id=roots,
                      associated_sigma_hits=hits, issues=bound["issues"], automatic_action=bound["automatic_action"],
                      events_sha256=manifest["events_sha256"], static_results_sha256=manifest["static_results_sha256"])
        expected = [row for row in hits if row["rule_id"] == SIGMA_RULE_ID and row["event_id"] == 1 and row["scope"] == "root"]
        if (bound["association_status"] != "bound" or len(roots) != 1 or len(expected) != 1
                or expected[0]["event_record_id"] != roots[0] or bound["automatic_action"] != "none"):
            raise RuntimeError("The correlation did not pass the benign association acceptance checks.")
        report["status"] = "passed"
    except (OSError, ValueError, RuntimeError, ParseError, subprocess.TimeoutExpired) as exc:
        report.update(status="failed", error=str(exc))
        print(f"Association check failed: {exc}", file=sys.stderr)
    finally:
        path = out / "share-benign-association.json"
        write_json(path, report)
        print(f"Share report: {path}")
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
