"""Check integrity and correlate a bounded, benign Sysmon smoke-test run."""

import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path, PureWindowsPath
import re
import uuid

from .sigma_events import iter_sysmon_xml, load_sigma_rules, scan_events

ENCODED_RULE_ID = "63148151-2c1d-4f11-a499-e8ad71b4a688"
CASES = {"plain_powershell": "powershell.exe", "encoded_powershell": "powershell.exe",
         "notepad": "notepad.exe"}


def _time(value: str) -> datetime:
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if result.tzinfo is None:
            raise ValueError("timezone missing")
        return result.astimezone(timezone.utc)
    except (AttributeError, TypeError, ValueError) as exc:
        raise ValueError(f"Expected timestamp with UTC offset: {value!r}") from exc


def verify_sysmon_run(events_path: Path, manifest_path: Path, rule_paths: list[Path],
                      allow_synthetic: bool = False) -> dict:
    if manifest_path.stat().st_size > 64 * 1024 or events_path.stat().st_size > 100 * 1024 * 1024:
        raise ValueError("Smoke-test input exceeds size limit")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 2:
        raise ValueError("Expected smoke-test manifest schema_version 2")
    kind = manifest.get("source_kind")
    if kind != "guest_sysmon_export" and not (allow_synthetic and kind == "synthetic_fixture"):
        raise ValueError("Expected guest Sysmon export; synthetic fixtures require explicit opt-in")
    run_id = manifest.get("run_id")
    if not isinstance(run_id, str) or not re.fullmatch(r"[0-9a-f]{32}", run_id):
        raise ValueError("Invalid run_id")
    marker_prefix = f"PEGUARD_SMOKE_{run_id}"
    start, end = _time(manifest.get("start_utc")), _time(manifest.get("end_utc"))
    if not 0 < (end - start).total_seconds() <= 300:
        raise ValueError("Smoke-test time window must be within five minutes")
    computer = manifest.get("computer_name")
    if not isinstance(computer, str) or not computer.strip():
        raise ValueError("Missing guest computer name")
    cases = manifest.get("cases")
    if not isinstance(cases, list) or len(cases) != len(CASES):
        raise ValueError("Expected three distinct smoke-test cases")
    names, pids = set(), set()
    for case in cases:
        if not isinstance(case, dict) or case.get("name") not in CASES:
            raise ValueError("Unknown smoke-test case")
        name, pid = case["name"], case.get("process_id")
        if name in names or type(pid) is not int or pid <= 0 or pid in pids:
            raise ValueError("Case names and positive process IDs must be unique")
        names.add(name)
        pids.add(pid)
    expected_digest = manifest.get("events_sha256")
    if not isinstance(expected_digest, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", expected_digest):
        raise ValueError("Missing events SHA-256")
    digest = hashlib.sha256()
    with events_path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    issues = []
    if digest.hexdigest() != expected_digest.lower():
        issues.append("XML SHA-256 differs from collector manifest")

    indexed = {pid: [] for pid in pids}
    event_count = 0
    for event in iter_sysmon_xml(events_path):
        event_count += 1
        if event_count > 100000:
            raise ValueError("Too many events for a smoke-test window")
        if event["event_id"] != 1:
            continue
        pid_text = event["fields"].get("ProcessId", "")
        if pid_text.isdecimal() and int(pid_text) in indexed:
            indexed[int(pid_text)].append(event)

    rules = load_sigma_rules(rule_paths)
    if ENCODED_RULE_ID not in {rule.rule_id for rule in rules}:
        raise ValueError("Encoded PowerShell Sigma rule must be included")
    matches = list(scan_events(events_path, rules))
    rows, seen_guids = [], set()
    for case in cases:
        name, pid = case["name"], case["process_id"]
        candidates = indexed[pid]
        case_issues = []
        row = {"name": name, "process_id": pid, "event_count": len(candidates),
               "expected_rule_ids": [ENCODED_RULE_ID] if name == "encoded_powershell" else []}
        if len(candidates) != 1:
            case_issues.append("Expected exactly one process creation event for this PID")
        else:
            event = candidates[0]
            fields = event["fields"]
            image = fields.get("Image", "")
            command = fields.get("CommandLine", "")
            guid = fields.get("ProcessGuid", "")
            record_id = event.get("record_id")
            row.update(event_record_id=record_id, process_guid=guid, image=image,
                       event_time_utc=event.get("time_utc"))
            if PureWindowsPath(image).name.casefold() != CASES[name]:
                case_issues.append("Image differs from expected smoke-test process")
            try:
                canonical_guid = str(uuid.UUID(guid.strip("{}")))
                if canonical_guid in seen_guids:
                    raise ValueError("duplicate process GUID")
                seen_guids.add(canonical_guid)
            except (ValueError, AttributeError):
                case_issues.append("Missing, invalid or duplicated ProcessGuid")
            if not isinstance(record_id, str) or not record_id.isdecimal():
                case_issues.append("Missing event record ID")
            try:
                if not start <= _time(event.get("time_utc")) <= end:
                    case_issues.append("Event is outside this run's collection window")
            except ValueError:
                case_issues.append("Missing or invalid event UTC time")
            actual_computer = event.get("computer") or ""
            if actual_computer.casefold().split(".")[0] != computer.casefold().split(".")[0]:
                case_issues.append("Event computer differs from collector manifest")
            suffix = {"plain_powershell": "PLAIN", "encoded_powershell": "ENCODED",
                      "notepad": "NOTEPAD"}[name]
            marker = f"{marker_prefix}_{suffix}"
            if name == "encoded_powershell":
                token = re.search(r'(?i)(?:^|\s)-encodedcommand\s+["\x27]?([A-Za-z0-9+/=]+)', command)
                try:
                    decoded = base64.b64decode(token.group(1), validate=True).decode("utf-16-le")
                    if decoded.strip() != f"Write-Output '{marker}'":
                        raise ValueError("unexpected encoded content")
                except (AttributeError, ValueError, UnicodeError):
                    case_issues.append("Encoded command is not this run's harmless marker")
            elif marker not in command:
                case_issues.append("Run marker absent from command line")
            rule_ids = [match["rule_id"] for match in matches
                        if match["event_record_id"] == record_id and match["process_guid"] == guid]
            row["matched_rule_ids"] = rule_ids
            if sorted(rule_ids) != row["expected_rule_ids"]:
                case_issues.append("Sigma positive/negative expectation failed")
        row["passed"] = not case_issues
        row["issues"] = case_issues
        issues.extend(f"{name}: {issue}" for issue in case_issues)
        rows.append(row)
    related_ids = {row.get("event_record_id") for row in rows}
    return {
        "schema_version": 1, "passed": not issues, "source_kind": kind,
        "run_id": run_id, "computer_name": computer,
        "events_sha256": digest.hexdigest(), "events_seen": event_count,
        "cases": rows, "issues": issues,
        "out_of_scope_sigma_matches": [match for match in matches
                                       if match["event_record_id"] not in related_ids],
        "verification_scope": "XML integrity and run correlation; collector identity is self-reported",
    }
