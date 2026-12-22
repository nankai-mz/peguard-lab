"""Bind one static result to an exported, bounded Sysmon process tree.

No PE execution or automatic disposition. A source manifest is self-reported;
digest equality establishes internal consistency, not trusted collector identity.
Static verdicts are preserved instead of reconstructing incomplete fusion inputs.
"""

from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path, PureWindowsPath
import re
import uuid

from .sigma_events import iter_sysmon_xml, load_sigma_rules


def _digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _hash(value, name: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise ValueError(f"{name} requires a SHA-256 digest")
    return value.lower()


def _time(value) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise ValueError("missing UTC offset")
        return parsed.astimezone(timezone.utc)
    except (AttributeError, TypeError, ValueError) as exc:
        raise ValueError(f"Expected timestamp with UTC offset: {value!r}") from exc


def _sysmon_utc_time(fields, fallback: datetime) -> datetime:
    value = fields.get("utctime")
    return _time(value.replace(" ", "T", 1) + "Z") if value else fallback


def _guid(value) -> str:
    try:
        parsed = uuid.UUID(value.strip("{}"))
        if parsed.int == 0:
            raise ValueError("zero GUID")
        return str(parsed)
    except (AttributeError, TypeError, ValueError) as exc:
        raise ValueError("Expected nonzero process GUID") from exc


def _image(value) -> str:
    if not isinstance(value, str):
        raise ValueError("Expected absolute guest image path")
    path = PureWindowsPath(value)
    if not path.is_absolute() or ".." in path.parts or path.drive.startswith("\\\\"):
        raise ValueError("Expected absolute local guest image path without traversal")
    return str(path).casefold()


def _event_sha256(text: str) -> str:
    values = [piece.split("=", 1)[1].strip() for piece in text.split(",")
              if "=" in piece and piece.split("=", 1)[0].strip().casefold() == "sha256"]
    if len(values) != 1:
        raise ValueError("Root event must contain exactly one SHA256 in Hashes")
    return _hash(values[0], "root event Hashes")


def correlate_sample(events_path: Path, manifest_path: Path, static_results_path: Path,
                     rule_paths: list[Path], allow_synthetic: bool = False) -> dict:
    limits = [(manifest_path, 64 * 1024), (events_path, 100 * 1024 * 1024),
              (static_results_path, 512 * 1024 * 1024)]
    for path, limit in limits:
        if path.stat().st_size > limit:
            raise ValueError(f"Correlation input exceeds size limit: {path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
        raise ValueError("Expected sample association manifest schema_version 1")
    source = manifest.get("source_kind")
    if source not in {"guest_sysmon_analysis", "existing_guest_capture"}:
        if not (source == "synthetic_fixture" and allow_synthetic):
            raise ValueError("Expected guest capture; synthetic fixtures require explicit opt-in")
    run_id = manifest.get("run_id")
    if not isinstance(run_id, str) or not re.fullmatch(r"[0-9a-f]{32}", run_id):
        raise ValueError("Invalid run_id")
    sample_hash = _hash(manifest.get("sample_sha256"), "sample_sha256")
    root_guid = _guid(manifest.get("root_process_guid"))
    sample_image = _image(manifest.get("guest_image"))
    computer = manifest.get("computer_name")
    if not isinstance(computer, str) or not computer.strip():
        raise ValueError("Missing computer_name")
    computer = computer.strip()
    start, end = _time(manifest.get("start_utc")), _time(manifest.get("end_utc"))
    if not 0 < (end - start).total_seconds() <= 300:
        raise ValueError("Association window must be positive and within five minutes")
    resources = [events_path, manifest_path, static_results_path, *rule_paths,
                 Path(__file__), Path(__file__).with_name("sigma_events.py")]
    digests = {str(path.resolve()): _digest(path) for path in resources}
    issues = []
    events_hash = digests[str(events_path.resolve())]
    static_hash = digests[str(static_results_path.resolve())]
    if events_hash != _hash(manifest.get("events_sha256"), "events_sha256"):
        issues.append("XML SHA-256 differs from association manifest")
    if static_hash != _hash(manifest.get("static_results_sha256"), "static_results_sha256"):
        issues.append("Static JSONL SHA-256 differs from association manifest")

    static, candidate_count, record_count = None, 0, 0
    with static_results_path.open(encoding="utf-8-sig") as stream:
        while True:
            line = stream.readline(1024 * 1024 + 1)
            if not line:
                break
            if len(line.encode("utf-8")) > 1024 * 1024:
                raise ValueError("Static JSONL record exceeds 1 MiB")
            if not line.strip():
                continue
            record_count += 1
            if record_count > 200000:
                raise ValueError("Too many static scan records")
            item = json.loads(line)
            if not isinstance(item, dict):
                raise ValueError("Expected static scan JSONL objects")
            value = item.get("sha256")
            if isinstance(value, str) and value.casefold() == sample_hash:
                candidate_count += 1
                static = item if candidate_count == 1 else None
    if candidate_count != 1:
        issues.append(f"Expected exactly one static result for sample SHA-256; found {candidate_count}")
    elif (static.get("status") != "scanned" or
          static.get("verdict") not in {"malicious", "suspicious", "no_detection"} or
          not isinstance(static.get("path"), str) or not static["path"]):
        issues.append("Static result must be a complete scan with path and valid verdict")

    rules = load_sigma_rules(rule_paths)
    supported_event_ids = {1, *(rule.event_id for rule in rules)}
    indexed, children, excluded = {}, defaultdict(list), Counter()
    record_ids, root_candidates, behavior_events, events_seen = set(), [], [], 0
    for event in iter_sysmon_xml(events_path, strict=True):
        events_seen += 1
        if events_seen > 100000:
            raise ValueError("Too many events for bounded association")
        if event["event_id"] not in supported_event_ids:
            excluded["unsupported_event_id"] += 1
            continue
        fields = {key.casefold(): value for key, value in event["fields"].items()}
        try:
            guid = _guid(fields.get("processguid"))
        except ValueError:
            excluded["invalid_process_guid"] += 1
            continue
        is_creation = event["event_id"] == 1
        if is_creation and guid == root_guid:
            root_candidates.append(event)
        if (event.get("computer") or "").casefold() != computer.casefold():
            excluded["different_computer"] += 1
            continue
        try:
            event_time = _time(event.get("time_utc"))
        except ValueError:
            excluded["invalid_event_time"] += 1
            continue
        if not start <= event_time <= end:
            excluded["outside_window"] += 1
            continue
        record_id = event.get("record_id")
        if not is_creation:
            if not isinstance(record_id, str) or not record_id.isdecimal() or int(record_id) <= 0:
                excluded["invalid_behavior_record_id"] += 1
                continue
            if record_id in record_ids:
                issues.append("Duplicate in-scope event record ID")
                continue
            record_ids.add(record_id)
            behavior_events.append((event_time, guid, event, fields))
            continue
        pid = fields.get("processid", "")
        if not isinstance(record_id, str) or not record_id.isdecimal() or not pid.isdecimal() or int(pid) <= 0:
            issues.append("In-scope creation event lacks a valid record ID or positive PID")
            continue
        if guid in indexed or record_id in record_ids:
            issues.append("Duplicate in-scope process GUID or event record ID")
            continue
        record_ids.add(record_id)
        try:
            # Sysmon UtcTime has no suffix but is explicitly UTC. Use process
            # creation time for parent chronology, not delayed log emission time.
            creation_time = _sysmon_utc_time(fields, event_time)
        except ValueError:
            issues.append("In-scope creation event has invalid UtcTime")
            continue
        if not start <= creation_time <= end:
            issues.append("In-scope creation event UtcTime is outside the collection window")
            continue
        try:
            parent_guid = _guid(fields.get("parentprocessguid"))
        except ValueError:
            parent_guid = None
            excluded["missing_parent_guid"] += 1
        row = {"event": event, "fields": fields, "guid": guid, "parent": parent_guid,
               "event_time": event_time, "creation_time": creation_time}
        indexed[guid] = row
        if parent_guid:
            children[parent_guid].append(guid)
    if len(root_candidates) != 1 or root_guid not in indexed:
        issues.append("Expected one root creation event on the selected computer inside the window")
    root = indexed.get(root_guid)
    if root:
        try:
            if _event_sha256(root["fields"].get("hashes", "")) != sample_hash:
                issues.append("Root image SHA-256 differs from selected sample")
            if _image(root["fields"].get("image")) != sample_image:
                issues.append("Root image path differs from guest_image")
        except ValueError as exc:
            issues.append(str(exc))

    related, queue = set(), deque([root_guid] if root else [])
    while queue:
        guid = queue.popleft()
        if guid in related:
            issues.append("Cycle or duplicated membership in process tree")
            continue
        related.add(guid)
        for child in children.get(guid, []):
            if indexed[child]["creation_time"] < indexed[guid]["creation_time"]:
                issues.append("Child creation precedes associated parent")
            else:
                queue.append(child)
    candidate_events, process_rows = [], []
    for guid in sorted(related, key=lambda value: (indexed[value]["creation_time"], value)):
        row = indexed[guid]
        event, fields = row["event"], row["fields"]
        process_rows.append({"process_guid": guid, "parent_process_guid": row["parent"],
                             "process_id": int(fields["processid"]), "event_record_id": event["record_id"],
                             "image": fields.get("image"), "time_utc": event["time_utc"], "is_root": guid == root_guid})
        candidate_events.append((guid, event, fields))
    for event_time, guid, event, fields in sorted(behavior_events, key=lambda row: (row[0], row[2]["record_id"])):
        if guid not in related:
            excluded["behavior_outside_process_tree"] += 1
            continue
        process = indexed[guid]
        try:
            same_image = _image(fields.get("image")) == _image(process["fields"].get("image"))
        except ValueError:
            same_image = False
        if not same_image:
            excluded["behavior_image_mismatch"] += 1
            continue
        try:
            occurrence = _sysmon_utc_time(fields, event_time)
        except ValueError:
            excluded["invalid_behavior_time"] += 1
            continue
        if not process["creation_time"] <= occurrence <= end or event_time < process["creation_time"]:
            excluded["behavior_outside_process_lifetime_window"] += 1
            continue
        candidate_events.append((guid, event, fields))

    matches = []
    for guid, event, fields in candidate_events:
        for rule in rules:
            if event["event_id"] == rule.event_id and rule.predicate(fields):
                matches.append({"rule_id": rule.rule_id, "rule_title": rule.title,
                                "event_record_id": event["record_id"], "process_guid": guid,
                                "image": fields.get("image"), "time_utc": event["time_utc"],
                                "event_id": event["event_id"],
                                "scope": "root" if guid == root_guid else "descendant"})
    for name, digest in digests.items():
        if _digest(Path(name)) != digest:
            issues.append(f"Input or rule changed during association: {name}")
    passed = not issues
    return {
        "schema_version": 1, "correlation_passed": passed,
        "association_status": "bound" if passed else "unbound", "source_kind": source, "run_id": run_id,
        "sample_sha256": sample_hash, "computer_name": computer, "guest_image": manifest["guest_image"],
        "window_utc": {"start": start.isoformat(), "end": end.isoformat()},
        "root_process_guid": root_guid, "static_result": static, "static_candidates": candidate_count,
        "events_seen": events_seen, "excluded_event_counts": dict(excluded),
        "unrelated_in_scope_processes": len(indexed) - len(related),
        "process_tree": process_rows, "candidate_sigma_matches": matches,
        "associated_sigma_matches": matches if passed else [],
        "review_recommendation": ("insufficient_evidence" if not passed else
                                  "review" if matches or static["verdict"] != "no_detection" else "no_alert_in_observed_scope"),
        "automatic_action": "none", "issues": issues, "resources_sha256": digests,
        "capture_completeness": "not_attested",
        "verification_scope": "Internal content consistency and observed process-tree association; source identity is self-reported",
        "coverage_note": "Only observed process-tree events within five minutes and selected rule categories are matched. Missing edges, unobserved behavior, and spoofed telemetry are not resolved. Static verdict is unchanged.",
    }
