"""Offline course audit. Only read report metadata, manifests and existing event logs."""
import argparse
from collections import Counter
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from peguard.course_replay import debugger_pairs, procmon_fields
from peguard.sigma_events import (WINDOWS_EVENT_IDS, iter_sysmon_xml,
                                  load_debugger_rules, load_sigma_rules)

COURSE = ROOT / "rules/course"


def digest(data):
    return sha256(data).hexdigest()


def rows(data):
    return csv.DictReader(io.StringIO(data.decode("utf-8-sig"), newline=""))


def replay(root):
    report = {"files": {}, "rules": {}, "sources": [], "hits": [], "controls": []}
    inventories = {}
    four = root / "第四次实验/虚拟机实验结果记录/lab4_dynamic_results"
    six = root / "第六次实验/lab6_results"

    def read(path, manifest=None):
        data = path.read_bytes()
        if manifest:
            key = path.relative_to(manifest).as_posix()
            item = inventories[manifest][key]
            if digest(data) != item["sha256"].lower() or len(data) != int(item["bytes"]):
                raise ValueError(f"archive checksum mismatch: {key}")
        report["files"][path.relative_to(root).as_posix()] = digest(data)
        return data

    inventories[four] = {x["path"]: x for x in json.loads(read(four / "evidence_manifest.json"))["files"]}
    inventories[six] = {x["relative_path"]: x for x in rows(read(six / "SHA256SUMS.csv"))}
    for number in "一二三四五六七八":
        doc, = (root / f"第{number}次实验").glob("实验*实验报告*.docx")
        read(doc)
    inventory = COURSE / "textbook-inventory.jsonl"
    report["inventory_sha256"] = digest(inventory.read_bytes().replace(b"\r\n", b"\n"))
    known = {Path(r["sample_id"]).name: r["sha256"]
             for r in map(json.loads, inventory.read_text("utf-8").splitlines())}
    samples = json.loads(read(four / "static/sample_inventory.json", four))
    native = list(rows(read(six / "sample_manifest.csv", six)))
    for sample_list, field in ((samples, "file"), (native, "filename")):
        if len({s[field] for s in sample_list}) != 4 or any(
                known[s[field]] != s["sha256"] for s in sample_list):
            raise ValueError("experiment and textbook inventories disagree")

    sigma_files = sorted((COURSE / "sigma").rglob("*.yml"))
    native_files = sorted((COURSE / "native_sigma").glob("*.yml"))
    for path in sigma_files + native_files:
        report["rules"][path.relative_to(COURSE).as_posix()] = digest(path.read_bytes().replace(b"\r\n", b"\n"))
    sigma = load_sigma_rules(sigma_files)
    api = load_debugger_rules(native_files)
    textbook = load_sigma_rules(sorted((COURSE / "sigma/textbook").glob("*.yml")))
    if len({r.rule_id for r in sigma + api}) != len(sigma + api):
        raise ValueError("duplicate Sigma id")

    def source(path, kind):
        item = dict(path=path.relative_to(root).as_posix(), kind=kind, records=0, eligible=0)
        report["sources"].append(item)
        return item

    def match(src, fields, rules, **context):
        src["eligible"] += 1
        normalized = {k.lower(): v for k, v in fields.items()}
        for rule in rules:
            if rule.predicate(normalized):
                report["hits"].append(dict(source=src["path"], kind=src["kind"],
                                           title=rule.title, id=rule.rule_id, **context))

    controls = root / "第三次实验/虚拟机实验结果记录/lab3_tool_setup/verification"
    paths = sorted(p for p in four.rglob("*.CSV") if p.parent.name == "monitoring")
    if len(paths) != 17:
        raise ValueError("unexpected Procmon archive size")
    for path in paths + [controls / "procmon_lab3.CSV"]:
        control = path.parent == controls
        data = read(path, None if control else four)
        src = source(path, "procmon_control" if control else "procmon")
        for n, row in enumerate(rows(data), 1):
            src["records"] += 1
            projected = procmon_fields(row)
            if projected:
                category, fields = projected
                match(src, fields, [r for r in textbook if r.event_id == WINDOWS_EVENT_IDS[category]],
                      row=n, time_of_day=row["Time of Day"], pid=row["PID"], actor=row["Process Name"],
                      operation=row["Operation"], target=Path(row["Path"].replace("\\", "/")).name)

    runs = sorted((six / "native_runs").glob("*/*/debug_events.jsonl"))
    if len(runs) != 10:
        raise ValueError("unexpected number of native runs")
    for path in runs:
        events = [json.loads(line) for line in read(path, six).splitlines()]
        run = json.loads(read(path.with_name("run.json"), six))
        if events != run["events"]:
            raise ValueError("run and event stream disagree")
        image = Path(events[0]["executable"].replace("\\", "/")).name
        if image != "rundll32.exe" and events[0]["sha256"] != known[image]:
            raise ValueError("unexpected executable digest")
        src = source(path, "native_debugger")
        src["records"] = len(events)
        for call, ret, fields in debugger_pairs(events, run["pid"]):
            match(src, fields, api, pid=run["pid"], actor=image, call=call["event"],
                  returned=ret["event"], time=ret["time"], api=call["api"],
                  result=ret["result_signed"], error_if_failed=(
                      ret.get("thread_last_error_value") if (call["api"] == "CreateServiceA"
                      and ret["result_signed"] == 0) or ret["result_signed"] == -1 else None))
            if call["api"] == "connect" and ret["result_signed"] == -1:
                report["controls"].append(dict(source=src["path"], returned=ret["event"],
                    error=ret["thread_last_error_value"], matched=any(
                        r.predicate({k.lower(): v for k,v in fields.items()}) for r in api)))

    # Record summaries have basenames, not paths. Never infer hashes, GUIDs or directories.
    excerpt = COURSE / "evidence/lab11-event-excerpt.csv"
    report["excerpt_sha256"] = digest(excerpt.read_bytes().replace(b"\r\n", b"\n"))
    src = dict(path=excerpt.relative_to(ROOT).as_posix(), kind="report_excerpt", records=0, eligible=0)
    report["sources"].append(src)
    for row in rows(excerpt.read_bytes()):
        src["records"] += 1
        event_id = int(row["event_id"])
        fields = {"Image": "\\" + row["image_basename"]}
        if row["target_basename"]:
            fields["TargetFilename"] = "\\" + row["target_basename"]
        match(src, fields, [r for r in textbook if r.event_id == event_id],
              record=row["record_id"], pid=row["pid"], actor=row["image_basename"],
              target=row["target_basename"], time_of_day=row["time_of_day"])

    folder = root / "第五次实验/虚拟机实验结果记录/lab5_results/03_sysmon"
    seen = {}
    for name in ("lab5_capture.xml", "legacy_capture.xml", "appcontainer_attempts.xml"):
        path = folder / name
        data = read(path)
        key = digest(data)
        if key in seen:
            report["duplicate_xml"] = [seen[key], name]
            continue
        seen[key] = name
        src = source(path, "sysmon")
        for event in iter_sysmon_xml(io.BytesIO(data), strict=True, require_event_document=True):
            src["records"] += 1
            if event["event_id"] in WINDOWS_EVENT_IDS.values():
                match(src, event["fields"], [r for r in sigma if r.event_id == event["event_id"]],
                      record=event["record_id"], event_id=event["event_id"])
    report["counts"] = dict(Counter(h["title"] for h in report["hits"]))
    report["code"] = {name: digest((ROOT / name).read_bytes().replace(b"\r\n", b"\n"))
                      for name in ("src/peguard/course_replay.py", "src/peguard/sigma_events.py",
                                   "scripts/replay-textbook-sigma.py")}
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, default=ROOT.parent / "实验")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--output", type=Path, help="New JSON file, never overwrite")
    action.add_argument("--check", type=Path, help="Verify sources, code, rules and all hits")
    args = parser.parse_args()
    result = replay(args.archive)
    if args.check:
        expected = json.loads(args.check.read_text("utf-8"))
        changed = sorted(k for k in result.keys() | expected.keys() if result.get(k) != expected.get(k))
        if changed:
            raise SystemExit(f"Replay differs in: {changed}")
        print("Verified archived replay")
    else:
        with args.output.open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(result, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
    print(json.dumps(result["counts"], ensure_ascii=False, indent=2))
