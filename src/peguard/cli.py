"""Command line entry point for scanning, management, and reproducible scoring."""

import argparse
from collections import Counter
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time
import uuid
import xml.etree.ElementTree as ET

from .benchmark import evaluate
from .scanner import Scanner
from .signatures import YARA_GROUPS, load_hash_db, load_yara_rules, select_yara_paths
from .fuzzy import FuzzyDatabase
from .quarantine import QuarantineManager
from .history import HistoryManager


def _paths(inputs: list[Path], recursive: bool, excluded: Path | None, on_error=None):
    seen = set()

    def walk_error(error):
        if on_error is not None:
            on_error(error)
        else:
            print(f"peguard: directory skipped: {error}", file=sys.stderr)

    def linked(path):
        info = path.lstat()
        return stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT

    def candidates(source):
        if linked(source) or source.is_file():
            yield source
        elif source.is_dir():
            for root, dirs, files in os.walk(source, followlinks=False, onerror=walk_error):
                for name in sorted(files):
                    yield Path(root) / name
                if not recursive:
                    break
                for name in dirs.copy():
                    try:
                        if not linked(Path(root) / name):
                            continue
                    except OSError as exc:
                        walk_error(exc)
                    dirs.remove(name)
        else:
            raise ValueError(f"input does not exist: {source}")

    for source in inputs:
        try:
            for path in candidates(source):
                key = Path(os.path.abspath(path))
                if key not in seen and (excluded is None or key != excluded):
                    seen.add(key)
                    yield path
        except FileNotFoundError:
            raise ValueError(f"input does not exist: {source}") from None
        except OSError as exc:
            walk_error(exc)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="peguard", description="Multi-engine defensive PE malware scanner")
    sub = parser.add_subparsers(dest="command", required=True)

    # 1. SCAN
    scan = sub.add_parser("scan", help="scan PE files and output JSONL")
    scan.add_argument("inputs", nargs="+", type=Path)
    scan.add_argument("--recursive", action="store_true")
    scan.add_argument("--workers", type=int, default=4)
    scan.add_argument("--completion-order", action="store_true", help="emit finished tasks first to avoid slow-file queue stalls")
    scan.add_argument("--hash-only", action="store_true", help="compute SHA-256 without detection")
    scan.add_argument("--hash-db", type=Path)
    scan.add_argument("--yara-rule", type=Path, action="append", default=[])
    scan.add_argument("--yara-group", choices=YARA_GROUPS, action="append", default=[])
    scan.add_argument("--fuzzy-db", type=Path, help="SSDeep & TLSH fuzzy signature JSON database")
    scan.add_argument("--max-file-mib", type=int, default=512)
    scan.add_argument("--yara-timeout", type=int, default=10)
    scan.add_argument("--fuzzy-hashes", action="store_true", help="compute SSDeep and TLSH in the same read pass")
    scan.add_argument("--ai-model", type=Path, help="EMBER2024 LightGBM model with matching .json sidecar")
    scan.add_argument("--ai-max-file-mib", type=int, default=64)
    scan.add_argument("--quarantine-malicious", action="store_true", help="automatically isolate files determined to be malicious")
    scan.add_argument("--record-history", action="store_true", help="record scan session in local SQLite database")
    scan.add_argument("--output", type=Path, help="JSONL path; stdout if omitted")

    # 2. COMPARE
    compare = sub.add_parser("compare", help="compare two PE files using SSDeep and TLSH")
    compare.add_argument("first", type=Path)
    compare.add_argument("second", type=Path)

    # 3. EVALUATE
    score = sub.add_parser("evaluate", help="score frozen scan output against CSV labels")
    score.add_argument("--manifest", type=Path, required=True)
    score.add_argument("--results", type=Path, required=True)
    score.add_argument("--count-suspicious", action="store_true")

    perf = sub.add_parser("benchmark", help="measure a SHA-256-frozen corpus in fresh processes")
    perf.add_argument("--manifest", type=Path, required=True)
    perf.add_argument("--output-dir", type=Path, required=True, help="new directory; existing output is never overwritten")
    perf.add_argument("--workers", type=int, nargs="+", default=[1, 2, 4, 8])
    perf.add_argument("--repeats", type=int, default=3)
    perf_order = perf.add_mutually_exclusive_group()
    perf_order.add_argument("--completion-order", action="store_true")
    perf_order.add_argument("--compare-order", action="store_true", help="interleave input/completion order in the same frozen suite")
    perf.add_argument("--seed", type=int, default=2026)
    perf.add_argument("--hash-db", type=Path)
    perf.add_argument("--yara-rule", type=Path, action="append", default=[])
    perf.add_argument("--yara-group", choices=YARA_GROUPS, action="append", default=[])
    perf.add_argument("--fuzzy-hashes", action="store_true")
    perf.add_argument("--fuzzy-db", type=Path)
    perf.add_argument("--ai-model", type=Path)
    perf.add_argument("--max-file-mib", type=int, default=512)
    perf.add_argument("--yara-timeout", type=int, default=10)
    perf.add_argument("--ai-max-file-mib", type=int, default=64)

    # 4. TRAIN-EMBER
    train = sub.add_parser("train-ember", help="train an EMBER2024 PE LightGBM model from vectorized train data")
    train.add_argument("--data-dir", type=Path, required=True)
    train.add_argument("--split-index", type=Path, help="Chronological train/early_stop/calibration CSV")
    train.add_argument("--model-out", type=Path, required=True)
    train.add_argument("--max-samples", type=int, default=200_000)
    train.add_argument("--seed", type=int, default=2026)
    train.add_argument("--target-fpr", type=float, default=0.001)
    train.add_argument("--threads", type=int, default=4)

    # 5. VM-CHECK
    vm = sub.add_parser("vm-check", help="read-only VMware readiness check")
    vm.add_argument("--vmx", type=Path, required=True)
    vm.add_argument("--vmrun", type=Path)

    # 6. SIGMA-SCAN
    sigma = sub.add_parser("sigma-scan", help="evaluate supported Sigma rules against exported Sysmon XML")
    sigma.add_argument("--events", type=Path, required=True)
    sigma.add_argument("--rule", type=Path, action="append", required=True)
    sigma.add_argument("--output", type=Path)

    associate = sub.add_parser("correlate", help="bind a static SHA-256 result to a bounded Sysmon process tree")
    associate.add_argument("--events", type=Path, required=True)
    associate.add_argument("--analysis-manifest", type=Path, required=True)
    associate.add_argument("--scan-results", type=Path, required=True)
    associate.add_argument("--rule", type=Path, action="append", required=True)
    associate.add_argument("--allow-synthetic", action="store_true")
    associate.add_argument("--output", type=Path, help="new report path; existing file is never overwritten")

    # 7. QUARANTINE
    quar = sub.add_parser("quarantine", help="manage secure isolation vault")
    quar_sub = quar.add_subparsers(dest="quar_action", required=True)
    quar_sub.add_parser("list", help="list all quarantined items")
    q_isolate = quar_sub.add_parser("isolate", help="manually isolate a file into quarantine vault")
    q_isolate.add_argument("file", type=Path)
    q_isolate.add_argument("--reason", default="Manual isolation")
    q_restore = quar_sub.add_parser("restore", help="restore quarantined item")
    q_restore.add_argument("id", type=str)
    q_restore.add_argument("--dest", type=Path, help="optional custom destination path")
    q_restore.add_argument("--overwrite", action="store_true")
    q_del = quar_sub.add_parser("delete", help="permanently delete item from vault")
    q_del.add_argument("id", type=str)
    quar_sub.add_parser("clear", help="permanently delete all quarantined items")

    verify = sub.add_parser("verify-sysmon", help="verify a benign guest Sysmon self-test run")
    verify.add_argument("--events", type=Path, required=True)
    verify.add_argument("--run-manifest", type=Path, required=True)
    verify.add_argument("--rule", type=Path, action="append", required=True)
    verify.add_argument("--output", type=Path)
    verify.add_argument("--allow-synthetic", action="store_true", help="only for clearly labeled synthetic fixtures")

    # 8. HISTORY
    hist = sub.add_parser("history", help="inspect scan session history and threat database")
    hist_sub = hist.add_subparsers(dest="hist_action", required=True)
    h_list = hist_sub.add_parser("list", help="list recent scan sessions")
    h_list.add_argument("--limit", type=int, default=20)
    h_threats = hist_sub.add_parser("threats", help="list threats recorded in a scan session")
    h_threats.add_argument("session_id", type=str)

    # 9. GUI
    sub.add_parser("gui", help="launch desktop GUI application (PySide6)")

    args = parser.parse_args(argv)

    try:
        if args.command == "gui":
            from .ui.app import run_gui
            return run_gui()

        if args.command == "quarantine":
            qm = QuarantineManager()
            if args.quar_action == "list":
                items = [r.as_dict() for r in qm.list_all()]
                print(json.dumps(items, ensure_ascii=False, indent=2))
                return 0
            if args.quar_action == "isolate":
                rec = qm.quarantine_file(args.file, reason=args.reason)
                print(json.dumps(rec.as_dict(), ensure_ascii=False, indent=2))
                return 0
            if args.quar_action == "restore":
                restored = qm.restore_file(args.id, args.dest, overwrite=args.overwrite)
                print(f"Restored file to: {restored}")
                return 0
            if args.quar_action == "delete":
                ok = qm.delete_record(args.id)
                print("Deleted" if ok else "Record not found")
                return 0 if ok else 1
            if args.quar_action == "clear":
                num = qm.clear_all()
                print(f"Cleared {num} records from vault")
                return 0

        if args.command == "history":
            hm = HistoryManager()
            if args.hist_action == "list":
                sessions = [s.__dict__ for s in hm.list_sessions(args.limit)]
                print(json.dumps(sessions, ensure_ascii=False, indent=2))
                return 0
            if args.hist_action == "threats":
                threats = hm.get_session_threats(args.session_id)
                print(json.dumps(threats, ensure_ascii=False, indent=2))
                return 0

        if args.command == "evaluate":
            print(json.dumps(evaluate(args.manifest, args.results, args.count_suspicious), ensure_ascii=False, indent=2))
            return 0

        if args.command == "benchmark":
            from .performance import run_benchmark
            report = run_benchmark(args.manifest, args.output_dir, args.workers, args.repeats, args.seed,
                                   args.hash_db, select_yara_paths(args.yara_group, args.yara_rule),
                                   args.fuzzy_hashes, args.fuzzy_db,
                                   args.ai_model, args.max_file_mib, args.yara_timeout, args.ai_max_file_mib,
                                   args.completion_order, args.compare_order)
            print(json.dumps({"summary": str(args.output_dir.resolve() / "summary.json"),
                              "passed": report["passed"], "corpus_files": report["corpus_files"],
                              "aggregate": report["aggregate"]}, ensure_ascii=False, indent=2))
            return 0 if report["passed"] else 1

        if args.command == "train-ember":
            from .training import train_ember
            print(json.dumps(train_ember(args.data_dir, args.model_out, args.max_samples, args.seed, args.target_fpr, args.threads, args.split_index), ensure_ascii=False, indent=2))
            return 0

        if args.command == "vm-check":
            from .vmware import inspect_vm
            print(json.dumps(inspect_vm(args.vmx, args.vmrun), ensure_ascii=False, indent=2))
            return 0

        if args.command == "sigma-scan":
            from .sigma_events import load_sigma_rules, scan_events

            if args.output and (args.events.resolve() == args.output.resolve() or any(path.resolve() == args.output.resolve() for path in args.rule)):
                raise ValueError("Sigma output must not overwrite the input events or rule file")
            rules = load_sigma_rules(args.rule)
            output = args.output.open("w", encoding="utf-8", newline="\n") if args.output else sys.stdout
            count = 0
            try:
                for match in scan_events(args.events, rules):
                    output.write(json.dumps(match, ensure_ascii=False) + "\n")
                    count += 1
            finally:
                if args.output:
                    output.close()
            print(json.dumps({"sigma_matches": count, "rules": len(rules)}, ensure_ascii=False), file=sys.stderr)
            return 0

        if args.command == "correlate":
            from .correlation import correlate_sample
            inputs = [args.events, args.analysis_manifest, args.scan_results, *args.rule]
            if args.output and any(path.resolve() == args.output.resolve() for path in inputs):
                raise ValueError("Correlation output must not overwrite inputs or rules")
            report = correlate_sample(args.events, args.analysis_manifest, args.scan_results, args.rule, args.allow_synthetic)
            rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
            if args.output:
                with args.output.open("x", encoding="utf-8") as output:
                    output.write(rendered)
            else:
                print(rendered, end="")
            return 0 if report["correlation_passed"] else 1

        if args.command == "verify-sysmon":
            from .dynamic_check import verify_sysmon_run
            inputs = [args.events, args.run_manifest, *args.rule]
            if args.output and any(path.resolve() == args.output.resolve() for path in inputs):
                raise ValueError("Verification output must not overwrite input artifacts or rules")
            report = verify_sysmon_run(args.events, args.run_manifest, args.rule, args.allow_synthetic)
            rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
            if args.output:
                args.output.write_text(rendered, encoding="utf-8")
            else:
                print(rendered, end="")
            return 0 if report["passed"] else 1

        if args.command == "compare":
            import ssdeep
            import tlsh

            scanner = Scanner(fuzzy_hashes=True)
            a, b = scanner.scan(args.first), scanner.scan(args.second)
            if a.status != "scanned" or b.status != "scanned":
                raise ValueError(f"comparison requires two scanned PE files; statuses: {a.status}, {b.status}")
            print(json.dumps({
                "first": a.as_dict(), "second": b.as_dict(),
                "ssdeep_score": ssdeep.compare(a.ssdeep, b.ssdeep) if a.ssdeep and b.ssdeep else None,
                "tlsh_distance": tlsh.diff(a.tlsh, b.tlsh) if a.tlsh and b.tlsh else None,
                "note": "similarity is evidence, not a malware verdict",
            }, ensure_ascii=False, indent=2))
            return 0

        if args.workers < 1 or args.max_file_mib < 1 or args.yara_timeout < 1 or args.ai_max_file_mib < 1:
            parser.error("workers and scan limits must be positive")
        if args.output and (args.output.is_symlink() or any(
                source.is_file() and args.output.exists() and source.samefile(args.output)
                for source in args.inputs)):
            raise ValueError("output file must not be an input file")

        from .ai import EmberModel
        from .engines import load_engine

        fuzzy_db = load_engine("fuzzy", [args.fuzzy_db]) if args.fuzzy_db else None

        yara_paths = select_yara_paths(args.yara_group, args.yara_rule)
        hash_db = load_hash_db(args.hash_db)
        detecting = bool(hash_db or yara_paths or args.ai_model or getattr(fuzzy_db, "signatures", None))
        if not detecting and args.quarantine_malicious:
            raise ValueError("Quarantine requires a detection engine")
        if args.hash_only and (args.hash_db or args.fuzzy_db or detecting or args.quarantine_malicious):
            raise ValueError("--hash-only cannot be used with detection or quarantine")
        if not detecting and not (args.hash_only or args.fuzzy_hashes):
            raise ValueError("No detection engine selected. Use --hash-only for inventory.")
        scanner = Scanner(
            hash_db=hash_db,
            yara_rules=load_yara_rules(yara_paths),
            max_file_size=args.max_file_mib * 1024 * 1024,
            yara_timeout=args.yara_timeout,
            fuzzy_hashes=args.fuzzy_hashes or (fuzzy_db is not None),
            fuzzy_db=fuzzy_db,
            ai_model=EmberModel(args.ai_model, args.ai_max_file_mib * 1024 * 1024) if args.ai_model else None,
        )

        qm = QuarantineManager() if args.quarantine_malicious else None
        hm = HistoryManager() if args.record_history else None
        session_id = f"SCAN-{uuid.uuid4().hex[:8].upper()}"
        engines = ["sha256"] if args.hash_db else (["hash_only"] if args.hash_only else [])
        if yara_paths:
            engines.append("yara")
        if args.ai_model:
            engines.append("ember2024")
        if args.fuzzy_hashes or fuzzy_db:
            engines.append("fuzzy")

        saved = []
        walk_errors = []

        def warn(error):
            walk_errors.append(str(error))
            print(f"peguard: directory skipped: {error}", file=sys.stderr)

        output = args.output.open("w", encoding="utf-8", newline="\n") if args.output else sys.stdout
        summary = Counter()
        verdicts = Counter()
        byte_count = 0
        start = time.perf_counter()
        started = False
        try:
            scan_status = "completed"
            if hm:
                hm.start_session(session_id, ", ".join(map(str, args.inputs)), engines)
                started = True
            excluded = Path(os.path.abspath(args.output)) if args.output else None
            for result in scanner.scan_many(_paths(args.inputs, args.recursive, excluded, warn), args.workers,
                                            completion_order=args.completion_order):
                res_dict = result.as_dict()
                res_dict["engines_enabled"] = engines

                # Quarantine action if triggered
                if qm and result.verdict == "malicious" and result.status == "scanned":
                    try:
                        rec = qm.quarantine_file(
                            Path(result.path),
                            reason=result.summary_reason or "Automated quarantine",
                            verdict=result.verdict,
                            threat_score=result.threat_score or 1.0,
                            delete_original=True,
                            expected_sha256=result.sha256,
                        )
                        res_dict["quarantine_id"] = rec.quarantine_id
                    except Exception as q_exc:
                        res_dict["quarantine_error"] = str(q_exc)

                if not detecting and result.status == "scanned":
                    res_dict.update(verdict="unknown", threat_score=None, severity=None, action_recommendation=None,
                                    summary_reason="Fingerprint inventory only")
                output.write(json.dumps(res_dict, ensure_ascii=False) + "\n")
                if hm:
                    saved.append(res_dict)
                summary[result.status] += 1
                if result.status == "scanned" or (result.status == "partial_scan" and result.verdict != "unknown"):
                    verdicts[res_dict["verdict"]] += 1
                if result.size is not None:
                    byte_count += result.size
        except KeyboardInterrupt:
            scan_status = "cancelled"
        except Exception:
            scan_status = "failed"
            raise
        finally:
            if args.output:
                output.close()
            wall = time.perf_counter() - start
            if walk_errors and scan_status == "completed":
                scan_status = "partial"
            if started:
                hm.finish_session(
                    results=saved,
                    session_id=session_id,
                    total_files=sum(summary.values()),
                    scanned_files=summary["scanned"],
                    malicious_count=verdicts["malicious"],
                    suspicious_count=verdicts["suspicious"],
                    clean_count=verdicts["no_detection"],
                    error_count=sum(summary.values()) - summary["scanned"],
                    wall_seconds=round(wall, 3),
                    status=scan_status,
                )

        print(
            json.dumps({
                "files": sum(summary.values()),
                "bytes": byte_count,
                "wall_seconds": round(wall, 3),
                "directory_errors": len(walk_errors),
                "status_counts": summary,
                "verdict_counts": verdicts,
                "session_status": scan_status,
                "engines_enabled": engines,
            }, ensure_ascii=False),
            file=sys.stderr,
        )
        return 130 if scan_status == "cancelled" else int(bool(walk_errors))
    except (ET.ParseError, ImportError, OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f"peguard: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
