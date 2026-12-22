"""Read-only, fresh-process benchmarks over a SHA-256-frozen CSV corpus.

The corpus is verified before timing, so this is an uncontrolled/warmed OS file
cache experiment, not a cold-disk benchmark. No result cache or input execution.
"""

from collections import Counter
import csv
from datetime import datetime, timezone
import hashlib
from importlib.metadata import PackageNotFoundError, version
import json
import os
from pathlib import Path
import platform
import random
import statistics
import subprocess
import sys
import time

from .benchmark import evaluate
from .scanner import Scanner
from .signatures import PUBLIC_PACK, load_hash_db, load_yara_rules


def file_sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read_corpus(manifest: Path, verify_bytes: bool = True) -> list[dict]:
    rows, seen = [], set()
    with manifest.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if not {"path", "label", "sha256"}.issubset(reader.fieldnames or []):
            raise ValueError("benchmark manifest requires path,label,sha256 columns")
        for row in reader:
            candidate = Path(row["path"])
            if not candidate.is_absolute():
                raise ValueError("benchmark corpus paths must be absolute")
            if candidate.is_symlink() or not candidate.is_file():
                raise ValueError(f"corpus must contain ordinary files: {candidate}")
            path = candidate.resolve()
            if path in seen:
                raise ValueError(f"duplicate corpus path: {path}")
            seen.add(path)
            label = row["label"].strip().lower()
            digest = row["sha256"].strip().lower()
            if label not in {"benign", "malicious"}:
                raise ValueError(f"invalid corpus label: {label}")
            if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
                raise ValueError(f"invalid corpus SHA-256: {path}")
            size = path.stat().st_size
            if row.get("size_bytes") and int(row["size_bytes"]) != size:
                raise ValueError(f"corpus size changed: {path}")
            if verify_bytes and file_sha256(path) != digest:
                raise ValueError(f"corpus SHA-256 mismatch: {path}")
            rows.append({"path": str(path), "label": label, "sha256": digest, "size": size})
    if not rows:
        raise ValueError("benchmark corpus must not be empty")
    return rows


def percentile(values: list[float], fraction: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = (len(ordered) - 1) * fraction
    lower = int(index)
    upper = min(lower + 1, len(ordered) - 1)
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (index - lower)


def semantic_digest(items: list[tuple[str, str]]) -> str:
    """Order-independent fingerprint; per-file elapsed time is excluded."""
    digest = hashlib.sha256()
    for path, fingerprint in sorted(items):
        digest.update(json.dumps([path, fingerprint], ensure_ascii=False).encode("utf-8") + b"\n")
    return digest.hexdigest()


def result_fingerprint(item: dict) -> str:
    semantic = {key: value for key, value in item.items() if key != "elapsed_ms"}
    return hashlib.sha256(json.dumps(semantic, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def peak_memory() -> dict:
    """Own fresh process lifetime peak, including imports and engine loading."""
    try:
        if sys.platform == "win32":
            import ctypes
            from ctypes import wintypes

            class Counters(ctypes.Structure):
                _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD)] + [
                    (name, ctypes.c_size_t) for name in (
                        "PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage",
                        "QuotaPagedPoolUsage", "QuotaPeakNonPagedPoolUsage", "QuotaNonPagedPoolUsage",
                        "PagefileUsage", "PeakPagefileUsage")]

            api = ctypes.WinDLL("kernel32", use_last_error=True)
            api.GetCurrentProcess.restype = wintypes.HANDLE
            api.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD]
            api.K32GetProcessMemoryInfo.restype = wintypes.BOOL
            counters = Counters()
            counters.cb = ctypes.sizeof(counters)
            if not api.K32GetProcessMemoryInfo(api.GetCurrentProcess(), ctypes.byref(counters), counters.cb):
                raise ctypes.WinError(ctypes.get_last_error())
            return {"bytes": counters.PeakWorkingSetSize, "method": "Windows PeakWorkingSetSize",
                    "scope": "fresh process lifetime including imports, engine load, scan and result evaluation"}
        import resource
        amount = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return {"bytes": int(amount if sys.platform == "darwin" else amount * 1024),
                "method": "getrusage ru_maxrss", "scope": "fresh process lifetime"}
    except (ImportError, OSError, AttributeError) as exc:
        return {"bytes": None, "method": "unavailable", "error": str(exc)}


def _assert_resources(resources: dict[str, str]) -> None:
    for name, expected in resources.items():
        if file_sha256(Path(name)) != expected:
            raise ValueError(f"benchmark resource changed: {name}")


def _worker(spec_path: Path) -> None:
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    _assert_resources(spec["resources"])
    # The parent has verified content. Verify again outside the timed scan; this
    # both detects changes between runs and makes cache limitations explicit.
    corpus = read_corpus(Path(spec["manifest"]))
    expected = {row["path"]: row for row in corpus}
    config = spec["config"]
    start = time.perf_counter()
    from .ai import EmberModel
    from .engines import load_engine
    scanner = Scanner(
        hash_db=load_hash_db(Path(config["hash_db"])) if config["hash_db"] else None,
        yara_rules=load_yara_rules([Path(path) for path in config["yara_rules"]]),
        fuzzy_hashes=config["fuzzy_hashes"],
        fuzzy_db=load_engine("fuzzy", [Path(config["fuzzy_db"])]) if config["fuzzy_db"] else None,
        ai_model=EmberModel(Path(config["ai_model"]), config["ai_max_file_bytes"]) if config["ai_model"] else None,
        max_file_size=config["max_file_bytes"], yara_timeout=config["yara_timeout"],
    )
    engine_load = time.perf_counter() - start
    statuses, verdicts, hits, yara_files_by_group = Counter(), Counter(), Counter(), Counter()
    yara_files_by_label = {label: Counter() for label in ("benign", "malicious")}
    elapsed, fingerprints, seen = [], [], set()
    scanned_bytes, alerts, digest_errors = 0, [], []
    cpu_start, wall_start = time.process_time(), time.perf_counter()
    with Path(spec["results"]).open("x", encoding="utf-8", newline="\n") as output:
        for result in scanner.scan_many((Path(row["path"]) for row in corpus), spec["workers"],
                                        completion_order=config["completion_order"]):
            output.write(json.dumps(result.as_dict(), ensure_ascii=False) + "\n")
    wall, cpu = time.perf_counter() - wall_start, time.process_time() - cpu_start
    # Integrity checks and statistics must not inflate scan throughput timing.
    with Path(spec["results"]).open(encoding="utf-8") as records:
        for line in records:
            item = json.loads(line)
            path = str(Path(item["path"]).resolve())
            if path not in expected or path in seen:
                raise ValueError(f"unexpected or duplicate scan result: {path}")
            seen.add(path)
            statuses[item["status"]] += 1
            elapsed.append(item["elapsed_ms"])
            fingerprints.append((path, result_fingerprint(item)))
            if item["status"] == "scanned":
                verdicts[item["verdict"]] += 1
                scanned_bytes += item["size"] or 0
                if item["sha256"] != expected[path]["sha256"]:
                    digest_errors.append(path)
            if item["evidence"]:
                label = expected[path]["label"]
                alerts.append({"path": path, "label": label, "status": item["status"],
                               "verdict": item["verdict"], "evidence": item["evidence"]})
                hits.update(f"{ev['engine']}:{ev['name']}" for ev in item["evidence"])
                if item["status"] == "scanned":
                    groups = {ev["rule_group"] for ev in item["evidence"]
                              if ev["engine"] == "yara" and ev.get("rule_group")}
                    yara_files_by_group.update(groups)
                    yara_files_by_label[label].update(groups)
    _assert_resources(spec["resources"])
    read_corpus(Path(spec["manifest"]))  # Catch even skipped-file changes after timing.
    report = {
        "workers": spec["workers"], "repeat": spec["repeat"], "pid": os.getpid(),
        "completion_order": config["completion_order"],
        "engine_load_seconds": engine_load, "scan_wall_seconds": wall, "scan_cpu_seconds": cpu,
        "attempted_files": len(seen), "fully_scanned_files": statuses["scanned"],
        "status_counts": dict(statuses), "verdict_counts": dict(verdicts),
        "scanned_bytes": scanned_bytes,
        "scanned_files_per_second": statuses["scanned"] / wall,
        "scanned_mib_per_second": scanned_bytes / (1024 * 1024) / wall,
        "file_latency_ms": {"p50": percentile(elapsed, 0.5), "p95": percentile(elapsed, 0.95),
                            "max": max(elapsed), "sum": sum(elapsed)},
        "semantic_sha256": semantic_digest(fingerprints), "corpus_digest_errors": digest_errors,
        "missing_files": len(expected) - len(seen), "rule_hit_counts": dict(hits), "alerts": alerts,
        "yara_hit_file_counts_by_group": dict(yara_files_by_group),
        "yara_hit_file_counts_by_label": {label: dict(groups) for label, groups in yara_files_by_label.items()},
        "metrics_malicious_only": evaluate(Path(spec["manifest"]), Path(spec["results"])),
        "metrics_including_suspicious": evaluate(Path(spec["manifest"]), Path(spec["results"]), True),
    }
    report["peak_memory"] = peak_memory()
    Path(spec["summary"]).write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def run_benchmark(manifest: Path, output_dir: Path, workers: list[int], repeats: int = 3,
                  seed: int = 2026, hash_db: Path | None = None, yara_rules: list[Path] | None = None,
                  fuzzy_hashes: bool = False, fuzzy_db: Path | None = None, ai_model: Path | None = None,
                  max_file_mib: int = 512, yara_timeout: int = 10, ai_max_file_mib: int = 64,
                  completion_order: bool = False, compare_order: bool = False) -> dict:
    if not workers or len(set(workers)) != len(workers) or min(workers) < 1:
        raise ValueError("benchmark worker counts must be distinct positive integers")
    if min(repeats, max_file_mib, yara_timeout, ai_max_file_mib) < 1:
        raise ValueError("benchmark repeats and scan limits must be positive")
    if completion_order and compare_order:
        raise ValueError("choose completion_order or compare_order, not both")
    manifest = manifest.resolve()
    corpus = read_corpus(manifest)
    config = {"completion_order": completion_order, "hash_db": str(hash_db.resolve()) if hash_db else None,
              "yara_rules": [str(path.resolve()) for path in yara_rules or []],
              "fuzzy_db": str(fuzzy_db.resolve()) if fuzzy_db else None,
              "fuzzy_hashes": fuzzy_hashes or fuzzy_db is not None,
              "ai_model": str(ai_model.resolve()) if ai_model else None,
              "max_file_bytes": max_file_mib * 1024 * 1024,
              "ai_max_file_bytes": ai_max_file_mib * 1024 * 1024, "yara_timeout": yara_timeout}
    resources = [manifest, *map(Path, config["yara_rules"])]
    if any(Path(path).is_relative_to(PUBLIC_PACK) for path in config["yara_rules"]):
        resources.append(PUBLIC_PACK / "manifest.json")
    resources.extend(Path(config[name]) for name in ("hash_db", "fuzzy_db", "ai_model") if config[name])
    if ai_model:
        resources.append(ai_model.resolve().with_suffix(ai_model.suffix + ".json"))
    # Record all package source files to prevent changes during a measured suite.
    resources.extend(Path(__file__).parent.rglob("*.py"))
    frozen = {str(path.resolve()): file_sha256(path) for path in resources}
    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=False)
    packages = {}
    for name in ("peguard-lab", "yara-python", "ssdeep-wheel", "ssdeep", "py-tlsh", "lightgbm", "numpy", "thrember"):
        try:
            packages[name] = version(name)
        except PackageNotFoundError:
            packages[name] = None
    report = {
        "schema_version": 1, "status": "running", "created_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {"python": sys.version, "executable": sys.executable, "platform": platform.platform(),
                        "logical_cpu_count": os.cpu_count(), "packages": packages},
        "manifest": str(manifest), "manifest_sha256": frozen[str(manifest)],
        "corpus_files": len(corpus), "corpus_bytes": sum(row["size"] for row in corpus),
        "label_counts": dict(Counter(row["label"] for row in corpus)), "config": config,
        "resources_sha256": frozen, "repeats": repeats, "seed": seed,
        "measurement_scope": {
            "scan_wall": "scan_many + JSONL serialization/write/close; excludes engine load and post-scan integrity/statistics checks",
            "child_wall": "fresh Python process startup, corpus/resource checks, engine load, scan and postchecks",
            "file_latency": "Scanner.scan elapsed time; excludes queue wait and result serialization; overlapping across workers",
            "cache": "input SHA-256 verified before each run; OS file cache warmed/uncontrolled; no scanner result cache",
            "labels": "user-supplied labels; small local corpora do not establish population FPR or malicious recall",
            "actions": "read-only scanning; no PE execution, quarantine, VM changes or history writes"},
        "runs": [],
    }
    orders = [False, True] if compare_order else [completion_order]
    jobs = [(count, repeat, order) for order in orders for count in workers for repeat in range(1, repeats + 1)]
    random.Random(seed).shuffle(jobs)
    report["compare_order"] = compare_order
    report["run_order"] = [{"workers": count, "repeat": repeat, "completion_order": order}
                           for count, repeat, order in jobs]
    summary_path = output_dir / "summary.json"

    def save():
        summary_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    save()
    try:
        for count, repeat, order in jobs:
            prefix = ("completion-" if order else "input-") if compare_order else ""
            name = f"{prefix}workers-{count}-repeat-{repeat}"
            spec = {"manifest": str(manifest), "config": {**config, "completion_order": order}, "resources": frozen,
                    "workers": count, "repeat": repeat, "results": str(output_dir / f"{name}.jsonl"),
                    "summary": str(output_dir / f"{name}.json")}
            spec_path = output_dir / f"{name}.spec.json"
            spec_path.write_text(json.dumps(spec, ensure_ascii=False, indent=2), encoding="utf-8")
            start = time.perf_counter()
            with (output_dir / f"{name}.log").open("w", encoding="utf-8") as log:
                process = subprocess.run([sys.executable, "-X", "utf8", "-m", "peguard.performance", str(spec_path)],
                                         stdout=log, stderr=subprocess.STDOUT, check=False)
            child_wall = time.perf_counter() - start
            if process.returncode:
                raise RuntimeError(f"benchmark child failed ({process.returncode}); see {name}.log")
            run = json.loads(Path(spec["summary"]).read_text(encoding="utf-8"))
            run["child_wall_seconds"] = child_wall
            run["results_file"] = Path(spec["results"]).name
            report["runs"].append(run)
            save()
        _assert_resources(frozen)
        read_corpus(manifest)
        report["semantic_results_identical"] = len({r["semantic_sha256"] for r in report["runs"]}) == 1
        report["passed"] = (report["semantic_results_identical"] and all(
            r["fully_scanned_files"] == len(corpus) and not r["corpus_digest_errors"] and not r["missing_files"]
            for r in report["runs"]))
        report["aggregate"] = []
        for count, order in [(count, order) for order in orders for count in workers]:
            selected = [r for r in report["runs"] if r["workers"] == count and r["completion_order"] == order]
            wall = [r["scan_wall_seconds"] for r in selected]
            peak = [r["peak_memory"]["bytes"] for r in selected if r["peak_memory"]["bytes"] is not None]
            report["aggregate"].append({
                "workers": count, "completion_order": order, "scan_wall_median_seconds": statistics.median(wall),
                "scan_wall_min_seconds": min(wall), "scan_wall_max_seconds": max(wall),
                "scanned_files_per_second_median": statistics.median(r["scanned_files_per_second"] for r in selected),
                "scanned_mib_per_second_median": statistics.median(r["scanned_mib_per_second"] for r in selected),
                "file_p95_median_ms": statistics.median(r["file_latency_ms"]["p95"] for r in selected),
                "peak_process_memory_max_bytes": max(peak) if peak else None,
                "child_wall_median_seconds": statistics.median(r["child_wall_seconds"] for r in selected)})
        report["status"] = "completed"
        save()
    except BaseException as exc:
        report["status"] = "cancelled" if isinstance(exc, KeyboardInterrupt) else "failed"
        report["passed"] = False
        report["error"] = f"{type(exc).__name__}: {exc}"
        save()
        raise
    return report


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("internal worker requires one spec JSON path; use peguard benchmark")
    _worker(Path(sys.argv[1]))
