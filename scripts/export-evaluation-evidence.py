"""Verify and export PEGuard benchmark receipts without transferring local paths or inputs."""

import argparse
from collections import Counter
import csv
from hashlib import sha256
import json
import math
from pathlib import Path
import re
import shutil
import sys
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile

from peguard.benchmark import evaluate
from peguard.performance import file_sha256, result_fingerprint, semantic_digest
from peguard.signatures import PUBLIC_PACK


def safe_reference(value: str, prefix: str) -> str:
    if re.fullmatch(r"[\w][\w. ()-]{0,99}", value) and not value.endswith((" ", ".")):
        return value
    return prefix + "-" + sha256(value.encode("utf-8")).hexdigest()[:12]


def verified_digest(value: str) -> str:
    if not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ValueError("invalid SHA-256 in evaluation evidence")
    return value


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def write_json(path: Path, value) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def public_rule_authors() -> dict[str, list[str]]:
    manifest = PUBLIC_PACK / "manifest.json"
    if not manifest.is_file():
        return {}
    return {entry["sha256"]: entry.get("authors", [])
            for name, entry in read_json(manifest)["files"].items() if name.endswith(".yar")}


def prepare_manifest(path: Path, dest: Path) -> dict[str, dict]:
    by_path = {}
    digests = set()
    fields = ["path", "sample_id", "label", "sha256", "size_bytes", "source_ref", "source_sha256"]
    with (path.open(encoding="utf-8-sig", newline="") as original,
          dest.open("x", encoding="utf-8", newline="") as portable):
        reader = csv.DictReader(original)
        if not {"path", "label", "sha256", "sample_id", "source"}.issubset(reader.fieldnames or []):
            raise ValueError("manifest requires path,label,sha256,sample_id,source columns")
        writer = csv.DictWriter(portable, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        for index, row in enumerate(reader, start=1):
            original_path = str(Path(row["path"]).resolve())
            digest = verified_digest(row["sha256"].strip().lower())
            if original_path in by_path or digest in digests:
                raise ValueError("duplicate path or SHA-256 in the frozen manifest")
            source = row["source"].strip()
            label = row["label"].strip().lower()
            if not source or not row["sample_id"].strip() or label not in {"malicious", "benign"}:
                raise ValueError("invalid source, sample ID or label in the frozen manifest")
            entry = {"path": f"samples/S{index:06d}", "sample_id": safe_reference(row["sample_id"], "sample"),
                     "label": label, "sha256": digest, "size_bytes": int(row["size_bytes"]),
                     "source_ref": safe_reference(source, "source"),
                     "source_sha256": sha256(source.encode("utf-8")).hexdigest()}
            by_path[original_path] = entry
            digests.add(digest)
            writer.writerow(entry)
    if not by_path:
        raise ValueError("cannot export an empty evaluation manifest")
    return by_path


def portable_ai(item, threshold):
    score, state = item.get("ai_score"), item.get("ai_status")
    engines = {x["engine"] for x in item["evidence"]}
    if threshold is None:
        if state not in (None, "disabled") or score is not None or "ember2024" in engines:
            raise ValueError("AI data without model")
        return None, "disabled"
    if state == "scored":
        if type(score) not in (int, float) or not 0 <= score <= 1:
            raise ValueError("invalid AI score")
        if (score >= threshold) != ("ember2024" in engines):
            raise ValueError("AI evidence and threshold disagree")
        return score, state
    if score is not None or "ember2024" in engines:
        raise ValueError("unscored result contains AI evidence")
    if state == "skipped_oversize":
        if item["status"] != "partial_scan":
            raise ValueError("invalid oversize result")
        return None, state
    if item["status"] == "scanned":
        if state not in (None, "hash_short_circuit") or "sha256" not in engines:
            raise ValueError("completed result missing AI score")
        return None, "hash_short_circuit"
    if state not in (None, "not_scored"):
        raise ValueError("unexpected AI status")
    return None, "not_scored"


def redact_results(path: Path, dest: Path, entries: dict[str, dict], rule_hashes: set[str],
                   public_authors: dict[str, list[str]], threshold=None):
    counts = {"benign": Counter(), "malicious": Counter()}
    seen = set()
    fingerprints = []
    states = {"benign": Counter(), "malicious": Counter()}
    with path.open(encoding="utf-8") as original, dest.open("x", encoding="utf-8", newline="\n") as portable:
        for line in original:
            if not line.strip():
                continue
            item = json.loads(line)
            key = str(Path(item["path"]).resolve())
            if key not in entries or key in seen:
                raise ValueError("result outside the frozen manifest or duplicate result")
            seen.add(key)
            fingerprints.append((key, result_fingerprint(item)))
            entry = entries[key]
            status = item["status"]
            verdict = item["verdict"]
            if not all(re.fullmatch(r"[a-z][a-z0-9_]*", value) for value in (status, verdict)):
                raise ValueError("invalid status or verdict in the benchmark result")
            elapsed_ms = float(item["elapsed_ms"])
            if not math.isfinite(elapsed_ms) or elapsed_ms < 0:
                raise ValueError("invalid file timing in the benchmark result")
            digest = verified_digest(item["sha256"]) if item.get("sha256") else None
            evidence = []
            for match in item["evidence"]:
                if match["engine"] != "yara":
                    evidence.append({"engine": safe_reference(match["engine"], "engine")})
                    continue
                group = match["rule_group"]
                rule_digest = verified_digest(match["rule_file_sha256"])
                if group not in {"builtin", "course", "public", "custom"} or rule_digest not in rule_hashes:
                    raise ValueError("YARA evidence is absent from the frozen rule resources")
                rule = {"engine": "yara", "name": safe_reference(match["name"], "rule"),
                        "rule_group": group, "rule_file_sha256": rule_digest}
                author = match.get("author")
                if group == "public" and author and author in public_authors.get(rule_digest, []):
                    rule["author"] = author
                evidence.append(rule)
            if status == "scanned":
                counts[entry["label"]].update({match["rule_group"] for match in evidence if match["engine"] == "yara"})
            result = {"path": entry["path"], "sample_id": entry["sample_id"], "sha256": digest,
                      "status": status, "verdict": verdict, "elapsed_ms": elapsed_ms, "evidence": evidence}
            score, state = portable_ai(item, threshold)
            result.update(ai_score=score, ai_status=state)
            states[entry["label"]][state] += 1
            portable.write(json.dumps(result, ensure_ascii=False, allow_nan=False) + "\n")
    if seen != set(entries):
        raise ValueError("missing benchmark records")
    return {label: dict(groups) for label, groups in counts.items()}, semantic_digest(fingerprints), states


def export_evidence(manifest: Path, freeze: Path, benchmarks: list[Path], output: Path) -> dict:
    if output.exists():
        raise FileExistsError("choose a new output ZIP")
    manifest_sha256 = file_sha256(manifest)
    freeze_record = read_json(freeze)
    if freeze_record["manifest_sha256"] != manifest_sha256:
        raise ValueError("frozen manifest SHA-256 does not match the supplied manifest")
    public_authors = public_rule_authors()
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp)
        portable_manifest = stage / "manifest.csv"
        entries = prepare_manifest(manifest, portable_manifest)
        label_counts = dict(Counter(entry["label"] for entry in entries.values()))
        if "retained_by_label" in freeze_record and freeze_record["retained_by_label"] != label_counts:
            raise ValueError("label counts differ from the freeze record")
        report = {"schema_version": 2, "frozen_manifest_sha256": manifest_sha256,
                  "freeze_receipt_sha256": file_sha256(freeze), "labels": label_counts,
                  "excluded_development_sha256": freeze_record.get("excluded_sha256_count",
                                                                  freeze_record.get("excluded_hashes")),
                  "portable_manifest_sha256": file_sha256(portable_manifest), "profiles": []}
        for index, directory in enumerate(benchmarks, start=1):
            source_report = directory / "summary.json"
            benchmark = read_json(source_report)
            if (benchmark["status"] != "completed" or benchmark["manifest_sha256"] != manifest_sha256
                    or benchmark["label_counts"] != label_counts or not benchmark["runs"]):
                raise ValueError("benchmark was not completed against the supplied frozen manifest")
            config = benchmark["config"]
            resources = benchmark["resources_sha256"]
            rule_hashes = {verified_digest(resources[name]) for name in config["yara_rules"]}
            settings = {name: config[name] for name in ("fuzzy_hashes", "max_file_bytes", "ai_max_file_bytes", "yara_timeout")}
            settings["yara_rules"] = [resources[name] for name in config["yara_rules"]]
            for name in ("hash_db", "fuzzy_db", "ai_model"):
                settings[name] = verified_digest(resources[config[name]]) if config[name] else None
            threshold = None
            if config["ai_model"]:
                sidecar = Path(config["ai_model"] + ".json")
                digest = verified_digest(resources[str(sidecar)])
                raw = sidecar.read_bytes()
                if sha256(raw).hexdigest() != digest:
                    raise ValueError("AI metadata changed since benchmark")
                meta = json.loads(raw)
                threshold = meta.get("threshold")
                if (meta.get("model_sha256") != settings["ai_model"] or
                        type(threshold) not in (int, float) or not 0 < threshold <= 1):
                    raise ValueError("invalid AI metadata")
                settings.update(ai_threshold=threshold, ai_metadata_sha256=digest)
            runs = []
            for repeat, run in enumerate(benchmark["runs"], start=1):
                name = run["results_file"]
                if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]*\.jsonl", name):
                    raise ValueError("benchmark contains an invalid result filename")
                src = directory / name
                dest = stage / f"profile-{index:02d}-run-{repeat:02d}.jsonl"
                groups, original_fingerprint, states = redact_results(src, dest, entries, rule_hashes, public_authors, threshold)
                if original_fingerprint != run["semantic_sha256"]:
                    raise ValueError("original result fingerprint differs from the benchmark summary")
                if groups != run["yara_hit_file_counts_by_label"]:
                    raise ValueError("YARA hit counts differ from the benchmark summary")
                portable = {}
                for flag, field in ((False, "metrics_malicious_only"), (True, "metrics_including_suspicious")):
                    metrics = evaluate(portable_manifest, dest, count_suspicious=flag)
                    if metrics != run[field]:
                        raise ValueError("recomputed metrics differ from the benchmark summary")
                    portable[field] = metrics
                runs.append({"file": dest.name, "sha256": file_sha256(dest), "workers": int(run["workers"]),
                             "repeat": int(run["repeat"]), "completion_order": bool(run["completion_order"]),
                             "original_semantic_sha256": original_fingerprint,
                             "scan_wall_seconds": float(run["scan_wall_seconds"]),
                             "child_wall_seconds": float(run["child_wall_seconds"]),
                             "ai_status_by_label": states, "yara_hit_file_counts_by_label": groups, **portable})
            report["profiles"].append({"name": safe_reference(directory.name, "profile"), "settings": settings,
                                       "source_summary_sha256": file_sha256(source_report),
                                       "frozen_resource_sha256": sorted({verified_digest(v) for v in resources.values()}),
                                       "runs": runs})
        write_json(stage / "receipt.json", report)
        (stage / "README.txt").write_text(
            "The path field is a synthetic identifier used by PEGuard evaluate. Source references with paths or extended text are replaced by fingerprints.\n"
            "Recompute a run with: python -m peguard evaluate --manifest manifest.csv --results profile-01-run-01.jsonl --count-suspicious\n"
            "Omit --count-suspicious to recompute the strict verdict. Original local logs and input files stay at the scan site.\n",
            encoding="utf-8")
        archive_path = stage / "archive.tmp"
        with ZipFile(archive_path, "x", compression=ZIP_DEFLATED) as archive:
            for file in sorted(stage.iterdir()):
                if file != archive_path:
                    archive.write(file, file.name)
        with output.open("xb") as published:
            try:
                with archive_path.open("rb") as archive:
                    shutil.copyfileobj(archive, published)
            except OSError:
                published.close()
                output.unlink()
                raise
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--freeze-record", type=Path, required=True)
    parser.add_argument("--benchmark", type=Path, action="append", required=True, help="completed benchmark directory")
    parser.add_argument("--output", type=Path, required=True, help="new evidence ZIP")
    args = parser.parse_args()
    try:
        report = export_evidence(args.manifest, args.freeze_record, args.benchmark, args.output)
    except (OSError, ValueError, KeyError, TypeError, csv.Error) as exc:
        print(f"export-evaluation-evidence: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({"labels": report["labels"], "profiles": len(report["profiles"]),
                      "evidence_sha256": file_sha256(args.output)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
