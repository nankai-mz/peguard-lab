"""Recompute detection metrics from a frozen manifest and JSONL results."""

import csv
from collections import Counter
import json
from pathlib import Path


def evaluate(manifest: Path, results: Path, count_suspicious: bool = False) -> dict:
    entries: dict[str, tuple[str, str]] = {}
    with manifest.open("r", encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if not {"path", "label"}.issubset(reader.fieldnames or []):
            raise ValueError("manifest requires path,label columns")
        for row in reader:
            path = str(Path(row["path"]).resolve())
            label = row["label"].strip().lower()
            if label not in {"malicious", "benign"}:
                raise ValueError(f"invalid label for {path}: {label}")
            if path in entries:
                raise ValueError(f"duplicate manifest path: {path}")
            entries[path] = (label, (row.get("sha256") or "").strip().lower())
    found: dict[str, dict] = {}
    with results.open("r", encoding="utf-8") as stream:
        for line in stream:
            if not line.strip():
                continue
            item = json.loads(line)
            path = str(Path(item["path"]).resolve())
            if path in found:
                raise ValueError(f"duplicate result path: {path}")
            found[path] = item
    extras = set(found) - set(entries)
    if extras:
        raise ValueError(f"results contain {len(extras)} paths outside manifest")
    counts = dict(tp=0, fn=0, fp=0, tn=0, incomplete=0, missing=0)
    statuses = {label: Counter() for label in ("benign", "malicious")}
    partial_alerts = Counter()
    reasons: dict[str, int] = {}
    elapsed_ms = 0.0
    for path, (label, digest) in entries.items():
        item = found.get(path)
        if item is None:
            counts["missing"] += 1
            statuses[label]["missing_result"] += 1
            continue
        elapsed_ms += float(item.get("elapsed_ms", 0.0))
        status = item.get("status") or "unknown"
        statuses[label][status] += 1
        if status != "scanned":
            if status == "partial_scan" and item.get("verdict") in {"malicious", "suspicious"}:
                if digest and (item.get("sha256") or "").lower() != digest:
                    raise ValueError(f"result SHA-256 does not match the manifest: {path}")
                partial_alerts[item["verdict"]] += 1
            counts["incomplete"] += 1
            reasons[status] = reasons.get(status, 0) + 1
            continue
        if digest and (item.get("sha256") or "").lower() != digest:
            raise ValueError(f"result SHA-256 does not match the manifest: {path}")
        verdict = item.get("verdict")
        if verdict not in {"malicious", "suspicious", "no_detection"}:
            raise ValueError(f"invalid verdict for {path}: {verdict}")
        positive = verdict == "malicious" or (count_suspicious and verdict == "suspicious")
        if label == "malicious":
            counts["tp" if positive else "fn"] += 1
        else:
            counts["fp" if positive else "tn"] += 1
    malicious_total = sum(statuses["malicious"].values())
    benign_total = sum(statuses["benign"].values())
    scored_malicious = counts["tp"] + counts["fn"]
    scored_benign = counts["fp"] + counts["tn"]
    scored_total = scored_malicious + scored_benign
    return {
        "manifest_count": len(entries),
        "malicious_count": malicious_total,
        "benign_count": benign_total,
        "count_suspicious": count_suspicious,
        "counts": counts,
        "incomplete_reasons": reasons,
        **({"partial_alerts": dict(partial_alerts)} if partial_alerts else {}),
        "scored_count": scored_total,
        "scanned_accuracy": (counts["tp"] + counts["tn"]) / scored_total if scored_total else None,
        "scanned_recall": counts["tp"] / scored_malicious if scored_malicious else None,
        "scanned_fnr": counts["fn"] / scored_malicious if scored_malicious else None,
        "scanned_fpr": counts["fp"] / scored_benign if scored_benign else None,
        "effective_recall_all_malicious": counts["tp"] / malicious_total if malicious_total else None,
        "scan_coverage": scored_total / len(entries) if entries else None,
        "cohorts": {
            label: {"status_counts": dict(counts_by_status),
                    "scan_coverage": counts_by_status["scanned"] / sum(counts_by_status.values())
                    if counts_by_status else None}
            for label, counts_by_status in statuses.items()
        },
        "sum_file_elapsed_ms": round(elapsed_ms, 3),
        "note": "sum_file_elapsed_ms overlaps across workers; use scan wall_seconds for throughput",
    }
