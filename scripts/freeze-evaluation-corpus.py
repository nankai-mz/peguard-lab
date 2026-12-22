"""Freeze a reviewed evaluation inventory using local, read-only file hashing."""

import argparse
from collections import Counter
import csv
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import re
import sys

from peguard.performance import file_sha256


LABELS = {"benign", "malicious"}
INVENTORY_FIELDS = ("sample_id", "path", "label", "source")
MANIFEST_FIELDS = (*INVENTORY_FIELDS, "sha256", "size_bytes")


def parse_sha256(value: str, context: str) -> str:
    if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise ValueError(f"invalid SHA-256 in {context}")
    return value.lower()


def freeze_inventory(inventory: Path, exclusion_lists: list[Path], output_dir: Path) -> dict:
    if output_dir.exists():
        raise FileExistsError(f"output directory already exists: {output_dir}")
    excluded_hashes = set()
    exclusion_sources = []
    for source in exclusion_lists:
        content = source.read_bytes()
        exclusion_sources.append({"file": source.name, "sha256": hashlib.sha256(content).hexdigest()})
        for line_number, line in enumerate(content.decode("utf-8-sig").splitlines(), start=1):
            value = line.split("#", 1)[0].strip()
            if value:
                excluded_hashes.add(parse_sha256(value, f"{source.name}:{line_number}"))
    if not excluded_hashes:
        raise ValueError("provide the non-empty SHA-256 exclusion list for development and course inputs")

    inventory_bytes = inventory.read_bytes()
    reader = csv.DictReader(io.StringIO(inventory_bytes.decode("utf-8-sig"), newline=""))
    if not set(INVENTORY_FIELDS).issubset(reader.fieldnames or []):
        raise ValueError("inventory requires sample_id,path,label,source columns")

    reviewed_hashes = {}
    sample_ids = set()
    retained = []
    omitted = []
    input_labels = Counter()
    for row in reader:
        if None in row or any(not (row[field] or "").strip() for field in INVENTORY_FIELDS):
            raise ValueError(f"missing or extra inventory fields on line {reader.line_num}")
        sample_id, label, source = row["sample_id"].strip(), row["label"].strip().lower(), row["source"].strip()
        if sample_id in sample_ids or label not in LABELS:
            raise ValueError(f"duplicate sample ID or invalid label on line {reader.line_num}")
        sample_ids.add(sample_id)
        input_labels[label] += 1
        candidate = Path(row["path"])
        if not candidate.is_absolute() or candidate.is_symlink() or not candidate.is_file():
            raise ValueError(f"{sample_id}: inventory requires an absolute path to an ordinary file")
        path = candidate.resolve(strict=True)
        before = path.stat()
        digest = file_sha256(path)
        after = path.stat()
        if (before.st_size, before.st_mtime_ns, before.st_ino) != (after.st_size, after.st_mtime_ns, after.st_ino):
            raise ValueError(f"{sample_id}: file changed while hashing")
        supplied_hash = (row.get("sha256") or "").strip()
        if supplied_hash and parse_sha256(supplied_hash, sample_id) != digest:
            raise ValueError(f"{sample_id}: supplied SHA-256 mismatch")

        previous = reviewed_hashes.get(digest)
        if previous and previous["label"] != label:
            raise ValueError(f"conflicting labels for the same SHA-256: {previous['sample_id']} and {sample_id}")
        item = {"sample_id": sample_id, "path": str(path), "label": label, "source": source,
                "sha256": digest, "size_bytes": after.st_size}
        if digest in excluded_hashes:
            omitted.append({"sample_id": sample_id, "label": label, "sha256": digest, "reason": "development_overlap"})
        elif previous:
            omitted.append({"sample_id": sample_id, "label": label, "sha256": digest, "reason": "duplicate_sha256",
                            "retained_sample_id": previous["sample_id"]})
        else:
            retained.append(item)
        reviewed_hashes.setdefault(digest, item)

    retained_labels = Counter(row["label"] for row in retained)
    if set(retained_labels) != LABELS:
        raise ValueError("a frozen evaluation corpus requires retained benign and malicious samples")
    output_dir.mkdir(parents=True, exist_ok=False)
    manifest = output_dir / "manifest.csv"
    with manifest.open("x", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=MANIFEST_FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(retained)
    report = {
        "schema_version": 1,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "inventory_sha256": hashlib.sha256(inventory_bytes).hexdigest(),
        "exclusion_sources": exclusion_sources,
        "excluded_sha256_count": len(excluded_hashes),
        "input_by_label": dict(input_labels),
        "retained_by_label": dict(retained_labels),
        "omitted_by_reason": dict(Counter(item["reason"] for item in omitted)),
        "omitted": omitted,
        "manifest_sha256": file_sha256(manifest),
        "label_basis": "caller-reviewed source in manifest; no automatic label inference",
    }
    (output_dir / "freeze.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, required=True, help="CSV with sample_id,path,label,source[,sha256]")
    parser.add_argument("--exclude-sha256", type=Path, action="append", required=True,
                        help="one SHA-256 per line, optionally with # comments; repeat to combine lists")
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        report = freeze_inventory(args.inventory, args.exclude_sha256, args.output_dir)
    except (OSError, ValueError, csv.Error) as exc:
        print(f"freeze-evaluation-corpus: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({key: report[key] for key in ("retained_by_label", "omitted_by_reason", "manifest_sha256")},
                     ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
