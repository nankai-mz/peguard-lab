"""Inventory course files and statically scan archive-verified originals."""

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import mmap
import os
from pathlib import Path
import re
import stat

from peguard.pe import InvalidPE, identify_pe
from peguard.scanner import Scanner
from peguard.signatures import load_yara_rules


def is_ordinary(path: Path, directory: bool = False) -> bool:
    try:
        info = path.lstat()
    except OSError:
        return False
    reparse = getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    return not reparse and (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))


def walk_files(root: Path, errors: list[OSError]):
    if not is_ordinary(root, directory=True):
        return
    for current, directories, files in os.walk(root, followlinks=False, onerror=errors.append):
        folder = Path(current)
        directories[:] = sorted(name for name in directories if is_ordinary(folder / name, directory=True))
        for name in sorted(files):
            path = folder / name
            if is_ordinary(path):
                yield path


def inventory_file(path: Path) -> dict:
    row = {"path": str(path), "name": path.name, "status": "read_error"}
    try:
        before = path.stat()
        with path.open("rb") as stream:
            sha256 = hashlib.file_digest(stream, "sha256").hexdigest()
        try:
            kind = identify_pe(path).kind
        except InvalidPE:
            kind = "non_pe"
        after = path.stat()
    except OSError as exc:
        row["error"] = str(exc)
        return row
    if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
        row["status"] = "changed_during_inventory"
        return row
    row.update(status="inventoried", size_bytes=before.st_size, sha256=sha256, format=kind)
    return row


def read_expectations(path: Path) -> dict:
    manifest = json.loads(path.read_text(encoding="utf-8-sig"))
    for cohort in ("chapter1", "real_five"):
        rows = manifest[cohort]
        if len(rows) != 5 or len({row["sha256"] for row in rows}) != 5:
            raise ValueError(f"Expected five distinct archive digests in {cohort}")
        if any(not re.fullmatch(r"[0-9a-f]{64}", row["sha256"]) for row in rows):
            raise ValueError(f"Invalid archive digest in {cohort}")
    additional = manifest.get("textbook_additional", [])
    if any(not re.fullmatch(r"Chapter_\d+L", row["chapter"])
           or not re.fullmatch(r"[0-9a-f]{64}", row["sha256"]) for row in additional):
        raise ValueError("Invalid additional textbook chapter or archive digest")
    return manifest


def audit_matches(expected: list[dict], inventory: list[dict], scanner: Scanner, output) -> list[dict]:
    by_digest = {}
    for row in inventory:
        if row["status"] == "inventoried":
            by_digest.setdefault(row["sha256"], []).append(row)
    audited = []
    for sample in expected:
        sample_id = sample["sample_id"]
        candidates = by_digest.get(sample["sha256"], [])
        chapter = sample.get("chapter")
        if chapter:
            candidates = [row for row in candidates if row.get("chapter") == chapter]
        result = {"sample_id": sample_id, "expected_yara": sample.get("expected_yara"),
                  "identity_status": "verified" if candidates else "not_found_by_digest",
                  "matching_copies": len(candidates)}
        if chapter:
            result["chapter"] = chapter
        if candidates:
            scanned = scanner.scan(Path(candidates[0]["path"]))
            scanned_row = scanned.as_dict()
            scanned_row["sample_id"] = sample_id
            output.write(json.dumps(scanned_row, ensure_ascii=False) + "\n")
            if scanned.sha256 == sample["sha256"] and scanned.status == "scanned":
                hits = [evidence.name for evidence in scanned.evidence if evidence.engine == "yara"]
                result.update(scan_status=scanned.status, sha256=scanned.sha256,
                              verdict=scanned.verdict, yara_hits=hits)
                if sample.get("expected_yara"):
                    result["expected_yara_matched"] = sample["expected_yara"] in hits
            else:
                result["scan_status"] = scanned.status if scanned.status != "scanned" else "digest_changed"
        audited.append(result)
    return audited


def write_rows(path: Path, rows: list[dict]) -> None:
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        for row in rows:
            stream.write(json.dumps(row, ensure_ascii=False) + "\n")


def audit_textbook_identities(reference: Path, rule_file: Path, inventory: list[dict], output_dir: Path) -> dict:
    import yara

    rules = load_yara_rules([rule_file])
    expected = [json.loads(line) for line in reference.read_text(encoding="utf-8-sig").splitlines() if line.strip()]
    by_id = {row["sample_id"]: row for row in inventory}
    expected_ids = {row["sample_id"] for row in expected}
    if not expected_ids or len(expected_ids) != len(expected):
        raise ValueError("Identity inventory must contain distinct sample IDs")

    checks, matched_hashes, format_counts = [], set(), Counter()
    for item in expected:
        sample_id, digest = item["sample_id"], item["sha256"]
        match_rule = f"PMA_ID_{digest}"
        row = by_id.get(sample_id)
        check = {"sample_id": sample_id, "format": item["format"], "sha256": digest,
                 "expected_rule": match_rule, "status": "missing"}
        if row:
            if row["status"] != "inventoried":
                check["status"] = "inventory_unavailable"
            elif (row["sha256"], row["size_bytes"]) != (digest, item["size_bytes"]):
                check["status"] = "reference_mismatch"
            else:
                try:
                    with Path(row["path"]).open("rb") as stream:
                        with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
                            hits = [hit.rule for hit in rules.match(data=data, timeout=10)]
                except (OSError, ValueError, yara.Error):
                    check["status"] = "match_error"
                else:
                    check["yara_hits"] = hits
                    if hits == [match_rule]:
                        check["status"] = "identity_matched"
                        matched_hashes.add(digest)
                        format_counts[item["format"]] += 1
                    else:
                        check["status"] = "expected_rule_not_matched"
        checks.append(check)

    write_rows(output_dir / "share-textbook-identities.jsonl", checks)
    statuses = Counter(row["status"] for row in checks)
    unexpected = sorted(by_id.keys() - expected_ids)
    return {
        "passed": statuses["identity_matched"] == len(checks) and not unexpected,
        "expected_files": len(checks), "matched_files": statuses["identity_matched"],
        "expected_unique_sha256": len({row["sha256"] for row in expected}),
        "matched_unique_sha256": len(matched_hashes), "matched_by_format": dict(format_counts),
        "status_counts": dict(statuses), "unexpected_sample_ids": unexpected,
        "reference_sha256": hashlib.sha256(reference.read_bytes()).hexdigest(),
        "rule_sha256": hashlib.sha256(rule_file.read_bytes()).hexdigest(),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--textbook-root", type=Path, help="Override the archived BinaryCollection location")
    parser.add_argument("--real-root", type=Path, help="Explicit directory containing the five original files")
    parser.add_argument("--real-yara-rule", action="append", type=Path, default=[],
                        help="Append a YARA file for the real-sample scan (repeatable)")
    parser.add_argument("--textbook-yara-rule", action="append", type=Path, default=[],
                        help="Append a YARA file for the textbook scan (repeatable)")
    parser.add_argument("--textbook-identity-inventory", type=Path, help="Frozen textbook inventory")
    parser.add_argument("--textbook-identity-rule", type=Path, help="Generated exact-content YARA rule file")
    args = parser.parse_args()
    if bool(args.textbook_identity_inventory) != bool(args.textbook_identity_rule):
        parser.error("--textbook-identity-inventory and --textbook-identity-rule must be supplied together")
    manifest = read_expectations(args.manifest)
    textbook = args.textbook_root or Path.home() / manifest["textbook_home_relative"]
    real = args.real_root or Path.home() / "Desktop"
    expected_real = {row["sample_id"].casefold() for row in manifest["real_five"]}
    real_sizes = {row["size_bytes"] for row in manifest["real_five"]}

    chapter_rules = [args.project / "rules/course/yara/chapter1_fast.yar", *args.textbook_yara_rule]
    default_rules = sorted((args.project / "rules/yara").glob("*.yar"))
    if not default_rules:
        raise ValueError("Default YARA rule files are missing from the supplied project")
    chapter_scanner = Scanner(yara_rules=load_yara_rules(chapter_rules))
    real_rules = default_rules + args.real_yara_rule
    real_scanner = Scanner(yara_rules=load_yara_rules(real_rules))
    args.output_dir.mkdir(parents=True, exist_ok=False)

    textbook_rows, textbook_errors = [], []
    for path in walk_files(textbook, textbook_errors):
        relative = path.relative_to(textbook)
        textbook_rows.append({**inventory_file(path), "chapter": relative.parts[0] if len(relative.parts) > 1 else "root",
                              "sample_id": relative.as_posix()})
    real_rows, real_errors = [], []
    for path in walk_files(real, real_errors):
        if path.name.casefold() in expected_real or path.stem.casefold() in expected_real:
            real_rows.append(inventory_file(path))
        elif args.real_root:
            try:
                matches_size = path.lstat().st_size in real_sizes
            except OSError as exc:
                real_errors.append(exc)
                continue
            if matches_size:
                real_rows.append(inventory_file(path))

    write_rows(args.output_dir / "inventory-local.jsonl", textbook_rows + real_rows)
    share_fields = ("sample_id", "chapter", "status", "format", "sha256", "size_bytes")
    write_rows(args.output_dir / "share-textbook-inventory.jsonl",
               [{key: row[key] for key in share_fields if key in row} for row in textbook_rows])
    with (args.output_dir / "static-local.jsonl").open("x", encoding="utf-8", newline="\n") as stream:
        chapter_results = audit_matches(manifest["chapter1"], textbook_rows, chapter_scanner, stream)
        additional = audit_matches(manifest.get("textbook_additional", []), textbook_rows, chapter_scanner, stream)
        real_results = audit_matches(manifest["real_five"], real_rows, real_scanner, stream)

    available = [row for row in textbook_rows if row["status"] == "inventoried"]
    summary = {
        "time_utc": datetime.now(timezone.utc).isoformat(),
        "scope": "read_only_inventory_and_static_scanning",
        "textbook_root_found": is_ordinary(textbook, directory=True),
        "textbook_files": len(textbook_rows),
        "textbook_unique_sha256": len({row["sha256"] for row in available}),
        "textbook_by_chapter": dict(sorted(Counter(row["chapter"] for row in textbook_rows).items())),
        "textbook_formats": dict(Counter(row["format"] for row in available)),
        "textbook_inventory_errors": len(textbook_rows) - len(available),
        "textbook_traversal_errors": len(textbook_errors),
        "chapter1_expected_yara_matches": sum(row.get("expected_yara_matched", False) for row in chapter_results),
        "chapter1": chapter_results,
        "textbook_additional": additional,
        "textbook_additional_expected_yara_matches": sum(row.get("expected_yara_matched", False) for row in additional),
        "textbook_yara_rule_files": [path.name for path in chapter_rules],
        "real_search_root_found": is_ordinary(real, directory=True),
        "real_candidate_files": len(real_rows),
        "real_traversal_errors": len(real_errors),
        "real_five": real_results,
        "real_expected_yara_matches": sum(row.get("expected_yara_matched", False) for row in real_results),
        "real_static_configuration": ("default_experimental_yara_with_additional_rules" if args.real_yara_rule
                                      else "default_experimental_yara"),
        "real_yara_rule_files": [path.name for path in real_rules],
    }
    if args.textbook_identity_inventory:
        summary["textbook_exact_identity"] = audit_textbook_identities(
            args.textbook_identity_inventory, args.textbook_identity_rule, textbook_rows, args.output_dir,
        )
    output = json.dumps(summary, ensure_ascii=False, indent=2)
    (args.output_dir / "share-summary.json").write_text(output + "\n", encoding="utf-8")
    print(output)


if __name__ == "__main__":
    main()
