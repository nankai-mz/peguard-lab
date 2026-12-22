"""Collect static evidence for selected files in the frozen textbook inventory."""

import argparse
from datetime import datetime, timezone
import hashlib
from itertools import islice
import json
from pathlib import Path, PureWindowsPath
import re
import stat
import struct

import pefile

from peguard.pe import InvalidPE, identify_pe


DEFAULT_FEATURE_IDS = (
    "Chapter_5L/Lab05-01.dll",
    "Chapter_6L/Lab06-01.exe",
    "Chapter_6L/Lab06-02.exe",
    "Chapter_6L/Lab06-03.exe",
    "Chapter_6L/Lab06-04.exe",
)
DEFAULT_FORMAT_IDS = ("Chapter_18L/Lab18_05.exe",)
SAMPLE_ID_PATTERN = re.compile(r"Chapter_[0-9]+L/[A-Za-z0-9_][A-Za-z0-9_.-]*")
MAX_SAMPLE_SIZE = 2 * 1024 * 1024
TEXT_PATTERNS = (
    ("ascii", re.compile(rb"[\x20-\x7e]{5,}")),
    ("utf-16le", re.compile(rb"(?:[\x20-\x7e]\x00){5,}")),
)
INDICATOR_PATTERNS = tuple(re.compile(pattern, re.IGNORECASE) for pattern in (
    r"https?://|www\.|[a-z0-9]+\.(?:com|net|org)(?:\b|/)",
    r"\b(?:software|system|device|dosdevices|registry|pipe)\\|[a-z]:\\",
    r"\.(?:exe|dll|sys|pdb|bat|html?|txt|dat)\b",
    r"%[a-z]|\b[a-z]{3,} [a-z]{3,}\b",
))


def is_local_entry(path: Path, kind) -> bool:
    info = path.lstat()
    reparse = getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    return not reparse and kind(info.st_mode)


def inspect_header(data: bytes) -> dict:
    has_dos = data.startswith(b"MZ")
    offset = struct.unpack_from("<I", data, 0x3C)[0] if has_dos and len(data) >= 64 else None
    result = {
        "first_four_bytes_hex": data[:4].hex(),
        "has_mz": has_dos,
        "e_lfanew": offset,
        "signature_at_e_lfanew_hex": data[offset:offset + 4].hex() if offset is not None else None,
        "pe_signature_offsets": [match.start() for match in islice(re.finditer(rb"PE\x00\x00", data), 8)],
    }
    if offset is not None and offset + 26 <= len(data) and data[offset:offset + 4] == b"PE\0\0":
        machine, sections = struct.unpack_from("<HH", data, offset + 4)
        optional_size, characteristics, optional_magic = struct.unpack_from("<HHH", data, offset + 20)
        result.update(
            machine=f"0x{machine:04x}", section_count=sections,
            optional_header_size=optional_size, optional_header_magic=f"0x{optional_magic:04x}",
            coff_characteristics=f"0x{characteristics:04x}",
            section_table_end=offset + 24 + optional_size + sections * 40,
        )
    return result


def short_text(value: bytes) -> str:
    return value.decode("ascii", errors="backslashreplace").rstrip("\x00")[:120]


def indicators(data: bytes) -> list[dict]:
    result = []
    for encoding, pattern in TEXT_PATTERNS:
        candidates = {}
        for match in pattern.finditer(data):
            if match.end() - match.start() > (240 if encoding == "utf-16le" else 120):
                continue
            value = match.group().decode(encoding)
            priority = next((index for index, indicator in enumerate(INDICATOR_PATTERNS)
                             if indicator.search(value)), None)
            if priority is not None:
                candidates.setdefault(value, (priority, match.start()))
        ranked = sorted(candidates.items(), key=lambda item: item[1])
        result.extend({"text": value, "encoding": encoding, "offset": offset}
                      for value, (_, offset) in ranked[:18])
    return result


def inspect_pefile(data: bytes, collect_features: bool) -> dict:
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except pefile.PEFormatError as exc:
        return {"accepted": False, "reason": str(exc)}

    try:
        result = {
            "accepted": True,
            "machine": f"0x{pe.FILE_HEADER.Machine:04x}",
            "optional_magic": f"0x{pe.OPTIONAL_HEADER.Magic:04x}",
            "is_dll": pe.is_dll(),
            "section_names": [short_text(section.Name) for section in pe.sections],
        }
        if collect_features:
            result["sections"] = [
                {"name": short_text(section.Name), "virtual_size": section.Misc_VirtualSize,
                 "raw_size": section.SizeOfRawData, "characteristics": f"0x{section.Characteristics:08x}"}
                for section in pe.sections
            ]
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY[name] for name in (
                "IMAGE_DIRECTORY_ENTRY_IMPORT", "IMAGE_DIRECTORY_ENTRY_EXPORT",
            )])
            result["imports"] = [
                {"library": short_text(entry.dll), "names": [short_text(symbol.name)
                 for symbol in entry.imports if symbol.name][:75],
                 "symbol_count": len(entry.imports),
                 "ordinals": [symbol.ordinal for symbol in entry.imports if symbol.import_by_ordinal][:75]}
                for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])[:24]
            ]
            exported = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
            result["exports"] = [short_text(symbol.name) for symbol in exported.symbols
                                 if symbol.name][:48] if exported else []
        return result
    finally:
        pe.close()


def inspect_sample(root: Path, expected: dict, *, collect_features: bool) -> dict:
    sample_id = expected["sample_id"]
    folder, filename = sample_id.split("/")
    chapter = root / folder
    path = chapter / filename
    result = {"sample_id": sample_id, "expected_sha256": expected["sha256"]}
    try:
        if not is_local_entry(chapter, stat.S_ISDIR) or not is_local_entry(path, stat.S_ISREG):
            return {**result, "status": "unsupported_path"}
        size = expected["size_bytes"]
        before = path.stat()
        if not 0 < size <= MAX_SAMPLE_SIZE or before.st_size != size:
            return {**result, "status": "size_mismatch"}
        with path.open("rb") as stream:
            data = stream.read(size + 1)
        digest = hashlib.sha256(data).hexdigest()
        if len(data) != size or digest != expected["sha256"]:
            return {**result, "status": "digest_mismatch", "sha256": digest, "size_bytes": len(data)}
        try:
            pe = identify_pe(path)
            peguard = {"accepted": True, "kind": pe.kind, "sections": pe.sections}
        except InvalidPE as exc:
            peguard = {"accepted": False, "reason": str(exc)}
        after = path.stat()
        if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
            return {**result, "status": "changed_during_read"}
    except OSError as exc:
        return {**result, "status": "read_error", "error_type": type(exc).__name__}

    result.update(status="verified", sha256=digest, size_bytes=size, peguard=peguard,
                  header=inspect_header(data), pefile=inspect_pefile(data, collect_features))
    if collect_features:
        result["strings"] = indicators(data)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--textbook-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--feature-id", action="append", default=[], help="Inventory ID to inspect for features (repeatable)")
    parser.add_argument("--format-id", action="append", default=[], help="Inventory ID to inspect for format only (repeatable)")
    args = parser.parse_args()

    feature_ids, format_ids = args.feature_id, args.format_id
    if not feature_ids and not format_ids:
        feature_ids, format_ids = DEFAULT_FEATURE_IDS, DEFAULT_FORMAT_IDS
    sample_ids = (*feature_ids, *format_ids)
    if len(sample_ids) != len({sample.casefold() for sample in sample_ids}) or any(
        not SAMPLE_ID_PATTERN.fullmatch(sample) or sample.endswith(".")
        or PureWindowsPath(sample.split("/", 1)[1]).is_reserved() for sample in sample_ids
    ):
        parser.error("Sample IDs must be distinct Chapter_NL/file entries")

    if not is_local_entry(args.textbook_root, stat.S_ISDIR):
        parser.error("The textbook root is not an ordinary directory")
    source = args.inventory.read_bytes()
    entries = [json.loads(line) for line in source.decode("utf-8-sig").splitlines() if line.strip()]
    selected = {entry["sample_id"]: entry for entry in entries if entry["status"] == "inventoried"}
    if len(selected) != len(entries) or not all(sample in selected for sample in sample_ids):
        parser.error("The frozen inventory is incomplete or contains duplicate sample IDs")

    samples = [inspect_sample(args.textbook_root, selected[sample], collect_features=sample in feature_ids)
               for sample in sample_ids]
    verified = sum(row["status"] == "verified" for row in samples)
    feature_pe = sum(row.get("peguard", {}).get("accepted", False)
                     and row.get("pefile", {}).get("accepted", False) for row in samples[:len(feature_ids)])
    output = {
        "time_utc": datetime.now(timezone.utc).isoformat(),
        "scope": "read_only_static_feature_and_header_evidence",
        "inventory_sha256": hashlib.sha256(source).hexdigest(),
        "pefile_version": pefile.__version__,
        "verified_samples": verified,
        "feature_samples_accepted_by_both_parsers": feature_pe,
        "samples": samples,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(output, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    print(f"Verified {verified}/{len(samples)} samples. PE confirmed by both parsers: {feature_pe}/{len(feature_ids)}.")
    print(f"Report: {args.output}")
    return 0 if verified == len(samples) and feature_pe == len(feature_ids) else 1


if __name__ == "__main__":
    raise SystemExit(main())
