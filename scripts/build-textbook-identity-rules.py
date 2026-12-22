"""Generate exact-content YARA rules from a frozen course inventory."""

import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path, PurePosixPath
import re


def build_rules(inventory: Path) -> str:
    raw = inventory.read_bytes()
    groups, identifiers = defaultdict(list), set()
    for line in raw.decode("utf-8-sig").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        ident = row["sample_id"]
        sample = PurePosixPath(ident)
        digest, size = row["sha256"], row["size_bytes"]
        if (row["status"] != "inventoried" or sample.is_absolute() or len(sample.parts) < 2
            or sample.parts[0] != row["chapter"] or ".." in sample.parts or "\\" in ident or ":" in ident
            or ident.casefold() in identifiers
            or not re.fullmatch(r"[a-f0-9]{64}", digest) or type(size) is not int or size <= 0):
            raise ValueError(f"Invalid or repeated frozen inventory entry: {ident!r}")
        identifiers.add(ident.casefold())
        groups[digest].append((ident, size))
    if not groups:
        raise ValueError("The frozen inventory is empty")

    rules = ["// Exact identity of frozen textbook files, including supporting assets.",
             f"// Source inventory SHA-256: {hashlib.sha256(raw).hexdigest()}", 'import "hash"']
    for digest, entries in sorted(groups.items(), key=lambda group: min(group[1])[0].casefold()):
        entries.sort(key=lambda entry: entry[0].casefold())
        sizes = {entry[1] for entry in entries}
        if len(sizes) != 1:
            raise ValueError(f"Conflicting sizes for SHA-256 {digest}")
        names = ", ".join(entry[0] for entry in entries).encode("utf-8")
        literal = "".join(chr(byte) if 32 <= byte <= 126 and byte not in (34, 92)
                          else f"\\x{byte:02x}" for byte in names)
        rules.append(
            f"rule PMA_ID_{digest} : course exact_identity\n"
            "{\n"
            "    meta:\n"
            f'        course_files = "{literal}"\n'
            '        evidence_type = "identity"\n'
            "    condition:\n"
            f'        filesize == {entries[0][1]} and hash.sha256(0, filesize) == "{digest}"\n'
            "}"
        )
    return "\n\n".join(rules) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    rules = build_rules(args.inventory)
    with args.output.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(rules)


if __name__ == "__main__":
    main()
