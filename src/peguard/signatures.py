"""Exact SHA-256 signatures and optional YARA rules."""

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re


SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
PROJECT_ROOT = Path(__file__).resolve().parents[2]
RULES_ROOT = PROJECT_ROOT / "rules"
PUBLIC_PACK = RULES_ROOT / "public" / "signature-base"
YARA_GROUPS = ("builtin", "course", "public")


@dataclass(frozen=True)
class YaraSource:
    path: str
    group: str
    sha256: str
    url: str | None = None
    evidence_type: str | None = None


@dataclass(frozen=True)
class YaraRules:
    compiled: object
    sources: dict[str, YaraSource]

    def __iter__(self):
        return iter(self.compiled)

    def match(self, *args, **kwargs):
        return self.compiled.match(*args, **kwargs)


def _public_manifest() -> dict:
    path = PUBLIC_PACK / "manifest.json"
    manifest = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1 or not isinstance(manifest.get("files"), dict):
        raise ValueError(f"Invalid public YARA manifest: {path}")
    return manifest["files"]


def select_yara_paths(groups=(), paths=()) -> list[Path]:
    selected = list(paths)
    for group in dict.fromkeys(groups):
        if group == "builtin":
            files = sorted((RULES_ROOT / "yara").glob("*.yar"))
        elif group == "course":
            course = RULES_ROOT / "course" / "yara"
            files = sorted(course.glob("chapter*.yar")) + [course / "real_lab5.yar"]
        elif group == "public":
            files = [(PUBLIC_PACK / name).resolve() for name in _public_manifest() if name.endswith(".yar")]
            if any(not path.is_relative_to(PUBLIC_PACK) for path in files):
                raise ValueError("Public YARA manifest path is outside its rule pack")
        else:
            raise ValueError(f"Unknown YARA rule group: {group}")
        if not files:
            raise ValueError(f"YARA group is empty: {group}")
        selected.extend(files)
    return list(dict.fromkeys(path.resolve() for path in selected))


def load_hash_db(path: Path | None) -> dict[str, str]:
    if path is None:
        return {}
    document = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or document.get("schema_version") != 1:
        raise ValueError("hash database must have schema_version 1")
    entries = document.get("signatures")
    if not isinstance(entries, dict):
        raise ValueError("hash database requires a signatures object")
    out: dict[str, str] = {}
    for digest, name in entries.items():
        if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
            raise ValueError(f"invalid SHA-256 entry: {digest!r}")
        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"missing signature name for {digest}")
        out[digest.lower()] = name.strip()
    return out


def load_yara_rules(paths: list[Path]):
    if not paths:
        return None
    try:
        import yara
    except ImportError as exc:
        raise RuntimeError("YARA requested but yara-python is not installed") from exc
    sources, code = {}, {}
    public_files = None
    for index, path in enumerate(paths):
        if not path.is_file():
            raise ValueError(f"YARA rule file is missing: {path}")
        resolved = path.resolve()
        content = path.read_bytes()
        sha256 = hashlib.sha256(content).hexdigest()
        group, url, evidence_type = "custom", None, None
        if resolved.is_relative_to(PUBLIC_PACK):
            group = "public"
            if public_files is None:
                public_files = _public_manifest()
            entry = public_files.get(resolved.relative_to(PUBLIC_PACK).as_posix())
            if not isinstance(entry, dict) or entry.get("sha256") != sha256 or not entry.get("source_url"):
                raise ValueError(f"Public YARA rule differs from the pinned manifest: {path}")
            url = entry["source_url"]
            evidence_type = entry.get("evidence_type")
        elif resolved.is_relative_to(RULES_ROOT / "course"):
            group = "course"
        elif resolved.is_relative_to(RULES_ROOT / "yara"):
            group = "builtin"
        namespace = f"rule_{index}"
        code[namespace] = content.decode("utf-8-sig")
        sources[namespace] = YaraSource(str(resolved), group, sha256, url, evidence_type)
    # Compile from source strings: libyara's Windows file API can reject
    # non-ASCII paths even when Python can read them.
    try:
        return YaraRules(yara.compile(sources=code), sources)
    except yara.Error as exc:
        raise ValueError(f"Invalid YARA rules ({', '.join(str(p) for p in paths)}): {exc}") from exc
