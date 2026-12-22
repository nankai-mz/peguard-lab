"""Shared GUI resource resolution and strict engine initialization."""

from pathlib import Path

from .signatures import PROJECT_ROOT, load_hash_db, load_yara_rules
from .fuzzy import FuzzyDatabase
from .scanner import Scanner

def resource_path(value: str) -> Path:
    if not value.strip():
        raise ValueError("Engine resource path is empty")
    path = Path(value.strip())
    return path if path.is_absolute() else PROJECT_ROOT / path


def load_engine(name: str, paths: list[Path]):
    if not paths or any(not path.is_file() for path in paths):
        raise ValueError(f"{name}: selected resource is missing: {paths}")
    if name == "sha256":
        return load_hash_db(paths[0])
    if name == "yara":
        return load_yara_rules(paths)
    if name == "fuzzy":
        import ssdeep
        import tlsh
        database = FuzzyDatabase.from_file(paths[0])
        # Validate shipped/custom signatures at startup, not midway through a scan.
        for signature in database.signatures:
            if signature.ssdeep:
                ssdeep.compare(signature.ssdeep, signature.ssdeep)
            if signature.tlsh:
                tlsh.diff(signature.tlsh, signature.tlsh)
        return database
    if name == "ai":
        from .ai import EmberModel
        return EmberModel(paths[0])
    raise ValueError(f"Unknown engine: {name}")


def build_scanner(hash_db_path, yara_paths, fuzzy_db_path, ai_model_path):
    selected = {}
    if hash_db_path is not None:
        selected["sha256"] = [hash_db_path]
    if yara_paths:
        selected["yara"] = yara_paths
    if fuzzy_db_path is not None:
        selected["fuzzy"] = [fuzzy_db_path]
    if ai_model_path is not None:
        selected["ai"] = [ai_model_path]
    if not selected:
        raise ValueError("No detection engine selected")
    loaded = {name: load_engine(name, paths) for name, paths in selected.items()}
    if not (loaded.get("sha256") or loaded.get("yara") or loaded.get("ai")
            or getattr(loaded.get("fuzzy"), "signatures", None)):
        raise ValueError("Selected signature databases are empty")
    scanner = Scanner(hash_db=loaded.get("sha256"), yara_rules=loaded.get("yara"),
                      fuzzy_db=loaded.get("fuzzy"), ai_model=loaded.get("ai"))
    return scanner, ["ember2024" if name == "ai" else name for name in loaded]
