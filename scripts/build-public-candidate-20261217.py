"""Build an isolated public YARA candidate from pinned upstream and previous media."""
import hashlib
import json
from pathlib import Path
import re
from zipfile import ZipFile, ZIP_DEFLATED
import yara

root = Path(__file__).resolve().parents[1]
work = root / "results/public-20261217"
old = root / "results/public-yara-expansion-20261203/media"
media = work / "media"
media.mkdir(exist_ok=True)
pack = "rules/public/signature-base/"
manifest = pack + "manifest.json"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(obj):
    return (json.dumps(obj, ensure_ascii=False, indent=2) + "\n").encode()


def build():
    release = json.loads((old / "public-yara-candidate.json").read_bytes())
    base = old / "peguard-project-public.zip"
    upstream = work / "upstream.zip"
    if digest(base.read_bytes()) != "d793138ed914f946e284b7a7777143055830b51f964fedae071ed76fa889a784":
        raise ValueError("Wrong baseline")
    if digest(upstream.read_bytes()) != "46ec409a4306b7f1ab142d315ac4bd3a0dcbe42b76f116e73c3a1f0e5948dff2":
        raise ValueError("Wrong upstream archive")
    with ZipFile(base) as z:
        files = {n[8:]: z.read(n) for n in z.namelist() if n.startswith("project/")}
    m = json.loads(files[manifest])
    skipped = {}
    with ZipFile(upstream) as z:
        if z.comment.decode() != m["commit"]:
            raise ValueError("Unexpected commit")
        for path in sorted(z.namelist()):
            name = path.split("/", 1)[-1]
            if name in m["files"] or not re.fullmatch(r"yara/(crime|mal|gen|apt)_[\w.-]+\.yar", name):
                continue
            raw = z.read(path)
            try:
                src = raw.decode("utf-8-sig")
                if not re.search(r'(?i)0x5a4d|0x4d5a|\bpe\.|"MZ"|4D\s+5A', src):
                    skipped[name] = "no PE marker"
                    continue
                rules = list(yara.compile(source=src, includes=False, error_on_warning=True))
                if not rules or any(r.is_global for r in rules):
                    skipped[name] = "empty or global"
                    continue
            except (UnicodeError, yara.Error) as exc:
                skipped[name] = str(exc)[:200]
                continue
            files[pack + name] = raw
            m["files"][name] = dict(sha256=digest(raw),
                git_blob=hashlib.sha1(b"blob %d\0" % len(raw) + raw).hexdigest(),
                source_url=f"{m['upstream']}/blob/{m['commit']}/{name}",
                retrieved_on="2026-12-17", count=len(rules),
                authors=sorted({str(r.meta["author"]) for r in rules if "author" in r.meta}),
                evidence_type="heuristic")
    files[manifest] = encode(m)
    (work / "selection-exclusions.json").write_bytes(encode(skipped))
    (work / "manifest.json").write_bytes(files[manifest])
    archive = media / base.name
    with ZipFile(archive, "w", ZIP_DEFLATED) as z:
        for name, raw in sorted(files.items()):
            z.writestr("project/" + name, raw)
        z.writestr("source-manifest.json", encode({"files": {k:digest(v) for k,v in files.items()}}))
    release.update(candidate_date_local="2026-12-17",
        public_rules=sum(e.get("count",0) for e in m["files"].values()),
        public_rule_files=sum(n.endswith(".yar") for n in m["files"]),
        public_manifest_sha256=digest(files[manifest]),
        expanded_from_archive_sha256=digest(base.read_bytes()),
        project_archive_sha256=digest(archive.read_bytes()), project_archive_entries=len(files)+1)
    (media / "public-yara-candidate.json").write_bytes(encode(release))
    stage = "stage-public-yara-candidate.py"
    (media / stage).write_bytes((old / stage).read_bytes())
    print(release)


if __name__ == "__main__":
    build()
