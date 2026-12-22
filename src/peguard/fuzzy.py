"""SSDeep and TLSH fuzzy hash signature database with bucketed candidate retrieval."""

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Optional


@dataclass
class FuzzySignature:
    id: str
    name: str
    family: str
    severity: str  # high, medium, low
    ssdeep: Optional[str] = None
    tlsh: Optional[str] = None
    min_ssdeep_score: int = 50
    max_tlsh_distance: int = 70
    description: str = ""


@dataclass
class FuzzyMatch:
    engine: str  # "ssdeep" or "tlsh"
    signature_id: str
    signature_name: str
    family: str
    severity: str
    score: int  # ssdeep similarity (0-100) or tlsh distance (lower is closer)
    threshold: int
    description: str


def parse_ssdeep_block_size(ssdeep_str: str) -> Optional[int]:
    """Extract block size from an ssdeep hash formatted as 'block_size:hash1:hash2'."""
    try:
        parts = ssdeep_str.strip().split(":")
        if len(parts) >= 3:
            return int(parts[0])
    except (ValueError, IndexError):
        pass
    return None


class FuzzyDatabase:
    """Indexed database for fast candidate lookup of fuzzy hashes (SSDeep & TLSH)."""

    def __init__(self, signatures: Optional[list[FuzzySignature]] = None) -> None:
        self.signatures: list[FuzzySignature] = []
        self._ssdeep_buckets: dict[int, list[FuzzySignature]] = {}
        self._tlsh_list: list[FuzzySignature] = []

        try:
            import ssdeep
            self._ssdeep_lib = ssdeep
        except ImportError:
            self._ssdeep_lib = None

        try:
            import tlsh
            self._tlsh_lib = tlsh
        except ImportError:
            self._tlsh_lib = None

        if signatures:
            for sig in signatures:
                self.add(sig)

    def add(self, sig: FuzzySignature) -> None:
        self.signatures.append(sig)
        if sig.ssdeep:
            bs = parse_ssdeep_block_size(sig.ssdeep)
            if bs is not None:
                self._ssdeep_buckets.setdefault(bs, []).append(sig)
        if sig.tlsh:
            self._tlsh_list.append(sig)

    @classmethod
    def from_file(cls, path: Path) -> "FuzzyDatabase":
        if not path.is_file():
            raise ValueError(f"Fuzzy database file not found: {path}")
        doc = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(doc, dict) or doc.get("schema_version") != 1:
            raise ValueError("Fuzzy database must have schema_version 1")
        items = doc.get("signatures", [])
        if not isinstance(items, list):
            raise ValueError("Fuzzy database requires a 'signatures' list")

        sigs = []
        for item in items:
            sigs.append(FuzzySignature(
                id=str(item.get("id", f"SIG-{len(sigs)+1:04d}")),
                name=str(item.get("name", "Unknown")),
                family=str(item.get("family", "Generic")),
                severity=str(item.get("severity", "medium")).lower(),
                ssdeep=item.get("ssdeep"),
                tlsh=item.get("tlsh"),
                min_ssdeep_score=int(item.get("min_ssdeep_score", 50)),
                max_tlsh_distance=int(item.get("max_tlsh_distance", 70)),
                description=str(item.get("description", "")),
            ))
        return cls(sigs)

    def match_ssdeep(self, target_ssdeep: str, min_score: Optional[int] = None) -> list[FuzzyMatch]:
        """Query target SSDeep using block size bucket candidate pruning."""
        if not self._ssdeep_lib or not target_ssdeep:
            return []

        bs = parse_ssdeep_block_size(target_ssdeep)
        if bs is None:
            return []

        # SSDeep matches only between block sizes bs, bs * 2, and bs // 2
        candidate_buckets = [bs]
        if bs * 2 in self._ssdeep_buckets:
            candidate_buckets.append(bs * 2)
        if bs // 2 in self._ssdeep_buckets:
            candidate_buckets.append(bs // 2)

        matches: list[FuzzyMatch] = []
        for b in candidate_buckets:
            for sig in self._ssdeep_buckets.get(b, []):
                if not sig.ssdeep:
                    continue
                score = self._ssdeep_lib.compare(target_ssdeep, sig.ssdeep)
                threshold = min_score if min_score is not None else sig.min_ssdeep_score
                if score >= threshold:
                    matches.append(FuzzyMatch(
                        engine="ssdeep",
                        signature_id=sig.id,
                        signature_name=sig.name,
                        family=sig.family,
                        severity=sig.severity,
                        score=score,
                        threshold=threshold,
                        description=sig.description or f"SSDeep {score}% similar to {sig.family}",
                    ))
        matches.sort(key=lambda m: m.score, reverse=True)
        return matches

    def match_tlsh(self, target_tlsh: str, max_dist: Optional[int] = None) -> list[FuzzyMatch]:
        """Query target TLSH distance."""
        if not self._tlsh_lib or not target_tlsh or target_tlsh == "TNULL":
            return []

        matches: list[FuzzyMatch] = []
        for sig in self._tlsh_list:
            if not sig.tlsh or sig.tlsh == "TNULL":
                continue
            dist = self._tlsh_lib.diff(target_tlsh, sig.tlsh)
            threshold = max_dist if max_dist is not None else sig.max_tlsh_distance
            if dist <= threshold:
                matches.append(FuzzyMatch(
                    engine="tlsh",
                    signature_id=sig.id,
                    signature_name=sig.name,
                    family=sig.family,
                    severity=sig.severity,
                    score=dist,
                    threshold=threshold,
                    description=sig.description or f"TLSH distance {dist} to {sig.family}",
                ))
        matches.sort(key=lambda m: m.score)
        return matches

    def match(self, ssdeep: Optional[str] = None, tlsh: Optional[str] = None) -> list[FuzzyMatch]:
        """Combined matching against both fuzzy engines."""
        results: list[FuzzyMatch] = []
        if ssdeep:
            results.extend(self.match_ssdeep(ssdeep))
        if tlsh:
            results.extend(self.match_tlsh(tlsh))
        return results
