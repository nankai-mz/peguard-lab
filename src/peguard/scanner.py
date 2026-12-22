"""Read-only PE scanning with explicit status, evidence and multi-engine fusion."""

from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from collections import deque
from dataclasses import asdict, dataclass, field
import hashlib
import mmap
import stat
from pathlib import Path
import time
from typing import Iterable, Iterator, Optional

from .pe import InvalidPE, identify_pe
from .fuzzy import FuzzyDatabase
from .fusion import DecisionEngine
from .signatures import YaraRules


@dataclass
class Evidence:
    engine: str
    name: str
    level: str
    description: str = ""


@dataclass
class YaraEvidence(Evidence):
    namespace: str | None = None
    rule_group: str | None = None
    rule_file: str | None = None
    rule_file_sha256: str | None = None
    source_url: str | None = None
    author: str | None = None
    evidence_type: str = "indicator"


@dataclass
class ScanResult:
    path: str
    status: str
    verdict: str
    size: int | None = None
    sha256: str | None = None
    ssdeep: str | None = None
    tlsh: str | None = None
    pe_kind: str | None = None
    machine: int | None = None
    ai_score: float | None = None
    ai_status: str | None = None
    threat_score: float | None = None
    severity: str | None = None
    summary_reason: str | None = None
    action_recommendation: str | None = None
    elapsed_ms: float = 0.0
    evidence: list[Evidence] = field(default_factory=list)
    error: str | None = None

    def as_dict(self) -> dict:
        return asdict(self)


class Scanner:
    def __init__(
        self,
        hash_db: dict[str, str] | None = None,
        yara_rules=None,
        max_file_size: int = 512 * 1024 * 1024,
        yara_timeout: int = 10,
        fuzzy_hashes: bool = False,
        fuzzy_db: Optional[FuzzyDatabase] = None,
        ai_model=None,
        decision_engine: Optional[DecisionEngine] = None,
    ) -> None:
        if max_file_size <= 0 or yara_timeout <= 0:
            raise ValueError("limits must be positive")
        self.hash_db = hash_db or {}
        self.yara_rules = yara_rules
        self.max_file_size = max_file_size
        self.yara_timeout = yara_timeout
        self.fuzzy_hashes = fuzzy_hashes or (fuzzy_db is not None)
        self.fuzzy_db = fuzzy_db
        self.ai_model = ai_model
        self.decision_engine = decision_engine or DecisionEngine(
            ai_threshold=getattr(ai_model, "threshold", 0.8336) if ai_model else 0.8336
        )
        if self.fuzzy_hashes:
            try:
                import ssdeep
                import tlsh
            except ImportError as exc:
                raise RuntimeError("fuzzy hashes requested but ssdeep-wheel or py-tlsh is not installed") from exc
            self._ssdeep = ssdeep
            self._tlsh = tlsh

    def scan(self, path: Path) -> ScanResult:
        start = time.perf_counter()
        result = ScanResult(path=str(path.absolute()), status="error", verdict="unknown")
        initial_ai = "disabled" if self.ai_model is None else "not_scored"
        result.ai_status = initial_ai
        try:
            before = path.lstat()
            if stat.S_ISLNK(before.st_mode) or getattr(before, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                result.status = "skipped_symlink"
                return result
            result.size = before.st_size
            if before.st_size > self.max_file_size:
                result.status = "skipped_oversize"
                return result
            try:
                info = identify_pe(path)
            except InvalidPE as exc:
                result.status = "not_pe"
                result.error = str(exc)
                return result
            result.pe_kind = info.kind
            result.machine = info.machine
            digest = hashlib.sha256()
            ssdeep_hash = self._ssdeep.Hash() if self.fuzzy_hashes else None
            tlsh_hash = self._tlsh.Tlsh() if self.fuzzy_hashes else None
            with path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
                    if ssdeep_hash is not None:
                        ssdeep_hash.update(chunk)
                        tlsh_hash.update(chunk)
            after = path.stat()
            if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                result.status = "changed_during_scan"
                return result
            result.sha256 = digest.hexdigest().lower()
            if ssdeep_hash is not None:
                result.ssdeep = ssdeep_hash.digest()
                tlsh_hash.final()
                # Short/low-variation files have no valid TLSH, while other
                # engines can still scan them normally.
                if tlsh_hash.is_valid:
                    result.tlsh = tlsh_hash.hexdigest()

            sha256_hit = self.hash_db.get(result.sha256)
            if sha256_hit:
                if self.ai_model is not None:
                    result.ai_status = "hash_short_circuit"
                result.evidence.append(Evidence("sha256", sha256_hit, "critical", f"Exact SHA-256 match: {sha256_hit}"))
                result.status = "scanned"
                result.verdict = "malicious"
                result.action_recommendation = "quarantine"
                result.threat_score = 1.0
                result.severity = "critical"
                result.summary_reason = f"Exact SHA-256 signature hit: {sha256_hit}"
                return result

            yara_matches_info = []
            if self.yara_rules is not None:
                with path.open("rb") as yara_file:
                    with mmap.mmap(yara_file.fileno(), 0, access=mmap.ACCESS_READ) as mapped:
                        matches = self.yara_rules.match(data=mapped, timeout=self.yara_timeout)
                for match in matches:
                    metadata = getattr(match, "meta", {})
                    namespace = getattr(match, "namespace", None)
                    source = self.yara_rules.sources.get(namespace) if isinstance(self.yara_rules, YaraRules) else None
                    evidence_type = (source.evidence_type if source else None) or metadata.get("evidence_type", "indicator")
                    score = metadata.get("score")
                    fallback = "high" if isinstance(score, (int, float)) and 80 <= score <= 100 else "medium"
                    level = str(metadata.get("confidence", fallback)).lower()
                    if level not in {"high", "medium", "low"}:
                        level = "medium"
                    author = metadata.get("author")
                    description = f"YARA match: {match.rule}"
                    if author:
                        description += f" (author: {author})"
                    result.evidence.append(YaraEvidence(
                        "yara", match.rule, level, description, namespace,
                        source.group if source else None, source.path if source else None,
                        source.sha256 if source else None, source.url if source else None,
                        author, evidence_type,
                    ))
                    yara_matches_info.append({"rule": match.rule, "confidence": level, "evidence_type": evidence_type})

            fuzzy_matches_info = []
            if self.fuzzy_db is not None and (result.ssdeep or result.tlsh):
                f_matches = self.fuzzy_db.match(ssdeep=result.ssdeep, tlsh=result.tlsh)
                for fm in f_matches:
                    ev_level = self.decision_engine.fuzzy_level(fm.engine, fm.score)
                    result.evidence.append(Evidence(
                        engine=fm.engine,
                        name=f"{fm.family}:{fm.signature_name}",
                        level=ev_level,
                        description=fm.description,
                    ))
                    fuzzy_matches_info.append({
                        "engine": fm.engine,
                        "family": fm.family,
                        "score": fm.score,
                        "severity": fm.severity,
                    })

            if self.ai_model is not None:
                if result.size > self.ai_model.max_file_size:
                    result.ai_status = "skipped_oversize"
                else:
                    result.ai_score = self.ai_model.score(path)
                    result.ai_status = "scored"
                    if result.ai_score >= self.ai_model.threshold:
                        result.evidence.append(Evidence(
                            engine="ember2024",
                            name="model_threshold",
                            level="high" if result.ai_score >= 0.9 else "medium",
                            description=f"EMBER2024 score {result.ai_score:.4f} >= threshold {self.ai_model.threshold:.4f}",
                        ))

            after_rules = path.stat()
            if (before.st_size, before.st_mtime_ns) != (after_rules.st_size, after_rules.st_mtime_ns):
                result.status = "changed_during_scan"
                result.sha256 = None
                result.ssdeep = None
                result.tlsh = None
                result.ai_score = None
                result.ai_status = initial_ai
                result.threat_score = None
                result.severity = None
                result.summary_reason = None
                result.evidence.clear()
                return result

            # Fusion decision
            decision = self.decision_engine.evaluate(
                sha256_match=sha256_hit,
                yara_matches=yara_matches_info,
                ai_score=result.ai_score,
                fuzzy_matches=fuzzy_matches_info,
            )
            partial = result.ai_status == "skipped_oversize"
            result.status = "partial_scan" if partial else "scanned"
            result.verdict = "unknown" if partial and decision.verdict == "no_detection" else decision.verdict
            result.threat_score = decision.threat_score
            result.severity = decision.severity
            result.action_recommendation = "review" if partial else decision.action_recommendation
            result.summary_reason = decision.summary_reason
            if result.verdict == "unknown":
                result.threat_score = result.severity = None
                result.summary_reason = "AI size limit exceeded; no complete verdict."

        except OSError as exc:
            result.status = "io_error"
            result.error = f"{type(exc).__name__}: {exc}"
        except Exception as exc:
            result.status = "engine_error"
            result.error = f"{type(exc).__name__}: {exc}"
        finally:
            result.elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
        return result

    def scan_many(self, paths: Iterable[Path], workers: int = 4, cancel_event=None,
                  completion_order: bool = False) -> Iterator[ScanResult]:
        """Bounded queue; optional completion order avoids slow-head refill stalls.

        Default input order is retained for existing callers. Every result carries
        its path; completion order must not be interpreted as input position.
        """
        if workers < 1:
            raise ValueError("workers must be positive")
        pool = ThreadPoolExecutor(max_workers=workers)
        try:
            source = iter(paths)
            pending = deque()
            for _ in range(workers * 4):
                if cancel_event is not None and cancel_event.is_set():
                    break
                try:
                    pending.append(pool.submit(self.scan, next(source)))
                except StopIteration:
                    break
            if completion_order:
                active = set(pending)
                while active:
                    if cancel_event is not None and cancel_event.is_set():
                        break
                    done, active = wait(active, return_when=FIRST_COMPLETED)
                    for future in done:
                        if cancel_event is not None and cancel_event.is_set():
                            break
                        yield future.result()
                        if cancel_event is not None and cancel_event.is_set():
                            break
                        try:
                            active.add(pool.submit(self.scan, next(source)))
                        except StopIteration:
                            pass
            else:
                while pending:
                    if cancel_event is not None and cancel_event.is_set():
                        break
                    yield pending.popleft().result()
                    if cancel_event is not None and cancel_event.is_set():
                        break
                    try:
                        pending.append(pool.submit(self.scan, next(source)))
                    except StopIteration:
                        pass
        finally:
            # Running native calls must finish; queued tasks can be cancelled.
            pool.shutdown(wait=True, cancel_futures=True)
