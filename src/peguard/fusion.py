"""Multi-engine evidence fusion and decision engine for PEGuard.

Combines exact hashes, YARA static rules, EMBER2024 AI scores,
SSDeep/TLSH fuzzy similarity, and Sigma behavioral events into an
explainable verdict with confidence scoring and risk categorization.
"""

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class EvidenceItem:
    engine: str  # "sha256", "yara", "ai_ember", "ssdeep", "tlsh", "sigma"
    indicator: str
    level: str  # "critical", "high", "medium", "low", "info"
    description: str


@dataclass
class Decision:
    verdict: str  # "malicious", "suspicious", "no_detection"
    threat_score: float  # 0.0 to 1.0
    severity: str  # "critical", "high", "medium", "low", "clean"
    summary_reason: str
    evidence_items: list[EvidenceItem] = field(default_factory=list)
    action_recommendation: str = "pass"  # "quarantine", "review", "pass"


class DecisionEngine:
    """Explainable heuristic scores; these are not calibrated probabilities."""

    def __init__(
        self,
        ai_threshold: float = 0.8336,
        high_fuzzy_ssdeep_threshold: int = 75,
        low_fuzzy_tlsh_threshold: int = 35,
    ) -> None:
        self.ai_threshold = ai_threshold
        self.high_fuzzy_ssdeep_threshold = high_fuzzy_ssdeep_threshold
        self.low_fuzzy_tlsh_threshold = low_fuzzy_tlsh_threshold

    def fuzzy_level(self, engine: str, score: int) -> str:
        if engine == "ssdeep":
            return "high" if score >= self.high_fuzzy_ssdeep_threshold else "medium"
        if engine == "tlsh":
            return "high" if score <= self.low_fuzzy_tlsh_threshold else "medium"
        raise ValueError(f"Unsupported fuzzy engine: {engine}")

    def evaluate(
        self,
        sha256_match: Optional[str] = None,
        yara_matches: Optional[list[dict]] = None,
        ai_score: Optional[float] = None,
        fuzzy_matches: Optional[list[dict]] = None,
        sigma_matches: Optional[list[dict]] = None,
    ) -> Decision:
        evidence: list[EvidenceItem] = []
        is_exact_malicious = False
        has_high_rule = False
        has_medium_rule = False
        has_high_fuzzy = False
        has_fuzzy = False
        has_high_ai = False
        has_dynamic = False

        # 1. SHA-256 Exact Hash Match
        if sha256_match:
            is_exact_malicious = True
            evidence.append(EvidenceItem(
                engine="sha256",
                indicator=sha256_match,
                level="critical",
                description=f"Exact match in configured SHA-256 database: {sha256_match}",
            ))

        # 2. YARA Static Rules
        if yara_matches:
            for ym in yara_matches:
                rule_name = ym.get("rule", "UnknownRule")
                confidence = str(ym.get("confidence", "medium")).lower()
                level = "high" if confidence in {"high", "critical"} else ("medium" if confidence == "medium" else "low")
                corroborates = ym.get("evidence_type", "indicator") == "indicator"
                if level == "high" and corroborates:
                    has_high_rule = True
                elif level == "medium" and corroborates:
                    has_medium_rule = True
                evidence.append(EvidenceItem(
                    engine="yara",
                    indicator=rule_name,
                    level=level,
                    description=f"YARA static signature match: {rule_name} (confidence={confidence})",
                ))

        # 3. AI EMBER2024 LightGBM Inference
        if ai_score is not None:
            if ai_score >= self.ai_threshold:
                has_high_ai = True
                evidence.append(EvidenceItem(
                    engine="ai_ember",
                    indicator=f"score={ai_score:.4f}",
                    level="high" if ai_score >= 0.9 else "medium",
                    description=f"EMBER2024 PE ML score {ai_score:.4f} exceeded threshold ({self.ai_threshold:.4f})",
                ))
            # Sub-threshold scores stay in ScanResult.ai_score for review.
            # Treating them as evidence would lower the calibrated alert threshold.

        # 4. Fuzzy Hashes (SSDeep & TLSH)
        if fuzzy_matches:
            for fm in fuzzy_matches:
                engine = fm.get("engine", "fuzzy")
                fam = fm.get("family", "Unknown")
                score = fm.get("score", 0)
                level = self.fuzzy_level(engine, score)
                if level == "high":
                    has_high_fuzzy = True
                else:
                    has_fuzzy = True

                evidence.append(EvidenceItem(
                    engine=engine,
                    indicator=f"{fam}:{score}",
                    level=level,
                    description=f"{engine.upper()} similarity match to family '{fam}' (score={score})",
                ))

        # 5. Sigma Dynamic Behavioral Rules
        if sigma_matches:
            has_dynamic = True
            for sm in sigma_matches:
                rule_title = sm.get("rule_title", "DynamicAlert")
                evidence.append(EvidenceItem(
                    engine="sigma",
                    indicator=rule_title,
                    level="high",
                    description=f"Sysmon dynamic behavior matched Sigma rule: {rule_title}",
                ))

        # Final Verdict & Threat Score Derivation
        if is_exact_malicious:
            return Decision(
                verdict="malicious",
                threat_score=1.0,
                severity="critical",
                summary_reason="Exact SHA-256 hit in the configured signature database.",
                evidence_items=evidence,
                action_recommendation="quarantine",
            )

        # Multi-engine corroboration: AI + secondary rule/fuzzy, or strong fuzzy + dynamic
        if (has_high_ai and (has_medium_rule or has_high_rule or has_high_fuzzy or has_dynamic)):
            score = max(0.90, ai_score if ai_score else 0.90)
            return Decision(
                verdict="malicious",
                threat_score=round(score, 4),
                severity="high",
                summary_reason="Model threshold exceeded with corroborating evidence from another engine.",
                evidence_items=evidence,
                action_recommendation="quarantine",
            )

        if has_high_fuzzy and (has_medium_rule or has_high_rule or has_dynamic):
            return Decision(
                verdict="malicious",
                threat_score=0.88,
                severity="high",
                summary_reason="Strong fuzzy resemblance to known malware family corroborated by secondary engine.",
                evidence_items=evidence,
                action_recommendation="quarantine",
            )

        if evidence:
            # Standalone YARA, standalone AI, standalone fuzzy, or standalone dynamic -> Suspicious
            base_score = 0.50
            if has_high_rule:
                base_score = 0.88
            elif has_high_ai and ai_score:
                base_score = max(base_score, ai_score)
            elif has_medium_rule:
                base_score = 0.70
            elif has_high_fuzzy:
                base_score = 0.72
            elif has_fuzzy:
                base_score = 0.60
            elif has_dynamic:
                base_score = 0.75

            return Decision(
                verdict="suspicious",
                threat_score=round(min(base_score, 0.89), 4),
                severity="high" if has_high_rule else ("medium" if base_score >= 0.7 else "low"),
                summary_reason="Suspicious patterns detected; heuristic/rule or model hit recorded.",
                evidence_items=evidence,
                action_recommendation="quarantine" if has_high_rule else "review",
            )

        # Clean / No Detection
        clean_score = round(ai_score, 4) if (ai_score is not None) else 0.0
        return Decision(
            verdict="no_detection",
            threat_score=clean_score,
            severity="clean",
            summary_reason="No detection by the enabled engines; this does not establish that the file is safe.",
            evidence_items=[],
            action_recommendation="pass",
        )
