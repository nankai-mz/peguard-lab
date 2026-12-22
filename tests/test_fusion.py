import unittest

from peguard.fusion import DecisionEngine


class DecisionEngineTests(unittest.TestCase):
    def setUp(self):
        self.engine = DecisionEngine(ai_threshold=0.80)

    def test_clean_file(self):
        decision = self.engine.evaluate()
        self.assertEqual(decision.verdict, "no_detection")
        self.assertEqual(decision.severity, "clean")
        self.assertEqual(decision.threat_score, 0.0)

    def test_exact_hash_malicious(self):
        decision = self.engine.evaluate(sha256_match="WannaCry.Ransom")
        self.assertEqual(decision.verdict, "malicious")
        self.assertEqual(decision.severity, "critical")
        self.assertEqual(decision.threat_score, 1.0)
        self.assertEqual(decision.action_recommendation, "quarantine")

    def test_standalone_yara_rule_suspicious(self):
        decision = self.engine.evaluate(yara_matches=[{"rule": "UPX_Compressed", "confidence": "medium"}])
        self.assertEqual(decision.verdict, "suspicious")
        self.assertEqual(decision.severity, "medium")

    def test_multi_engine_corroboration_elevates_to_malicious(self):
        # High AI score + YARA rule -> Elevates to malicious
        decision = self.engine.evaluate(
            ai_score=0.92,
            yara_matches=[{"rule": "Suspicious_Imports", "confidence": "medium"}]
        )
        self.assertEqual(decision.verdict, "malicious")
        self.assertGreaterEqual(decision.threat_score, 0.90)
        self.assertEqual(decision.action_recommendation, "quarantine")

    def test_standalone_ai_score_above_threshold(self):
        decision = self.engine.evaluate(ai_score=0.85)
        self.assertEqual(decision.verdict, "suspicious")
        self.assertEqual(decision.threat_score, 0.85)

    def test_fuzzy_evidence_respects_each_metric_direction(self):
        for engine, close, distant in (("ssdeep", 90, 60), ("tlsh", 10, 80)):
            near = self.engine.evaluate(fuzzy_matches=[
                {"engine": engine, "score": close, "severity": "low"}])
            far = self.engine.evaluate(fuzzy_matches=[
                {"engine": engine, "score": distant, "severity": "high"}])
            self.assertEqual(near.evidence_items[0].level, "high")
            self.assertEqual(far.evidence_items[0].level, "medium")
            self.assertGreater(near.threat_score, far.threat_score)

    def test_low_confidence_rule_does_not_corroborate_model(self):
        decision = self.engine.evaluate(ai_score=0.92,
            yara_matches=[{"rule": "weak_hint", "confidence": "low"}])
        self.assertEqual(decision.verdict, "suspicious")

    def test_capability_rule_does_not_corroborate_model_or_fuzzy(self):
        capability = [{"rule": "UPX", "confidence": "high", "evidence_type": "capability"}]
        for other in ({"ai_score": 0.95},
                      {"fuzzy_matches": [{"engine": "tlsh", "score": 0}]}):
            self.assertEqual(self.engine.evaluate(yara_matches=capability, **other).verdict,
                             "suspicious")
