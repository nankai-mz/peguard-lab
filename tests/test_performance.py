"""Benchmark integrity and real child-process smoke tests, using inert bytes."""

import csv
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from peguard.performance import percentile, read_corpus, result_fingerprint, run_benchmark, semantic_digest
from test_core import minimal_pe


class PerformanceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.sample = self.root / "无害头部.bin"
        self.sample.write_bytes(minimal_pe())
        self.manifest = self.root / "manifest.csv"
        self.write_manifest([self.sample])

    def write_manifest(self, paths):
        with self.manifest.open("w", encoding="utf-8-sig", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=["path", "label", "sha256", "size_bytes"])
            writer.writeheader()
            for path in paths:
                writer.writerow({"path": str(path), "label": "benign", "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                                 "size_bytes": path.stat().st_size})

    def test_corpus_rejects_changed_bytes_same_size(self):
        self.sample.write_bytes(minimal_pe()[:-1] + b"!")
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            read_corpus(self.manifest)

    def test_duplicate_and_empty_corpus_rejected(self):
        self.write_manifest([self.sample, self.sample])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            read_corpus(self.manifest)
        self.write_manifest([])
        with self.assertRaisesRegex(ValueError, "empty"):
            read_corpus(self.manifest)

    def test_existing_output_preserved_and_invalid_threads_rejected(self):
        output = self.root / "existing"
        output.mkdir()
        marker = output / "keep.txt"
        marker.write_text("keep", encoding="utf-8")
        with self.assertRaises(FileExistsError):
            run_benchmark(self.manifest, output, [1], 1)
        self.assertEqual(marker.read_text(encoding="utf-8"), "keep")
        for workers in ([0], [1, 1], []):
            with self.assertRaises(ValueError):
                run_benchmark(self.manifest, self.root / "new", workers, 1)

    def test_fingerprint_ignores_only_timing_and_output_order(self):
        first = {"path": "a", "status": "scanned", "verdict": "no_detection", "elapsed_ms": 10, "evidence": []}
        later = {**first, "elapsed_ms": 999}
        positive = {**first, "verdict": "malicious"}
        self.assertEqual(result_fingerprint(first), result_fingerprint(later))
        self.assertNotEqual(result_fingerprint(first), result_fingerprint(positive))
        self.assertEqual(semantic_digest([("a", "1"), ("b", "2")]), semantic_digest([("b", "2"), ("a", "1")]))
        self.assertEqual(percentile([1, 2, 3, 4], 0.5), 2.5)
        self.assertAlmostEqual(percentile([1, 2, 3, 4], 0.95), 3.85)

    def test_fresh_processes_identical_results_and_explicit_coverage(self):
        other = self.root / "not-pe.txt"
        other.write_text("inert negative fixture, not a PE", encoding="utf-8")
        self.write_manifest([self.sample, other])
        output = self.root / "smoke"
        report = run_benchmark(self.manifest, output, [1, 2], 1, compare_order=True)
        self.assertEqual(report["status"], "completed")
        self.assertTrue(report["semantic_results_identical"])
        self.assertFalse(report["passed"])
        for run in report["runs"]:
            self.assertEqual(run["status_counts"], {"scanned": 1, "not_pe": 1})
            self.assertEqual(run["metrics_malicious_only"]["scan_coverage"], 0.5)
            self.assertEqual(run["metrics_malicious_only"]["counts"]["incomplete"], 1)
            self.assertGreater(run["scan_wall_seconds"], 0)
            self.assertGreater(run["child_wall_seconds"], run["scan_wall_seconds"])
            self.assertIn("cache", report["measurement_scope"])
        stored = json.loads((output / "summary.json").read_text(encoding="utf-8"))
        self.assertEqual(len(stored["runs"]), 4)
        self.assertEqual({run["completion_order"] for run in stored["runs"]}, {False, True})
        self.assertEqual(len(stored["aggregate"]), 4)

    def test_requested_engine_failure_is_saved(self):
        invalid = self.root / "invalid.yar"
        invalid.write_text("this is not a YARA rule", encoding="utf-8")
        output = self.root / "engine-failure"
        with self.assertRaisesRegex(RuntimeError, "child failed"):
            run_benchmark(self.manifest, output, [1], 1, yara_rules=[invalid])
        report = json.loads((output / "summary.json").read_text(encoding="utf-8"))
        self.assertEqual(report["status"], "failed")
        self.assertFalse(report["passed"])
        self.assertEqual(report["runs"], [])


if __name__ == "__main__":
    unittest.main()
