"""Verify portable benchmark evidence using inert fixtures and synthetic labels."""

import csv
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from zipfile import ZipFile

from peguard.benchmark import evaluate
from peguard.performance import run_benchmark
from peguard.signatures import PROJECT_ROOT, select_yara_paths
from test_core import minimal_pe


@unittest.skipUnless(importlib.util.find_spec("yara"), "yara-python missing")
class PortableEvaluationEvidenceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="private-benchmark-path-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.manifest = self.root / "manifest.csv"
        self.freeze = self.root / "freeze.json"
        self.benchmark = self.root / "fixture"
        self.output = self.root / "evidence.zip"
        with self.manifest.open("x", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(("path", "sample_id", "label", "source", "sha256", "size_bytes"))
            for name, label, data in (
                ("positive.bin", "malicious", minimal_pe() + b"INERT_SYNTHETIC_RULE_MARKER\0\\AsusShellCode\\Release\0"),
                ("ordinary.bin", "benign", minimal_pe()),
                ("unscanned.txt", "benign", b"an inert non-PE file"),
            ):
                file = self.root / name
                file.write_bytes(data)
                writer.writerow((str(file), "private-sample-path/" + name, label,
                                 "review copy under " + str(self.root), sha256(data).hexdigest(), len(data)))
        self.freeze.write_text(json.dumps({"manifest_sha256": sha256(self.manifest.read_bytes()).hexdigest(),
                                          "retained_by_label": {"benign": 2, "malicious": 1}}), encoding="utf-8")
        self.rule = self.root / "inert.yar"
        self.rule.write_text('rule InertMarker { meta: author = "private-author/contact" '
                             'strings: $a = "INERT_SYNTHETIC_RULE_MARKER" condition: $a }', encoding="utf-8")
        self.report = run_benchmark(self.manifest, self.benchmark, [1], 1, yara_rules=[self.rule])

    def export(self):
        return subprocess.run([sys.executable, "-X", "utf8", str(PROJECT_ROOT / "scripts/export-evaluation-evidence.py"),
                               "--manifest", str(self.manifest), "--freeze-record", str(self.freeze),
                               "--benchmark", str(self.benchmark), "--output", str(self.output)],
                              capture_output=True, encoding="utf-8", check=False)

    def test_receipt_keeps_both_metric_policies_without_source_paths(self):
        process = self.export()
        self.assertEqual(process.returncode, 0, process.stderr)
        copy = self.root / "portable"
        with ZipFile(self.output) as bundle:
            self.assertEqual(set(bundle.namelist()), {"README.txt", "manifest.csv", "profile-01-run-01.jsonl", "receipt.json"})
            for name in bundle.namelist():
                content = bundle.read(name).decode("utf-8")
                self.assertNotIn("private-benchmark-path-", content)
                self.assertNotIn("private-sample-path/", content)
            bundle.extractall(copy)
        manifest = copy / "manifest.csv"
        results = copy / "profile-01-run-01.jsonl"
        self.assertEqual(evaluate(manifest, results), self.report["runs"][0]["metrics_malicious_only"])
        self.assertEqual(evaluate(manifest, results, True), self.report["runs"][0]["metrics_including_suspicious"])
        portable = json.loads((copy / "receipt.json").read_text(encoding="utf-8"))
        self.assertEqual(portable["labels"], {"benign": 2, "malicious": 1})
        self.assertEqual(portable["profiles"][0]["runs"][0]["yara_hit_file_counts_by_label"]["malicious"], {"custom": 1})

    def test_public_match_keeps_attribution_without_exporting_custom_author(self):
        self.benchmark = self.root / "public-and-custom"
        paths = select_yara_paths(["public"], [self.rule])
        run_benchmark(self.manifest, self.benchmark, [1], 1, yara_rules=paths)
        process = self.export()
        self.assertEqual(process.returncode, 0, process.stderr)
        with ZipFile(self.output) as bundle:
            content = bundle.read("profile-01-run-01.jsonl").decode("utf-8")
        rows = [json.loads(line) for line in content.splitlines()]
        hits = {hit["rule_group"]: hit for row in rows for hit in row["evidence"]}
        self.assertEqual(hits["public"]["author"], "Florian Roth (Nextron Systems)")
        self.assertNotIn("author", hits["custom"])
        self.assertNotIn("private-author/contact", content)
        self.assertNotIn("private-benchmark-path-", content)

    def test_export_rejects_changed_result_even_if_metrics_do_not_change(self):
        original = self.benchmark / self.report["runs"][0]["results_file"]
        rows = [json.loads(line) for line in original.read_text(encoding="utf-8").splitlines()]
        rows[0]["summary_reason"] = "modified text"
        original.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        process = self.export()
        self.assertEqual(process.returncode, 2)
        self.assertIn("fingerprint differs", process.stderr)
        self.assertFalse(self.output.exists())
