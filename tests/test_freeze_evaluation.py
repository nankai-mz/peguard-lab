"""Exercise the evaluation entry points with inert fixture bytes and synthetic labels."""

import csv
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from peguard.benchmark import evaluate
from peguard.performance import run_benchmark
from peguard.signatures import PROJECT_ROOT, select_yara_paths
from test_core import minimal_pe


class FreezeEvaluationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.inventory = self.root / "inventory.csv"
        self.exclude_list = self.root / "exclusions.txt"
        self.frozen = self.root / "frozen"
        self.excluded_digest = sha256(minimal_pe()).hexdigest()
        self.exclude_list.write_text(f"# previously used fixture\n{self.excluded_digest}\n", encoding="utf-8")

    def make_row(self, sample_id, data, label):
        fixture = self.root / f"{sample_id}.bin"
        fixture.write_bytes(data)
        return {"sample_id": sample_id, "path": str(fixture), "label": label,
                "source": "synthetic test, not a real provenance claim", "sha256": sha256(data).hexdigest()}

    def freeze(self, rows):
        with self.inventory.open("w", newline="", encoding="utf-8-sig") as stream:
            writer = csv.DictWriter(stream, fieldnames=("sample_id", "path", "label", "source", "sha256"))
            writer.writeheader()
            writer.writerows(rows)
        return subprocess.run([sys.executable, "-X", "utf8", str(PROJECT_ROOT / "scripts/freeze-evaluation-corpus.py"),
                               "--inventory", str(self.inventory), "--exclude-sha256", str(self.exclude_list),
                               "--output-dir", str(self.frozen)], capture_output=True, encoding="utf-8", check=False)

    @unittest.skipUnless(importlib.util.find_spec("yara"), "yara-python missing")
    def test_frozen_manifest_works_in_benchmark_and_group_metrics_keep_labels(self):
        fixture_with_marker = minimal_pe() + b"\\AsusShellCode\\Release\0"
        process = self.freeze([
            self.make_row("mal-match", fixture_with_marker, "malicious"),
            self.make_row("mal-copy", fixture_with_marker, "malicious"),
            self.make_row("dev", minimal_pe(), "malicious"),
            self.make_row("benign-match", fixture_with_marker + b"different", "benign"),
            self.make_row("benign-skipped", b"inert non-PE text", "benign"),
        ])
        self.assertEqual(process.returncode, 0, process.stderr)
        manifest = self.frozen / "manifest.csv"
        freeze_report = json.loads((self.frozen / "freeze.json").read_text(encoding="utf-8"))
        self.assertEqual(freeze_report["retained_by_label"], {"benign": 2, "malicious": 1})
        self.assertEqual(freeze_report["omitted_by_reason"], {"duplicate_sha256": 1, "development_overlap": 1})
        self.assertEqual(freeze_report["manifest_sha256"], sha256(manifest.read_bytes()).hexdigest())

        output = self.root / "benchmark"
        report = run_benchmark(manifest, output, [1], 1, yara_rules=select_yara_paths(["public"]))
        run, = report["runs"]
        self.assertEqual(run["yara_hit_file_counts_by_label"], {"malicious": {"public": 1}, "benign": {"public": 1}})
        metrics = run["metrics_including_suspicious"]
        self.assertEqual(metrics["counts"], {"tp": 1, "tn": 0, "fp": 1, "fn": 0, "incomplete": 1, "missing": 0})
        self.assertEqual(metrics["cohorts"]["benign"], {"status_counts": {"scanned": 1, "not_pe": 1}, "scan_coverage": 0.5})
        records = output / run["results_file"]
        self.assertEqual(evaluate(manifest, records, True), metrics)
        items = [json.loads(line) for line in records.read_text(encoding="utf-8").splitlines()]
        next(item for item in items if item["status"] == "scanned")["sha256"] = "0" * 64
        altered = self.root / "wrong-input-results.jsonl"
        altered.write_text("".join(json.dumps(item) + "\n" for item in items), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "result SHA-256 does not match"):
            evaluate(manifest, altered)

    def test_conflicting_labels_stop_before_creating_outputs(self):
        process = self.freeze([
            self.make_row("same-a", b"inert bytes", "malicious"),
            self.make_row("same-b", b"inert bytes", "benign"),
        ])
        self.assertEqual(process.returncode, 2)
        self.assertIn("conflicting labels", process.stderr)
        self.assertFalse(self.frozen.exists())

    def test_source_digest_mismatch_stops_before_creating_outputs(self):
        row = self.make_row("changed", b"inert bytes", "malicious")
        Path(row["path"]).write_bytes(b"different bytes")
        process = self.freeze([row])
        self.assertEqual(process.returncode, 2)
        self.assertIn("supplied SHA-256 mismatch", process.stderr)
        self.assertFalse(self.frozen.exists())
