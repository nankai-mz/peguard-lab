import importlib.util
from pathlib import Path
import struct
import tempfile
import unittest
import math
from unittest.mock import patch


class ThresholdRegression(unittest.TestCase):
    def test_ties_do_not_exceed_calibration_budget(self):
        from peguard.training import calibrate_threshold
        scores = [0.9, 0.8, 0.8, 0.3, 0.1]
        threshold = calibrate_threshold(scores, 0.4)
        self.assertGreater(threshold, 0.8)
        self.assertEqual(sum(score >= threshold for score in scores), 1)


def fixture_pe():
    data = bytearray(0x400)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", data, 0x84, 0x8664)
    struct.pack_into("<H", data, 0x86, 1)
    struct.pack_into("<H", data, 0x94, 0xF0)
    struct.pack_into("<H", data, 0x98, 0x20B)
    return bytes(data)


class ThresholdTests(unittest.TestCase):
    def test_ties_and_unattainable_target(self):
        from peguard.training import calibrate_threshold
        scores = [0.1, 0.8, 0.8, 0.9]
        threshold = calibrate_threshold(scores, 0.25)
        self.assertEqual(sum(s >= threshold for s in scores), 1)
        with self.assertRaises(ValueError):
            calibrate_threshold([1.0, 1.0], 0.01)

    def test_scanner_uses_full_precision_inclusive_threshold(self):
        from peguard.scanner import Scanner
        from unittest.mock import Mock
        ai = Mock(max_file_size=4096, threshold=0.8)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture.bin"
            path.write_bytes(fixture_pe())
            for value, expected in [(math.nextafter(0.8, 0), "no_detection"), (0.8, "suspicious")]:
                ai.score.return_value = value
                row = Scanner(ai_model=ai).scan(path)
                self.assertEqual(row.ai_score, value)
                self.assertEqual(row.verdict, expected)


@unittest.skipUnless(importlib.util.find_spec("thrember") and importlib.util.find_spec("lightgbm"), "EMBER dependencies not installed")
class AIIntegrationTests(unittest.TestCase):
    def test_chronological_split_rejects_overlap_and_misalignment(self):
        import hashlib
        import numpy as np
        from peguard.training import chronological_indices
        X = np.arange(6, dtype=np.float32).reshape(6, 1)
        y = np.arange(6) % 2
        with tempfile.TemporaryDirectory() as directory:
            index = Path(directory) / "index.csv"
            lines = ["sha256,vector_sha256,week,label,split"]
            for i, row in enumerate(X):
                role = ("train", "early_stop", "calibration")[i // 2]
                lines.append(f"{i},{hashlib.sha256(row.tobytes()).hexdigest()},{i//2},{y[i]},{role}")
            index.write_text("\n".join(lines))
            self.assertEqual([list(a) for a in chronological_indices(index, X, y)],
                             [[0, 1], [2, 3], [4, 5]])
            with self.assertRaises(ValueError):
                chronological_indices(index, X[::-1], y)
            index.write_text("\n".join(lines).replace(",2,0,calibration", ",1,0,calibration"))
            with self.assertRaises(ValueError):
                chronological_indices(index, X, y)

    def test_training_artifact_and_inference_contract(self):
        import numpy as np
        from peguard.ai import EmberModel, FEATURE_DIM
        from peguard.scanner import Scanner
        from peguard.training import train_ember

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            X = np.zeros((200, FEATURE_DIM), dtype=np.float32)
            y = np.array([0, 1] * 100, dtype=np.int32)
            X[:, 0] = y
            model_path = root / "fixture_model.txt"
            with patch("thrember.read_vectorized_features", return_value=(X, y)):
                meta = train_ember(root, model_path, max_samples=200, threads=1, target_fpr=0.01)
            self.assertEqual(meta["feature_dim"], FEATURE_DIM)
            model = EmberModel(model_path)
            pe = root / "fixture.exe"
            pe.write_bytes(fixture_pe())
            result = Scanner(ai_model=model).scan(pe)
            self.assertEqual(result.status, "scanned", result.error)
            self.assertEqual(result.ai_status, "scored")
            self.assertIsNotNone(result.ai_score)


if __name__ == "__main__":
    unittest.main()
