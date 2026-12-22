"""Version-checked EMBER2024 LightGBM inference adapter.

The optional candidate requires its matching JSON sidecar.
"""

import hashlib
import json
import math
from pathlib import Path
import threading


SCHEMA = "ember2024-thrember-pe-v3"
FEATURE_DIM = 2568


class EmberModel:
    def __init__(self, model_path: Path, max_file_size: int = 64 * 1024 * 1024):
        if max_file_size <= 0:
            raise ValueError("AI file size limit must be positive")
        try:
            import lightgbm as lgb
            import thrember
        except ImportError as exc:
            raise RuntimeError("AI requested but lightgbm or thrember is not installed") from exc
        self._thrember = thrember
        self._local = threading.local()
        self._prediction_lock = threading.Lock()
        self.max_file_size = max_file_size
        self.path = model_path
        metadata_path = model_path.with_suffix(model_path.suffix + ".json")
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        if metadata.get("schema") != SCHEMA or metadata.get("feature_dim") != FEATURE_DIM:
            raise ValueError("model metadata has incompatible feature schema")
        threshold = metadata.get("threshold")
        if not isinstance(threshold, (int, float)) or not 0 < threshold <= 1:
            raise ValueError("model metadata requires threshold in (0, 1]")
        self.threshold = float(threshold)
        model_digest = hashlib.sha256(model_path.read_bytes()).hexdigest()
        if metadata.get("model_sha256") != model_digest:
            raise ValueError("model file does not match metadata SHA-256")
        # Avoid LightGBM's Windows filename handling for Unicode paths.
        self.model = lgb.Booster(model_str=model_path.read_text(encoding="utf-8"))
        if self.model.num_feature() != FEATURE_DIM:
            raise ValueError("model feature count does not match EMBER2024 PE schema")

    def score(self, path: Path) -> float:
        if path.stat().st_size > self.max_file_size:
            raise ValueError("AI input exceeds configured byte limit")
        data = path.read_bytes()
        extractor = getattr(self._local, "extractor", None)
        if extractor is None:
            extractor = self._thrember.PEFeatureExtractor()
            self._local.extractor = extractor
        vector = extractor.feature_vector(data)
        if vector.shape != (FEATURE_DIM,):
            raise ValueError("feature extractor returned an unexpected shape")
        with self._prediction_lock:
            score = float(self.model.predict(vector.reshape(1, -1), num_threads=1)[0])
        if not math.isfinite(score) or not 0 <= score <= 1:
            raise ValueError("AI model returned an invalid score")
        return score
