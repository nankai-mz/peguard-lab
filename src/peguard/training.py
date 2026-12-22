"""Reproducible training entry point for EMBER2024 PE vectors."""

from datetime import datetime, timezone
import csv
import hashlib
import json
import math
from pathlib import Path

from .ai import FEATURE_DIM, SCHEMA


def calibrate_threshold(benign_scores, target_fpr):
    """Inclusive comparison: move past the first forbidden score, including ties."""
    values = sorted(map(float, benign_scores), reverse=True)
    if not values or not 0 < target_fpr < 1 or not all(0 <= v <= 1 for v in values):
        raise ValueError("invalid calibration scores or FPR")
    threshold = math.nextafter(values[math.floor(target_fpr * len(values))], math.inf)
    if threshold > 1:
        raise ValueError("target FPR unattainable with threshold <= 1")
    return threshold


def chronological_indices(path, X, y):
    import numpy as np
    with path.open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
    if len(rows) != len(y) or any(len({r[k] for r in rows}) != len(rows)
                                  for k in ("sha256", "vector_sha256")):
        raise ValueError("duplicate or missing indexed samples")
    groups = {"train": [], "early_stop": [], "calibration": []}
    for i, r in enumerate(rows):
        if (int(r["label"]) != y[i] or y[i] not in (0, 1) or r["split"] not in groups
                or hashlib.sha256(X[i].tobytes()).hexdigest() != r["vector_sha256"]):
            raise ValueError("split index does not match vectors")
        groups[r["split"]].append(i)
    last = -1
    for ids in groups.values():
        if not ids or set(y[ids]) != {0, 1}:
            raise ValueError("both labels required in each split")
        weeks = [int(rows[i]["week"]) for i in ids]
        if min(weeks) <= last:
            raise ValueError("overlapping or reversed training weeks")
        last = max(weeks)
    return tuple(np.asarray(ids) for ids in groups.values())


def train_ember(
    data_dir: Path,
    model_path: Path,
    max_samples: int = 200_000,
    seed: int = 2026,
    target_fpr: float = 0.001,
    threads: int = 4,
    split_index: Path | None = None,
) -> dict:
    if max_samples < 100 or threads < 1 or not 0 < target_fpr < 1:
        raise ValueError("max_samples >= 100, threads >= 1 and target_fpr in (0,1) required")
    import lightgbm as lgb
    import numpy as np
    import thrember
    from sklearn.model_selection import train_test_split

    # The official test split is intentionally not loaded during training.
    X, y = thrember.read_vectorized_features(data_dir, subset="train")
    if X.ndim != 2 or X.shape[1] != FEATURE_DIM or y.ndim != 1 or len(X) != len(y):
        raise ValueError("expected EMBER2024 PE feature version 3 vectors")
    labeled = np.flatnonzero((y == 0) | (y == 1))
    if len(labeled) < 100:
        raise ValueError("not enough labeled training vectors")
    rng = np.random.default_rng(seed)
    if len(labeled) > max_samples:
        labeled = np.sort(rng.choice(labeled, size=max_samples, replace=False))
    features = np.asarray(X[labeled], dtype=np.float32)
    labels = np.asarray(y[labeled], dtype=np.int32)
    if min(np.bincount(labels, minlength=2)) < 20:
        raise ValueError("need at least 20 labeled examples per class")
    if split_index:
        if len(labeled) != len(y):
            raise ValueError("indexed training requires all rows labelled and within max_samples")
        fit, stop, cal = chronological_indices(split_index, features, labels)
    else:
        fit, hold = train_test_split(np.arange(len(labels)), test_size=0.3,
                                     random_state=seed, stratify=labels)
        stop, cal = train_test_split(hold, test_size=0.5, random_state=seed, stratify=labels[hold])
    X_train, X_val = features[fit], features[stop]
    y_train, y_val = labels[fit], labels[stop]
    params = {
        "objective": "binary", "metric": "auc", "verbosity": -1,
        "learning_rate": 0.05, "num_leaves": 31, "max_depth": -1,
        "num_threads": threads, "seed": seed,
        "feature_fraction_seed": seed, "bagging_seed": seed,
        "deterministic": True, "force_col_wise": True,
    }
    categorical = [2, 3, 4, 5, 6, 701, 702]
    train_set = lgb.Dataset(X_train, label=y_train, categorical_feature=categorical)
    val_set = lgb.Dataset(X_val, label=y_val, reference=train_set, categorical_feature=categorical)
    model = lgb.train(
        params, train_set, num_boost_round=300, valid_sets=[val_set],
        callbacks=[lgb.early_stopping(25, verbose=False)],
    )
    scores = np.asarray(model.predict(features[cal], num_threads=threads), dtype=np.float64)
    y_cal = labels[cal]
    threshold = calibrate_threshold(scores[y_cal == 0], target_fpr)
    val_fpr = float(np.mean(scores[y_cal == 0] >= threshold))
    val_recall = float(np.mean(scores[y_cal == 1] >= threshold))
    model_path.parent.mkdir(parents=True, exist_ok=True)
    # Use Python file I/O because LightGBM's Windows file API can reject
    # non-ASCII paths (including this project's Chinese directory).
    model_path.write_text(model.model_to_string(num_iteration=model.best_iteration), encoding="utf-8")
    meta = {
        "schema": SCHEMA,
        "feature_dim": FEATURE_DIM,
        "model_sha256": hashlib.sha256(model_path.read_bytes()).hexdigest(),
        "threshold": threshold,
        "target_fpr": target_fpr,
        "calibration_fpr": val_fpr,
        "calibration_recall": val_recall,
        "calibration_count": len(cal),
        "calibration_fp": int(np.sum(scores[y_cal == 0] >= threshold)),
        "calibration_tp": int(np.sum(scores[y_cal == 1] >= threshold)),
        "calibration_benign": int(np.sum(y_cal == 0)),
        "validation_auc": model.best_score["valid_0"]["auc"],
        "split_index_sha256": hashlib.sha256(split_index.read_bytes()).hexdigest() if split_index else None,
        "lightgbm_version": lgb.__version__,
        "train_count": len(y_train),
        "validation_count": len(y_val),
        "seed": seed,
        "max_samples": max_samples,
        "best_iteration": model.best_iteration,
        "split_method": "chronological" if split_index else "stratified",
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
        "note": "Validation metrics are not final-test performance; use only PE vectors in data_dir.",
    }
    model_path.with_suffix(model_path.suffix + ".json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return meta
