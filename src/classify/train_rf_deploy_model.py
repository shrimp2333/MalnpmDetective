#!/usr/bin/env python3
"""Train and save a Random Forest deployment model for MalnpmDetective."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

import joblib
from sklearn.ensemble import RandomForestClassifier

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parents[1]
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from classify import prepare_data  # noqa: E402


DEFAULT_MODEL_DIR = Path("/gongjinnan/malnpmdetective_live_scan/models")


def build_rf(random_state: int) -> RandomForestClassifier:
    return RandomForestClassifier(
        n_estimators=200,
        max_depth=None,
        min_samples_split=2,
        class_weight="balanced_subsample",
        n_jobs=-1,
        random_state=random_state,
    )


def write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Train Random Forest on MalnpmDB features and save a deployment model."
    )
    parser.add_argument(
        "--benign-dir",
        default=str(PROJECT_ROOT / "data" / "features" / "unzip_benign"),
        help="benign feature CSV directory",
    )
    parser.add_argument(
        "--malicious-dir",
        nargs="+",
        default=[str(PROJECT_ROOT / "data" / "features" / "unzip_malicious")],
        help="one or more malicious feature CSV directories",
    )
    parser.add_argument(
        "--model-dir",
        default=str(DEFAULT_MODEL_DIR),
        help=f"directory to save model artifacts (default: {DEFAULT_MODEL_DIR})",
    )
    parser.add_argument("--model-name", default="malnpmdetective_rf_malnpmdb.joblib")
    parser.add_argument("--random-state", type=int, default=42)
    args = parser.parse_args()

    model_dir = Path(args.model_dir).expanduser().resolve()
    model_dir.mkdir(parents=True, exist_ok=True)
    model_path = model_dir / args.model_name
    meta_path = model_path.with_suffix(".metadata.json")

    X, y, package_names = prepare_data(args.benign_dir, args.malicious_dir)
    clf = build_rf(args.random_state)

    started = time.time()
    clf.fit(X.values, y.values)
    train_seconds = time.time() - started

    artifact = {
        "model": clf,
        "feature_columns": list(X.columns),
        "classes": [str(c) for c in clf.classes_],
        "classifier": "RandomForestClassifier",
        "classifier_params": clf.get_params(),
    }
    joblib.dump(artifact, model_path)

    metadata = {
        "model_path": str(model_path),
        "benign_dir": str(Path(args.benign_dir).resolve()),
        "malicious_dirs": [str(Path(p).resolve()) for p in args.malicious_dir],
        "n_samples": int(len(X)),
        "n_benign": int((y == "benign").sum()),
        "n_malicious": int((y == "malicious").sum()),
        "n_features": int(X.shape[1]),
        "feature_columns": list(X.columns),
        "classes": [str(c) for c in clf.classes_],
        "package_name_count": len(package_names),
        "random_state": args.random_state,
        "train_seconds": train_seconds,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    }
    write_json(meta_path, metadata)

    print("[OK] Random Forest deployment model saved")
    print(f"  model:    {model_path}")
    print(f"  metadata: {meta_path}")
    print(f"  samples:  {len(X)} ({metadata['n_benign']} benign, {metadata['n_malicious']} malicious)")
    print(f"  features: {X.shape[1]}")
    print(f"  train_seconds: {train_seconds:.2f}")


if __name__ == "__main__":
    main()
