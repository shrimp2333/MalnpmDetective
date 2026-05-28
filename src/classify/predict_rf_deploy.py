#!/usr/bin/env python3
"""Predict unknown package features with a saved MalnpmDetective RF model."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

import joblib

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from classify import load_query_features  # noqa: E402


def write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def main() -> None:
    parser = argparse.ArgumentParser(description="Predict with saved MalnpmDetective RF model.")
    parser.add_argument("--model", required=True, help="joblib model artifact from train_rf_deploy_model.py")
    parser.add_argument("--unknown-dir", required=True, help="feature CSV directory to predict")
    parser.add_argument("--output", required=True, help="prediction JSON path")
    args = parser.parse_args()

    model_path = Path(args.model).expanduser().resolve()
    unknown_dir = Path(args.unknown_dir).expanduser().resolve()
    output_path = Path(args.output).expanduser().resolve()

    artifact = joblib.load(model_path)
    clf = artifact["model"]
    feature_columns = list(artifact["feature_columns"])
    classes = [str(c) for c in getattr(clf, "classes_", artifact.get("classes", []))]

    X_q, q_names = load_query_features(str(unknown_dir))
    if X_q.empty:
        raise ValueError(f"empty unknown feature directory: {unknown_dir}")
    X_q = X_q.reindex(columns=feature_columns, fill_value=0)

    started = time.time()
    y_pred = clf.predict(X_q.values)
    proba = clf.predict_proba(X_q.values) if hasattr(clf, "predict_proba") else None
    predict_seconds = time.time() - started

    predictions = []
    n_ben = 0
    n_mal = 0
    for i, name in enumerate(q_names):
        pred_lbl = str(y_pred[i])
        if pred_lbl == "malicious":
            n_mal += 1
        else:
            n_ben += 1
        p_ben = 0.5
        p_mal = 0.5
        if proba is not None and proba.shape[1] >= 2:
            try:
                ib = classes.index("benign")
                im = classes.index("malicious")
            except ValueError:
                ib, im = 0, 1
            p_ben = float(proba[i, ib])
            p_mal = float(proba[i, im])
        predictions.append(
            {
                "package_name": name,
                "predicted_label": pred_lbl,
                "p_benign": p_ben,
                "p_malicious": p_mal,
            }
        )

    out = {
        "mode": "rf_deploy_predict",
        "model_path": str(model_path),
        "query_dir": str(unknown_dir),
        "n_query": len(q_names),
        "n_features": len(feature_columns),
        "predict_seconds": predict_seconds,
        "summary": {
            "total": len(q_names),
            "predicted_benign": n_ben,
            "predicted_malicious": n_mal,
            "by_predicted_label": {"benign": n_ben, "malicious": n_mal},
        },
        "predictions": predictions,
    }
    write_json(output_path, out)
    print("[OK] RF predictions saved")
    print(f"  output: {output_path}")
    print(f"  query: {len(q_names)}")
    print(f"  predicted_malicious: {n_mal}")
    print(f"  predict_seconds: {predict_seconds:.4f}")


if __name__ == "__main__":
    main()
