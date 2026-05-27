#!/usr/bin/env python3
"""External-query ablation for package.json semantic features.

Train on labeled MalnpmDB features and predict two single-label external query
sets under three feature settings:
- script_analysis_only
- full_without_script_analysis
- full
"""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from typing import Any

import pandas as pd
from tabpfn import TabPFNClassifier

from classify import align_feature_matrices, load_query_features, prepare_data
from feature_ablation import GROUP_SCRIPT_ANALYSIS, cleanup_gpu


FEATURE_SET_ORDER = [
    "script_analysis_only",
    "full_without_script_analysis",
    "full",
]


def select_feature_columns(columns: list[str], feature_set: str) -> list[str]:
    script_cols = [c for c in GROUP_SCRIPT_ANALYSIS if c in columns]
    if feature_set == "script_analysis_only":
        return script_cols
    if feature_set == "full_without_script_analysis":
        drop = set(script_cols)
        return [c for c in columns if c not in drop]
    if feature_set == "full":
        return list(columns)
    raise ValueError(f"Unknown feature set: {feature_set}")


def prediction_rows(
    names: list[str],
    y_pred: Any,
    proba: Any,
    classes: list[str],
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for i, name in enumerate(names):
        pred_lbl = str(y_pred[i])
        p_ben = 0.5
        p_mal = 0.5
        if proba is not None and getattr(proba, "shape", (0, 0))[1] >= 2:
            try:
                ib = classes.index("benign")
                im = classes.index("malicious")
            except ValueError:
                ib, im = 0, 1
            p_ben = float(proba[i, ib])
            p_mal = float(proba[i, im])
        rows.append({
            "package_name": name,
            "predicted_label": pred_lbl,
            "p_benign": p_ben,
            "p_malicious": p_mal,
        })
    return rows


def summarize_single_label(
    rows: list[dict[str, Any]],
    true_label: str,
) -> dict[str, Any]:
    pred_mal = sum(1 for r in rows if r["predicted_label"] == "malicious")
    pred_ben = sum(1 for r in rows if r["predicted_label"] == "benign")
    total = len(rows)
    summary: dict[str, Any] = {
        "true_label": true_label,
        "total": total,
        "predicted_malicious": pred_mal,
        "predicted_benign": pred_ben,
    }
    if true_label == "malicious":
        summary.update({
            "tp": pred_mal,
            "fn": pred_ben,
            "recall": pred_mal / total if total else 0.0,
        })
    elif true_label == "benign":
        summary.update({
            "tn": pred_ben,
            "fp": pred_mal,
            "false_positive_rate": pred_mal / total if total else 0.0,
            "specificity": pred_ben / total if total else 0.0,
        })
    else:
        raise ValueError(f"Unsupported true label: {true_label}")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run external-query script_analysis ablation predictions.",
    )
    parser.add_argument("--benign-dir", required=True)
    parser.add_argument("--malicious-dir", required=True, action="append")
    parser.add_argument(
        "--query",
        required=True,
        action="append",
        nargs=3,
        metavar=("NAME", "TRUE_LABEL", "FEATURE_DIR"),
        help="External query set: display name, true label, feature directory.",
    )
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--device", default="cuda")
    parser.add_argument("--random-state", type=int, default=42)
    parser.add_argument(
        "--feature-set",
        action="append",
        choices=FEATURE_SET_ORDER,
        help="Run only selected feature set(s). Can be passed multiple times.",
    )
    parser.add_argument(
        "--skip-existing",
        action="store_true",
        help="Skip a feature set if all per-query prediction files already exist.",
    )
    args = parser.parse_args()

    args.output_dir.mkdir(parents=True, exist_ok=True)

    X_train, y_train, _ = prepare_data(args.benign_dir, args.malicious_dir)
    query_data: list[tuple[str, str, pd.DataFrame, list[str], str]] = []
    for name, true_label, feature_dir in args.query:
        X_q, q_names = load_query_features(feature_dir)
        if X_q.empty:
            raise ValueError(f"Empty query set: {feature_dir}")
        query_data.append((name, true_label, X_q, q_names, feature_dir))

    results: dict[str, Any] = {
        "setting": "external_script_analysis_ablation",
        "benign_dir": str(Path(args.benign_dir).resolve()),
        "malicious_dirs": [str(Path(p).resolve()) for p in args.malicious_dir],
        "device": args.device,
        "random_state": args.random_state,
        "feature_sets": {},
    }
    metric_rows: list[dict[str, Any]] = []

    requested_feature_sets = args.feature_set or FEATURE_SET_ORDER

    for feature_set in requested_feature_sets:
        expected_paths = [
            args.output_dir / f"predictions_{feature_set}_{query_name}.json"
            for query_name, *_ in query_data
        ]
        if args.skip_existing and all(p.exists() for p in expected_paths):
            print(f"Skipping existing feature set: {feature_set}", flush=True)
            for p in expected_paths:
                query_name = p.stem.removeprefix(f"predictions_{feature_set}_")
                data = json.loads(p.read_text(encoding="utf-8"))
                metric_rows.append({
                    "feature_set": feature_set,
                    "n_features": data.get("n_features", ""),
                    "query_set": query_name,
                    **data["summary"],
                })
            continue

        print(f"Running feature set: {feature_set}", flush=True)
        aligned_train = X_train.copy()
        aligned_queries: list[tuple[str, str, pd.DataFrame, list[str], str]] = []
        for name, true_label, X_q, q_names, feature_dir in query_data:
            aligned_train, X_q_aligned = align_feature_matrices(aligned_train, X_q)
            aligned_queries.append((name, true_label, X_q_aligned, q_names, feature_dir))

        cols = select_feature_columns(list(aligned_train.columns), feature_set)
        if not cols:
            raise ValueError(f"Feature set {feature_set} has no columns")

        clf = TabPFNClassifier(device=args.device)
        try:
            clf.fit(aligned_train[cols].values, y_train.values)
            feature_result: dict[str, Any] = {
                "n_features": len(cols),
                "columns": cols,
                "queries": {},
            }
            for query_name, true_label, X_q, q_names, feature_dir in aligned_queries:
                y_pred = clf.predict(X_q[cols].values)
                try:
                    proba = clf.predict_proba(X_q[cols].values)
                    classes = list(clf.classes_)
                except Exception:
                    proba = None
                    classes = ["benign", "malicious"]
                rows = prediction_rows(q_names, y_pred, proba, classes)
                summary = summarize_single_label(rows, true_label)
                feature_result["queries"][query_name] = {
                    "feature_dir": str(Path(feature_dir).resolve()),
                    "summary": summary,
                    "predictions": rows,
                }

                pred_path = args.output_dir / f"predictions_{feature_set}_{query_name}.json"
                pred_payload = {
                    "feature_set": feature_set,
                    "n_features": len(cols),
                    **feature_result["queries"][query_name],
                }
                pred_path.write_text(json.dumps(pred_payload, ensure_ascii=False, indent=2), encoding="utf-8")

                row: dict[str, Any] = {
                    "feature_set": feature_set,
                    "n_features": len(cols),
                    "query_set": query_name,
                    **summary,
                }
                metric_rows.append(row)
                print(f"  {query_name}: {summary}", flush=True)

            results["feature_sets"][feature_set] = feature_result
            partial_path = args.output_dir / f"summary_{feature_set}.json"
            partial_path.write_text(
                json.dumps({feature_set: feature_result}, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
        finally:
            clf = None
            cleanup_gpu(args.device)

    summary_path = args.output_dir / "external_script_ablation_results.json"
    summary_path.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")

    csv_path = args.output_dir / "external_script_ablation_metrics.csv"
    fieldnames = [
        "feature_set",
        "n_features",
        "query_set",
        "true_label",
        "total",
        "predicted_malicious",
        "predicted_benign",
        "tp",
        "fn",
        "recall",
        "tn",
        "fp",
        "false_positive_rate",
        "specificity",
    ]
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(metric_rows)

    print(f"summary={summary_path.resolve()}")
    print(f"metrics={csv_path.resolve()}")


if __name__ == "__main__":
    main()
