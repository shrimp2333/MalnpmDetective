from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from typing import Any


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Evaluate unknown-set predictions when all query samples are external benign packages.",
    )
    parser.add_argument("--predictions", required=True, type=Path)
    parser.add_argument("--output-json", required=True, type=Path)
    parser.add_argument("--false-positive-csv", required=True, type=Path)
    args = parser.parse_args()

    data: dict[str, Any] = json.loads(args.predictions.read_text(encoding="utf-8"))
    rows = data.get("predictions", [])
    total = len(rows)
    false_positives = [row for row in rows if row.get("predicted_label") == "malicious"]
    true_negatives = [row for row in rows if row.get("predicted_label") == "benign"]

    fp = len(false_positives)
    tn = len(true_negatives)
    fpr = fp / total if total else 0.0
    tnr = tn / total if total else 0.0

    summary = {
        "setting": "external_benign_unknown_prediction",
        "predictions_path": str(args.predictions.resolve()),
        "query_samples": total,
        "true_label": "benign",
        "predicted_benign": tn,
        "predicted_malicious": fp,
        "tn": tn,
        "fp": fp,
        "false_positive_rate": fpr,
        "true_negative_rate": tnr,
        "specificity": tnr,
    }

    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.false_positive_csv.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    with args.false_positive_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["package_name", "predicted_label", "p_benign", "p_malicious"],
            extrasaction="ignore",
        )
        writer.writeheader()
        writer.writerows(false_positives)

    print(json.dumps(summary, ensure_ascii=False, indent=2))
    print(f"false_positive_csv={args.false_positive_csv.resolve()}")


if __name__ == "__main__":
    main()
