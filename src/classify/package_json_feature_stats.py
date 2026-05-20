#!/usr/bin/env python3
"""Distribution analysis for the four package.json semantic features."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any, Dict, List

import numpy as np
import pandas as pd

from feature_ablation import GROUP_SCRIPT_ANALYSIS, prepare_data


DEFAULT_RESULTS_DIR = Path(__file__).resolve().parent / 'results'


def next_run_id(results_dir: Path, prefix: str) -> int:
    results_dir.mkdir(parents=True, exist_ok=True)
    pat = re.compile(rf'^{re.escape(prefix)}(\d+)\.json$')
    max_id = 0
    for path in results_dir.iterdir():
        if path.is_file():
            m = pat.match(path.name)
            if m:
                max_id = max(max_id, int(m.group(1)))
    return max_id + 1


def numeric_summary(values: pd.Series) -> Dict[str, float]:
    vals = pd.to_numeric(values, errors='coerce').fillna(0.0)
    return {
        'mean': float(vals.mean()),
        'std': float(vals.std(ddof=0)),
        'min': float(vals.min()),
        'p25': float(vals.quantile(0.25)),
        'median': float(vals.median()),
        'p75': float(vals.quantile(0.75)),
        'max': float(vals.max()),
    }


def summarize_feature(X: pd.DataFrame, y: pd.Series, feature: str) -> List[Dict[str, Any]]:
    if feature in X.columns:
        values = pd.to_numeric(X[feature], errors='coerce').fillna(0.0)
    else:
        values = pd.Series(np.zeros(len(X)), index=X.index)

    rows: List[Dict[str, Any]] = []
    for label in ['benign', 'malicious']:
        mask = y == label
        vals = values[mask]
        positive = vals > 0
        row: Dict[str, Any] = {
            'feature': feature,
            'label': label,
            'n_samples': int(mask.sum()),
            'n_positive': int(positive.sum()),
            'positive_rate': float(positive.mean()) if len(vals) else 0.0,
            'column_present': feature in X.columns,
        }
        row.update(numeric_summary(vals))
        rows.append(row)
    return rows


def risk_score_bins(X: pd.DataFrame, y: pd.Series) -> List[Dict[str, Any]]:
    feature = 'packageJSONRiskScore'
    if feature in X.columns:
        values = pd.to_numeric(X[feature], errors='coerce').fillna(0.0)
    else:
        values = pd.Series(np.zeros(len(X)), index=X.index)

    bins = [
        ('0', lambda s: s == 0),
        ('1-3', lambda s: (s >= 1) & (s <= 3)),
        ('4-6', lambda s: (s >= 4) & (s <= 6)),
        ('7-10', lambda s: s >= 7),
    ]
    rows: List[Dict[str, Any]] = []
    for label in ['benign', 'malicious']:
        label_mask = y == label
        vals = values[label_mask]
        n = int(label_mask.sum())
        for bin_name, pred in bins:
            c = int(pred(vals).sum())
            rows.append({
                'label': label,
                'risk_score_bin': bin_name,
                'n_samples': n,
                'count': c,
                'rate': float(c / n) if n else 0.0,
            })
    return rows


def run_analysis(X: pd.DataFrame, y: pd.Series) -> Dict[str, Any]:
    rows: List[Dict[str, Any]] = []
    for feature in GROUP_SCRIPT_ANALYSIS:
        rows.extend(summarize_feature(X, y, feature))

    existing = [f for f in GROUP_SCRIPT_ANALYSIS if f in X.columns]
    missing = [f for f in GROUP_SCRIPT_ANALYSIS if f not in X.columns]
    return {
        'experiment': 'package_json_feature_distribution',
        'features': list(GROUP_SCRIPT_ANALYSIS),
        'existing_features': existing,
        'missing_features': missing,
        'n_samples': int(len(X)),
        'label_counts': {k: int(v) for k, v in y.value_counts().to_dict().items()},
        'feature_distribution': rows,
        'risk_score_bins': risk_score_bins(X, y),
    }


def write_csv(rows: List[Dict[str, Any]], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(rows).to_csv(path, index=False)


def main() -> None:
    parser = argparse.ArgumentParser(
        description='Summarize package.json semantic feature distributions.'
    )
    parser.add_argument('--benign-dir', required=True, help='Benign feature CSV directory.')
    parser.add_argument(
        '--malicious-dir',
        required=True,
        nargs='+',
        help='One or more malicious feature CSV directories.',
    )
    parser.add_argument('--results-dir', default=str(DEFAULT_RESULTS_DIR))
    parser.add_argument('--output', default=None, help='Optional JSON output path.')
    parser.add_argument('--run-id', type=int, default=None)
    args = parser.parse_args()

    X, y, _package_names = prepare_data(args.benign_dir, args.malicious_dir)
    report = run_analysis(X, y)

    results_dir = Path(args.results_dir).resolve()
    run_id = args.run_id if args.run_id is not None else next_run_id(
        results_dir, 'package_json_feature_stats'
    )
    output_path = Path(args.output).resolve() if args.output else (
        results_dir / f'package_json_feature_stats{run_id}.json'
    )
    distribution_csv = results_dir / f'package_json_feature_distribution{run_id}.csv'
    bins_csv = results_dir / f'package_json_risk_score_bins{run_id}.csv'

    report.update({
        'run_id': run_id,
        'results_dir': str(results_dir),
        'results_path': str(output_path),
        'distribution_csv_path': str(distribution_csv),
        'risk_score_bins_csv_path': str(bins_csv),
    })

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, 'w', encoding='utf-8') as f:
        json.dump(report, f, indent=2)
    write_csv(report['feature_distribution'], distribution_csv)
    write_csv(report['risk_score_bins'], bins_csv)

    print('=' * 60)
    print('PACKAGE.JSON FEATURE DISTRIBUTION')
    for row in report['feature_distribution']:
        print(
            f"{row['feature']:32s} {row['label']:9s} "
            f"positive={row['n_positive']:5d}/{row['n_samples']:5d} "
            f"rate={row['positive_rate']:.4f} mean={row['mean']:.4f}"
        )
    print(f'Results saved to: {output_path}')
    print(f'Distribution CSV saved to: {distribution_csv}')


if __name__ == '__main__':
    main()
