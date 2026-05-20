#!/usr/bin/env python3
"""Distribution analysis for obfuscation-pattern features.

The default comparison is benign vs. malicious.  An optional adversarial
malicious feature directory can be included to show whether generated variants
increase or preserve obfuscation-pattern evidence.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Tuple

import numpy as np
import pandas as pd

DEFAULT_RESULTS_DIR = Path(__file__).resolve().parent / 'results'
GROUP_OBFUSCATION = [
    'includeSuspiciousObfuscate',
    'obfuscation_score',
    'obfStringArray',
    'obfPacker',
    'obfArrayJoin',
    'obfCommentChar',
    'obfBase64Tamper',
    'obfDynamicMethod',
    'obfBase64Exec',
    'obfHexModule',
    'obfHexExec',
    'obfHexBuffer',
    'obfJsShell',
]
NUMERIC_OBF_FEATURES = {'obfuscation_score'}


def next_run_id(results_dir: Path, prefix: str) -> int:
    results_dir.mkdir(parents=True, exist_ok=True)
    pat = re.compile(rf'^{re.escape(prefix)}(\d+)\.json$')
    max_id = 0
    for path in results_dir.iterdir():
        if not path.is_file():
            continue
        m = pat.match(path.name)
        if m:
            max_id = max(max_id, int(m.group(1)))
    return max_id + 1


def load_features_from_directory(features_dir: str, label: str) -> tuple[pd.DataFrame, List[str]]:
    path = Path(features_dir)
    csv_files = list(path.glob('*.csv'))
    if not csv_files:
        print(f'Warning: No CSV files found in {path}')
        return pd.DataFrame(), []

    print(f'Loading {len(csv_files)} CSV files from {path}...')
    rows: List[Dict[str, float]] = []
    names: List[str] = []
    for csv_file in csv_files:
        try:
            df = pd.read_csv(csv_file, header=None, names=['feature', 'value'])
            feature_dict: Dict[str, float] = {}
            for _, row in df.iterrows():
                feature = str(row['feature'])
                value = row['value']
                if value == 'true':
                    feature_dict[feature] = 1.0
                elif value == 'false':
                    feature_dict[feature] = 0.0
                else:
                    try:
                        feature_dict[feature] = float(value)
                    except (TypeError, ValueError):
                        feature_dict[feature] = 0.0
            rows.append(feature_dict)
            names.append(csv_file.stem)
        except Exception as exc:
            print(f'Error loading {csv_file}: {exc}')

    if not rows:
        return pd.DataFrame(), []
    df = pd.DataFrame(rows).fillna(0.0)
    df['label'] = label
    return df, names


def align_labeled_frames(items: List[Tuple[pd.DataFrame, List[str], str]]) -> Tuple[pd.DataFrame, List[str]]:
    all_columns = set()
    for df, _names, _source in items:
        all_columns |= set(df.columns)
    ordered = sorted(all_columns)

    frames: List[pd.DataFrame] = []
    names: List[str] = []
    for df, item_names, source in items:
        d = df.copy()
        for col in all_columns:
            if col not in d.columns:
                d[col] = 0.0
        d = d.reindex(columns=ordered)
        d['source'] = source
        frames.append(d)
        names.extend(item_names)

    combined = pd.concat(frames, ignore_index=True)
    return combined, names


def load_inputs(
    benign_dir: str,
    malicious_dirs: List[str],
    adversarial_dir: str | None,
) -> Tuple[pd.DataFrame, List[str]]:
    items: List[Tuple[pd.DataFrame, List[str], str]] = []

    benign_df, benign_names = load_features_from_directory(benign_dir, 'benign')
    if benign_df.empty:
        raise ValueError(f'No benign feature CSV files found in {benign_dir}')
    items.append((benign_df, benign_names, 'benign'))

    for idx, path in enumerate(malicious_dirs, start=1):
        df, names = load_features_from_directory(path, 'malicious')
        if df.empty:
            raise ValueError(f'No malicious feature CSV files found in {path}')
        source = 'malicious' if len(malicious_dirs) == 1 else f'malicious_{idx}'
        items.append((df, names, source))

    if adversarial_dir:
        adv_df, adv_names = load_features_from_directory(adversarial_dir, 'malicious')
        if adv_df.empty:
            raise ValueError(f'No adversarial feature CSV files found in {adversarial_dir}')
        items.append((adv_df, adv_names, 'adversarial_malicious'))

    return align_labeled_frames(items)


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


def feature_distribution(df: pd.DataFrame, features: List[str]) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    sources = sorted(str(x) for x in df['source'].unique())
    for feature in features:
        if feature in df.columns:
            values_all = pd.to_numeric(df[feature], errors='coerce').fillna(0.0)
        else:
            values_all = pd.Series(np.zeros(len(df)), index=df.index)

        for source in sources:
            mask = df['source'] == source
            vals = values_all[mask]
            positive = vals > 0
            row: Dict[str, Any] = {
                'feature': feature,
                'source': source,
                'label': str(df.loc[mask, 'label'].iloc[0]) if int(mask.sum()) else '',
                'n_samples': int(mask.sum()),
                'n_positive': int(positive.sum()),
                'positive_rate': float(positive.mean()) if len(vals) else 0.0,
                'column_present': feature in df.columns,
            }
            row.update(numeric_summary(vals))
            rows.append(row)
    return rows


def aggregate_distribution(df: pd.DataFrame, features: List[str]) -> List[Dict[str, Any]]:
    existing = [f for f in features if f in df.columns]
    binary_like = [f for f in existing if f not in NUMERIC_OBF_FEATURES]
    if binary_like:
        binary_matrix = df[binary_like].apply(pd.to_numeric, errors='coerce').fillna(0.0)
        any_obf = binary_matrix.gt(0).any(axis=1)
        count_obf = binary_matrix.gt(0).sum(axis=1)
    else:
        any_obf = pd.Series(np.zeros(len(df), dtype=bool), index=df.index)
        count_obf = pd.Series(np.zeros(len(df), dtype=int), index=df.index)

    rows: List[Dict[str, Any]] = []
    for source in sorted(str(x) for x in df['source'].unique()):
        mask = df['source'] == source
        n = int(mask.sum())
        row: Dict[str, Any] = {
            'source': source,
            'label': str(df.loc[mask, 'label'].iloc[0]) if n else '',
            'n_samples': n,
            'n_any_obfuscation_feature': int(any_obf[mask].sum()),
            'any_obfuscation_feature_rate': float(any_obf[mask].mean()) if n else 0.0,
            'mean_positive_obfuscation_feature_count': float(count_obf[mask].mean()) if n else 0.0,
            'median_positive_obfuscation_feature_count': float(count_obf[mask].median()) if n else 0.0,
        }
        if 'obfuscation_score' in df.columns:
            row.update({
                f'obfuscation_score_{k}': v
                for k, v in numeric_summary(df.loc[mask, 'obfuscation_score']).items()
            })
        rows.append(row)
    return rows


def top_obfuscated_packages(
    df: pd.DataFrame,
    package_names: List[str],
    features: List[str],
    top_n: int,
) -> List[Dict[str, Any]]:
    existing = [f for f in features if f in df.columns]
    binary_like = [f for f in existing if f not in NUMERIC_OBF_FEATURES]
    if not existing:
        return []

    d = df.copy()
    d['package_name'] = package_names
    if binary_like:
        d['positive_obfuscation_feature_count'] = (
            d[binary_like].apply(pd.to_numeric, errors='coerce').fillna(0.0).gt(0).sum(axis=1)
        )
    else:
        d['positive_obfuscation_feature_count'] = 0
    if 'obfuscation_score' not in d.columns:
        d['obfuscation_score'] = 0.0

    cols = ['source', 'label', 'package_name', 'positive_obfuscation_feature_count', 'obfuscation_score']
    d = d[cols].copy()
    d['obfuscation_score'] = pd.to_numeric(d['obfuscation_score'], errors='coerce').fillna(0.0)
    d = d.sort_values(
        ['positive_obfuscation_feature_count', 'obfuscation_score'],
        ascending=[False, False],
    )
    return d.head(top_n).to_dict(orient='records')


def run_analysis(df: pd.DataFrame, package_names: List[str], top_n: int) -> Dict[str, Any]:
    existing = [f for f in GROUP_OBFUSCATION if f in df.columns]
    missing = [f for f in GROUP_OBFUSCATION if f not in df.columns]
    return {
        'experiment': 'obfuscation_feature_distribution',
        'features': list(GROUP_OBFUSCATION),
        'existing_features': existing,
        'missing_features': missing,
        'n_samples': int(len(df)),
        'source_counts': {k: int(v) for k, v in df['source'].value_counts().to_dict().items()},
        'label_counts': {k: int(v) for k, v in df['label'].value_counts().to_dict().items()},
        'aggregate_distribution': aggregate_distribution(df, list(GROUP_OBFUSCATION)),
        'feature_distribution': feature_distribution(df, list(GROUP_OBFUSCATION)),
        'top_obfuscated_packages': top_obfuscated_packages(
            df, package_names, list(GROUP_OBFUSCATION), top_n
        ),
    }


def write_csv(rows: List[Dict[str, Any]], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(rows).to_csv(path, index=False)


def main() -> None:
    parser = argparse.ArgumentParser(
        description='Summarize obfuscation feature distributions by dataset source.'
    )
    parser.add_argument('--benign-dir', required=True, help='Benign feature CSV directory.')
    parser.add_argument(
        '--malicious-dir',
        required=True,
        nargs='+',
        help='One or more natural malicious feature CSV directories.',
    )
    parser.add_argument(
        '--adversarial-dir',
        default=None,
        help='Optional adversarial malicious feature CSV directory.',
    )
    parser.add_argument('--top-n', type=int, default=50)
    parser.add_argument('--results-dir', default=str(DEFAULT_RESULTS_DIR))
    parser.add_argument('--output', default=None, help='Optional JSON output path.')
    parser.add_argument('--run-id', type=int, default=None)
    args = parser.parse_args()

    df, package_names = load_inputs(args.benign_dir, args.malicious_dir, args.adversarial_dir)
    report = run_analysis(df, package_names, args.top_n)

    results_dir = Path(args.results_dir).resolve()
    run_id = args.run_id if args.run_id is not None else next_run_id(
        results_dir, 'obfuscation_feature_stats'
    )
    output_path = Path(args.output).resolve() if args.output else (
        results_dir / f'obfuscation_feature_stats{run_id}.json'
    )
    aggregate_csv = results_dir / f'obfuscation_feature_aggregate{run_id}.csv'
    distribution_csv = results_dir / f'obfuscation_feature_distribution{run_id}.csv'
    top_csv = results_dir / f'obfuscation_top_packages{run_id}.csv'

    report.update({
        'run_id': run_id,
        'results_dir': str(results_dir),
        'results_path': str(output_path),
        'aggregate_csv_path': str(aggregate_csv),
        'distribution_csv_path': str(distribution_csv),
        'top_packages_csv_path': str(top_csv),
    })

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, 'w', encoding='utf-8') as f:
        json.dump(report, f, indent=2)
    write_csv(report['aggregate_distribution'], aggregate_csv)
    write_csv(report['feature_distribution'], distribution_csv)
    write_csv(report['top_obfuscated_packages'], top_csv)

    print('=' * 60)
    print('OBFUSCATION FEATURE DISTRIBUTION')
    for row in report['aggregate_distribution']:
        print(
            f"{row['source']:24s} n={row['n_samples']:5d} "
            f"any_obf={row['n_any_obfuscation_feature']:5d} "
            f"rate={row['any_obfuscation_feature_rate']:.4f} "
            f"mean_count={row['mean_positive_obfuscation_feature_count']:.4f}"
        )
    print(f'Results saved to: {output_path}')
    print(f'Aggregate CSV saved to: {aggregate_csv}')


if __name__ == '__main__':
    main()
