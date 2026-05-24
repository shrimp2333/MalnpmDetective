#!/usr/bin/env python3
"""Package-name grouped cross-validation for MalnpmDetective.

This experiment keeps all versions of the same package name in the same fold.
It is intended as a stricter companion to the regular random stratified CV in
``classify.py``.  The script accepts the same feature CSV directories as the
main classifier and writes JSON/CSV artifacts under ``src/classify/results`` by
default.
"""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import StratifiedGroupKFold


LABELS = ['benign', 'malicious']
DEFAULT_RESULTS_DIR = Path(__file__).resolve().parent / 'results'

VERSION_SUFFIX_RE = re.compile(
    r'^(?P<name>.+)-(?P<version>\d+\.\d+\.\d+(?:[-+][0-9A-Za-zA-Z.-]+)?)$'
)
TRANSFORM_SUFFIX_RE = re.compile(
    r'(?P<name>.+?)(?:[_-](?:encoding|binary_array|reorder|api_obfuscation|'
    r'junk_injection|identifier_rename))(?:[_-]\d+)?$'
)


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


def parse_tabpfn_device(s: str) -> str:
    t = str(s).strip()
    if t == 'cpu':
        return 'cpu'
    if t == 'cuda':
        return 'cuda'
    if re.fullmatch(r'cuda:\d+', t):
        return t
    raise argparse.ArgumentTypeError(
        f"invalid device {s!r}: use 'cpu', 'cuda', or 'cuda:N' (e.g. cuda:1)"
    )


def strip_transform_suffix(name: str) -> str:
    out = name
    while True:
        m = TRANSFORM_SUFFIX_RE.match(out)
        if not m:
            return out
        out = m.group('name')


def package_group_key(package_name: str) -> str:
    """Return a package-name key by stripping transformation and semver suffixes.

    Feature CSV stems in this project commonly look like:
    ``react-native-1.2.3`` or ``@scope#pkg-1.2.3``.  The regex is greedy, so
    package names containing hyphens are preserved.
    """
    stem = strip_transform_suffix(str(package_name))
    m = VERSION_SUFFIX_RE.match(stem)
    if m:
        return m.group('name')
    return stem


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


def prepare_data(benign_dir: str, malicious_dirs: List[str]) -> tuple[pd.DataFrame, pd.Series, List[str]]:
    print('=' * 60)
    print('Loading benign samples...')
    benign_df, benign_names = load_features_from_directory(benign_dir, 'benign')
    malicious_frames: List[pd.DataFrame] = []
    malicious_names: List[str] = []
    for i, mdir in enumerate(malicious_dirs, start=1):
        print('=' * 60)
        print(f'Loading malicious samples ({i}/{len(malicious_dirs)}): {mdir}')
        mdf, mnames = load_features_from_directory(mdir, 'malicious')
        malicious_frames.append(mdf)
        malicious_names.extend(mnames)
        print(f'  rows this dir: {len(mdf)}')
    malicious_df = pd.concat([df for df in malicious_frames if not df.empty], ignore_index=True)
    if benign_df.empty or malicious_df.empty:
        raise ValueError('Empty dataset! Please check the feature directories.')
    all_columns = set(benign_df.columns) | set(malicious_df.columns)
    for col in all_columns:
        if col not in benign_df.columns:
            benign_df[col] = 0.0
        if col not in malicious_df.columns:
            malicious_df[col] = 0.0
    benign_df = benign_df.reindex(sorted(benign_df.columns), axis=1)
    malicious_df = malicious_df.reindex(sorted(malicious_df.columns), axis=1)
    combined_df = pd.concat([benign_df, malicious_df], ignore_index=True)
    package_names = benign_names + malicious_names
    X = combined_df.drop(columns=['label'])
    y = combined_df['label']
    print('=' * 60)
    print('Merging datasets...')
    print(f'Total samples: {len(combined_df)}')
    print(f'  - Benign: {len(benign_df)}')
    print(f'  - Malicious: {len(malicious_df)}')
    print(f'Total features: {len(X.columns)}')
    return X, y, package_names


def cleanup_gpu(device: str) -> None:
    try:
        import gc
        gc.collect()
        if not str(device).startswith('cuda'):
            return
        import torch
        if torch.cuda.is_available():
            torch.cuda.empty_cache()
            try:
                torch.cuda.ipc_collect()
            except Exception:
                pass
    except Exception:
        pass


def summarize_groups(groups: Sequence[str], y: pd.Series) -> Dict[str, Any]:
    group_to_labels: Dict[str, Counter] = {}
    for group, label in zip(groups, y.tolist()):
        group_to_labels.setdefault(group, Counter())[str(label)] += 1

    sizes = [sum(c.values()) for c in group_to_labels.values()]
    mixed = {
        group: dict(counts)
        for group, counts in group_to_labels.items()
        if len([label for label, n in counts.items() if n > 0]) > 1
    }
    return {
        'n_groups': len(group_to_labels),
        'min_group_size': int(min(sizes)) if sizes else 0,
        'max_group_size': int(max(sizes)) if sizes else 0,
        'mean_group_size': float(np.mean(sizes)) if sizes else 0.0,
        'median_group_size': float(np.median(sizes)) if sizes else 0.0,
        'n_mixed_label_groups': len(mixed),
        'mixed_label_groups': mixed,
    }


def detection_summary_from_predictions(y_true: List[str], y_pred: List[str]) -> Dict[str, Any]:
    report = classification_report(
        y_true,
        y_pred,
        labels=LABELS,
        target_names=LABELS,
        output_dict=True,
        zero_division=0,
    )
    cm = confusion_matrix(y_true, y_pred, labels=LABELS)
    tn, fp, fn, tp = [int(x) for x in cm.ravel()]
    mal = report['malicious']
    return {
        'precision': float(mal['precision']),
        'recall': float(mal['recall']),
        'f1_score': float(mal['f1-score']),
        'tp': tp,
        'fn': fn,
        'tn': tn,
        'fp': fp,
    }


def run_grouped_cv(
    X: pd.DataFrame,
    y: pd.Series,
    package_names: List[str],
    *,
    n_splits: int,
    device: str,
    random_state: int,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    try:
        from tabpfn import TabPFNClassifier
    except ModuleNotFoundError as exc:
        raise ModuleNotFoundError(
            'TabPFN is required for grouped split. Install src/classify requirements.'
        ) from exc

    groups = np.array([package_group_key(name) for name in package_names])
    if len(set(groups.tolist())) < n_splits:
        raise ValueError(
            f'Need at least {n_splits} package groups, got {len(set(groups.tolist()))}.'
        )

    cv = StratifiedGroupKFold(
        n_splits=n_splits,
        shuffle=True,
        random_state=random_state,
    )
    X_values = X.to_numpy(dtype=np.float32, copy=True)
    y_values = y.to_numpy(copy=True)

    all_true: List[str] = []
    all_pred: List[str] = []
    all_proba: List[float] = []
    all_test_indices: List[int] = []
    fold_rows: List[Dict[str, Any]] = []

    for fold_idx, (train_idx, test_idx) in enumerate(
        cv.split(X_values, y_values, groups), start=1
    ):
        train_groups = set(groups[train_idx].tolist())
        test_groups = set(groups[test_idx].tolist())
        overlap = sorted(train_groups & test_groups)
        if overlap:
            raise RuntimeError(f'Group leakage in fold {fold_idx}: {overlap[:5]}')

        clf = TabPFNClassifier(device=device)
        try:
            clf.fit(X_values[train_idx], y_values[train_idx])
            y_pred = clf.predict(X_values[test_idx])
            try:
                proba = clf.predict_proba(X_values[test_idx])
                classes = [str(x) for x in getattr(clf, 'classes_', LABELS)]
                mal_idx = classes.index('malicious') if 'malicious' in classes else 1
                p_mal = proba[:, mal_idx]
            except Exception:
                p_mal = np.full(len(test_idx), 0.5)
        finally:
            clf = None
            cleanup_gpu(device)

        all_true.extend([str(x) for x in y_values[test_idx].tolist()])
        all_pred.extend([str(x) for x in y_pred.tolist()])
        all_proba.extend([float(x) for x in p_mal.tolist()])
        all_test_indices.extend([int(x) for x in test_idx.tolist()])

        fold_acc = accuracy_score(y_values[test_idx], y_pred)
        fold_rows.append({
            'fold': fold_idx,
            'n_train_samples': int(len(train_idx)),
            'n_test_samples': int(len(test_idx)),
            'n_train_groups': int(len(train_groups)),
            'n_test_groups': int(len(test_groups)),
            'accuracy': float(fold_acc),
            'train_label_counts': dict(Counter(str(x) for x in y_values[train_idx])),
            'test_label_counts': dict(Counter(str(x) for x in y_values[test_idx])),
        })
        print(
            f'Fold {fold_idx}/{n_splits}: '
            f'test={len(test_idx)} groups={len(test_groups)} acc={fold_acc:.4f}'
        )

    report = classification_report(
        all_true,
        all_pred,
        labels=LABELS,
        target_names=LABELS,
        output_dict=True,
        zero_division=0,
    )
    cm = confusion_matrix(all_true, all_pred, labels=LABELS)
    fold_accs = [row['accuracy'] for row in fold_rows]

    misclassified: List[Dict[str, Any]] = []
    for true_label, pred_label, proba, sample_idx in zip(
        all_true, all_pred, all_proba, all_test_indices
    ):
        if true_label == pred_label:
            continue
        misclassified.append({
            'package_name': package_names[sample_idx],
            'group': package_group_key(package_names[sample_idx]),
            'true_label': true_label,
            'predicted_label': pred_label,
            'p_malicious': float(proba),
            'error_type': (
                'false_positive'
                if true_label == 'benign' and pred_label == 'malicious'
                else 'false_negative'
            ),
        })

    results = {
        'experiment': 'package_name_grouped_cross_validation',
        'grouping_rule': 'strip known adversarial transform suffixes, then strip trailing semver',
        'n_splits': n_splits,
        'random_state': random_state,
        'device': device,
        'n_samples': int(len(X)),
        'n_features': int(X.shape[1]),
        'n_misclassified': int(len(misclassified)),
        'group_summary': summarize_groups(groups.tolist(), y),
        'folds': fold_rows,
        'cv_accuracy_mean': float(np.mean(fold_accs)),
        'cv_accuracy_std': float(np.std(fold_accs)),
        'cv_accuracy_scores': [float(x) for x in fold_accs],
        'overall_accuracy': float(accuracy_score(all_true, all_pred)),
        'classification_report': report,
        'confusion_matrix': cm.tolist(),
        'detection_summary': detection_summary_from_predictions(all_true, all_pred),
    }
    return results, misclassified


def rows_to_csv(rows: List[Dict[str, Any]], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(rows).to_csv(path, index=False)


def main() -> None:
    parser = argparse.ArgumentParser(
        description='Run package-name/version grouped TabPFN cross-validation.'
    )
    parser.add_argument('--benign-dir', required=True, help='Benign feature CSV directory.')
    parser.add_argument(
        '--malicious-dir',
        required=True,
        nargs='+',
        help='One or more malicious feature CSV directories.',
    )
    parser.add_argument('--n-splits', type=int, default=10)
    parser.add_argument('--device', type=parse_tabpfn_device, default='cuda')
    parser.add_argument('--random-state', type=int, default=42)
    parser.add_argument('--results-dir', default=str(DEFAULT_RESULTS_DIR))
    parser.add_argument('--output', default=None, help='Optional JSON output path.')
    parser.add_argument('--run-id', type=int, default=None)
    args = parser.parse_args()

    X, y, package_names = prepare_data(args.benign_dir, args.malicious_dir)
    results, misclassified = run_grouped_cv(
        X,
        y,
        package_names,
        n_splits=args.n_splits,
        device=args.device,
        random_state=args.random_state,
    )

    results_dir = Path(args.results_dir).resolve()
    run_id = args.run_id if args.run_id is not None else next_run_id(
        results_dir, 'package_group_split_results'
    )
    output_path = Path(args.output).resolve() if args.output else (
        results_dir / f'package_group_split_results{run_id}.json'
    )
    misc_path = results_dir / f'package_group_split_misclassified{run_id}.json'
    folds_csv = results_dir / f'package_group_split_folds{run_id}.csv'

    results.update({
        'run_id': run_id,
        'results_dir': str(results_dir),
        'results_path': str(output_path),
        'misclassified_path': str(misc_path),
        'folds_csv_path': str(folds_csv),
    })

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, 'w', encoding='utf-8') as f:
        json.dump(results, f, indent=2)
    with open(misc_path, 'w', encoding='utf-8') as f:
        json.dump({
            'run_id': run_id,
            'total_misclassified': len(misclassified),
            'false_positives': sum(1 for x in misclassified if x['error_type'] == 'false_positive'),
            'false_negatives': sum(1 for x in misclassified if x['error_type'] == 'false_negative'),
            'samples': misclassified,
        }, f, indent=2)
    rows_to_csv(results['folds'], folds_csv)

    print('=' * 60)
    print('PACKAGE-GROUPED CV RESULTS')
    ds = results['detection_summary']
    print(f"Precision: {ds['precision']:.4f}")
    print(f"Recall: {ds['recall']:.4f}")
    print(f"F1-score: {ds['f1_score']:.4f}")
    print(f"FN: {ds['fn']}")
    print(f"FP: {ds['fp']}")
    print(f'Results saved to: {output_path}')
    print(f'Misclassified samples saved to: {misc_path}')


if __name__ == '__main__':
    main()
