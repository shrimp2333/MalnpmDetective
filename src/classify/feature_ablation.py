#!/usr/bin/env python3
"""
Feature redundancy analysis:
- Spearman correlation matrix
- Forward ablation with 6 paper-facing feature sets
- Optional leave-group-out ablation for diagnostics
- RQ2 package.json script-analysis feature sensitivity checks

The forward ablation is the main experiment for the paper:
1. legacy_static_flags
2. legacy_static_flags + api_behavior_counts
3. + script_analysis
4. + obfuscation
5. + package_structure
6. full
"""

from __future__ import annotations

import argparse
import json
import gc
from pathlib import Path
from typing import Any, Dict, List, Tuple

import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import StratifiedKFold


LABELS = ['benign', 'malicious']


# Base static flags inherited from the earlier detector.
GROUP_LEGACY_FLAGS: List[str] = [
    'includeIP',
    'useBase64Conversion',
    'includeBase64String',
    'includeByteString',
    'includeDomain',
    'useBuffer',
    'useEval',
    'useProcess',
    'useFileSystem',
    'useNetwork',
    'useProcessEnv',
    'containSuspicousString',
    'useEncryptAndEncode',
    'useOperatingSystem',
]

GROUP_API_COUNTS: List[str] = [
    'count_child_process_spawn',
    'count_child_process_exec',
    'count_child_process_fork',
    'count_child_process_other',
    'count_fs_read',
    'count_fs_write',
    'count_fs_meta',
    'count_fs_danger',
    'count_net_http_https',
    'count_net_fetch',
    'count_net_dns',
    'count_net_socket',
    'count_buffer_from',
    'count_base64_atob_btoa',
    'count_crypto_hash',
    'count_dynamic_import',
    'count_require_non_literal',
    'count_url_like_strings',
    'count_ip_like_strings',
    'count_eval_like',
    'count_string_encoding',
]

GROUP_SCRIPT_ANALYSIS: List[str] = [
    'hasMaliciousScript',
    'hasInstallScript',
    'packageJSONRiskScore',
    'potentialTyposquattingPacName',
]

GROUP_OBFUSCATION: List[str] = [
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

GROUP_PACKAGE_STRUCTURE: List[str] = ['hasSyntaxError']


def _ext_columns(columns: List[str]) -> List[str]:
    return sorted(c for c in columns if c.startswith('.'))


def cleanup_gpu(device: str) -> None:
    """Best-effort cleanup after a TabPFN fit."""
    gc.collect()
    if not str(device).startswith('cuda'):
        return
    try:
        import torch
    except ModuleNotFoundError:
        return
    if torch.cuda.is_available():
        torch.cuda.empty_cache()
        try:
            torch.cuda.ipc_collect()
        except Exception:
            pass


def load_features_from_directory(features_dir: str, label: str) -> Tuple[pd.DataFrame, List[str]]:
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
    print(f'Loaded {len(df)} samples with {len(df.columns) - 1} features')
    return df, names


def _normalize_malicious_dirs(malicious_dirs: str | List[str]) -> List[str]:
    if isinstance(malicious_dirs, str):
        return [malicious_dirs]
    return list(malicious_dirs)


def _concat_labeled_feature_dfs(dfs: List[pd.DataFrame]) -> pd.DataFrame:
    if not dfs:
        return pd.DataFrame()
    all_columns = set()
    for df in dfs:
        all_columns |= set(df.columns)
    ordered_cols = sorted(all_columns)
    aligned: List[pd.DataFrame] = []
    for df in dfs:
        d = df.copy()
        for col in all_columns:
            if col not in d.columns:
                d[col] = 0.0
        aligned.append(d.reindex(columns=ordered_cols))
    return pd.concat(aligned, ignore_index=True)


def prepare_data(
    benign_dir: str,
    malicious_dirs: str | List[str],
) -> Tuple[pd.DataFrame, pd.Series, List[str]]:
    print('=' * 60)
    print('Loading benign samples...')
    benign_df, benign_names = load_features_from_directory(benign_dir, 'benign')

    malicious_dfs: List[pd.DataFrame] = []
    malicious_names: List[str] = []
    m_paths = _normalize_malicious_dirs(malicious_dirs)
    for i, mdir in enumerate(m_paths, start=1):
        print('=' * 60)
        print(f'Loading malicious samples ({i}/{len(m_paths)}): {mdir}')
        mdf, mnames = load_features_from_directory(mdir, 'malicious')
        malicious_dfs.append(mdf)
        malicious_names.extend(mnames)
        print(f'  rows this dir: {len(mdf)}')

    malicious_df = _concat_labeled_feature_dfs(malicious_dfs)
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


def build_feature_groups(columns: List[str]) -> Dict[str, List[str]]:
    """Group only the columns that exist in the current dataset."""
    s = set(columns)
    groups: Dict[str, List[str]] = {
        'legacy_flags': [c for c in GROUP_LEGACY_FLAGS if c in s],
        'api_behavior_counts': [c for c in GROUP_API_COUNTS if c in s],
        'script_analysis': [c for c in GROUP_SCRIPT_ANALYSIS if c in s],
        'obfuscation_related': [c for c in GROUP_OBFUSCATION if c in s],
        'package_structure': [c for c in GROUP_PACKAGE_STRUCTURE if c in s] + _ext_columns(columns),
    }
    covered = set()
    for cols in groups.values():
        covered.update(cols)
    leftover = sorted(s - covered)
    if leftover:
        groups['uncategorized'] = leftover
    return groups


def _unique_columns(parts: List[List[str]]) -> List[str]:
    seen = set()
    out: List[str] = []
    for cols in parts:
        for col in cols:
            if col not in seen:
                seen.add(col)
                out.append(col)
    return out


def build_forward_feature_sets(groups: Dict[str, List[str]]) -> Dict[str, List[str]]:
    """Paper-facing 6-set forward ablation."""
    legacy = groups.get('legacy_flags', [])
    api = groups.get('api_behavior_counts', [])
    script = groups.get('script_analysis', [])
    obf = groups.get('obfuscation_related', [])
    pkg = groups.get('package_structure', [])

    return {
        'legacy_static_flags': _unique_columns([legacy]),
        'legacy_plus_api_behavior_counts': _unique_columns([legacy, api]),
        'legacy_plus_api_plus_script': _unique_columns([legacy, api, script]),
        'legacy_plus_api_plus_script_plus_obfuscation': _unique_columns([legacy, api, script, obf]),
        'legacy_plus_api_plus_script_plus_obfuscation_plus_package': _unique_columns(
            [legacy, api, script, obf, pkg]
        ),
        'full': _unique_columns([legacy, api, script, obf, pkg]),
    }


def build_rq2_script_feature_sets(
    columns: List[str],
    groups: Dict[str, List[str]],
    detail: str = 'core',
) -> Dict[str, List[str]]:
    """RQ2 checks for package.json/LLM-derived script-analysis features.

    These sets answer two paper-facing questions:
    1. How predictive are the script-analysis features by themselves?
    2. Does the full model collapse when the group, or a key field, is removed?
    """
    all_cols = list(columns)
    script = groups.get('script_analysis', [])

    drop_specs: Dict[str, List[str]] = {
        'full_without_script_analysis': script,
        'full_without_hasMaliciousScript': ['hasMaliciousScript'],
        'full_without_hasInstallScript': ['hasInstallScript'],
        'full_without_packageJSONRiskScore': ['packageJSONRiskScore'],
        'full_without_potentialTyposquattingPacName': ['potentialTyposquattingPacName'],
        'full_without_hasMaliciousScript_and_packageJSONRiskScore': [
            'hasMaliciousScript',
            'packageJSONRiskScore',
        ],
    }

    feature_sets: Dict[str, List[str]] = {
        'script_analysis_only': _unique_columns([script]),
        'full': all_cols,
    }

    if detail == 'extended':
        feature_sets.update({
            'hasMaliciousScript_only': [c for c in ['hasMaliciousScript'] if c in all_cols],
            'hasInstallScript_only': [c for c in ['hasInstallScript'] if c in all_cols],
            'packageJSONRiskScore_only': [c for c in ['packageJSONRiskScore'] if c in all_cols],
            'potentialTyposquattingPacName_only': [
                c for c in ['potentialTyposquattingPacName'] if c in all_cols
            ],
        })
        drop_specs.update({
            'script_analysis_without_hasMaliciousScript': ['hasMaliciousScript'],
            'script_analysis_without_hasInstallScript': ['hasInstallScript'],
            'script_analysis_without_packageJSONRiskScore': ['packageJSONRiskScore'],
            'script_analysis_without_potentialTyposquattingPacName': [
                'potentialTyposquattingPacName'
            ],
        })

    all_set = set(all_cols)
    script_set = set(script)
    for name, drops in drop_specs.items():
        existing_drops = {c for c in drops if c in all_set}
        if name.startswith('script_analysis_without_'):
            base = script_set
        else:
            base = all_set
        feature_sets[name] = [c for c in all_cols if c in base and c not in existing_drops]

    return feature_sets


def spearman_correlation_matrix(
    X: pd.DataFrame,
    high_corr_threshold: float = 0.85,
) -> Tuple[pd.DataFrame, pd.DataFrame, Dict[str, Any]]:
    Xn = X.apply(pd.to_numeric, errors='coerce').fillna(0.0)
    std = Xn.std()
    keep = std[std > 1e-12].index.tolist()
    dropped_constant = sorted(set(Xn.columns) - set(keep))
    meta: Dict[str, Any] = {
        'n_features_input': len(Xn.columns),
        'n_features_used': len(keep),
        'dropped_constant_columns': dropped_constant,
        'high_corr_threshold': high_corr_threshold,
    }
    if not keep:
        return pd.DataFrame(), pd.DataFrame(), meta

    corr = Xn[keep].corr(method='spearman')
    pairs = []
    cols = corr.columns.tolist()
    for i, a in enumerate(cols):
        for j in range(i + 1, len(cols)):
            b = cols[j]
            r = corr.iloc[i, j]
            if np.isfinite(r) and abs(r) >= high_corr_threshold:
                pairs.append({'feature_a': a, 'feature_b': b, 'spearman_r': float(r)})
    high = pd.DataFrame(pairs)
    if not high.empty:
        high = high.sort_values('spearman_r', key=lambda s: s.abs(), ascending=False)
    return corr, high, meta


def oof_detection_metrics(
    X: pd.DataFrame,
    y: pd.Series,
    n_splits: int,
    device: str,
    random_state: int,
    *,
    fold_prefix: str = '',
) -> Dict[str, float | int]:
    try:
        from tabpfn import TabPFNClassifier
    except ModuleNotFoundError as exc:
        raise ModuleNotFoundError(
            'TabPFN is required for ablation. Install src/classify requirements first.'
        ) from exc

    cv = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=random_state)
    y_true_all: List[str] = []
    y_pred_all: List[str] = []

    for fold_idx, (train_idx, test_idx) in enumerate(cv.split(X.values, y.values), start=1):
        X_train, X_test = X.iloc[train_idx].values, X.iloc[test_idx].values
        y_train, y_test = y.iloc[train_idx].values, y.iloc[test_idx].values
        clf = TabPFNClassifier(device=device)
        try:
            clf.fit(X_train, y_train)
            y_pred = clf.predict(X_test)
            y_true_all.extend(y_test.tolist())
            y_pred_all.extend(y_pred.tolist())
            if fold_prefix:
                print(f'{fold_prefix} fold {fold_idx}/{n_splits}: {len(y_test)} test samples', flush=True)
        finally:
            clf = None
            X_train = X_test = y_train = y_test = None
            y_pred = None
            cleanup_gpu(device)

    yt = np.array(y_true_all)
    yp = np.array(y_pred_all)
    cm = confusion_matrix(yt, yp, labels=LABELS)
    tn, fp, fn, tp = [int(x) for x in cm.ravel()]
    return {
        'precision': float(
            precision_score(yt, yp, pos_label='malicious', zero_division=0)
        ),
        'recall': float(recall_score(yt, yp, pos_label='malicious', zero_division=0)),
        'f1_score': float(
            f1_score(yt, yp, average='binary', pos_label='malicious', zero_division=0)
        ),
        'tp': tp,
        'fn': fn,
        'tn': tn,
        'fp': fp,
        'n_samples': int(len(yt)),
        'f1_weighted': float(f1_score(yt, yp, average='weighted', labels=LABELS, zero_division=0)),
        'f1_macro': float(f1_score(yt, yp, average='macro', labels=LABELS, zero_division=0)),
        'f1_malicious': float(f1_score(yt, yp, average='binary', pos_label='malicious', zero_division=0)),
        'f1_benign': float(f1_score(yt, yp, average='binary', pos_label='benign', zero_division=0)),
    }


def run_forward_ablation(
    X: pd.DataFrame,
    y: pd.Series,
    groups: Dict[str, List[str]],
    n_splits: int,
    device: str,
    random_state: int,
) -> Dict[str, Any]:
    feature_sets = build_forward_feature_sets(groups)
    rows: List[Dict[str, Any]] = []
    baseline_metrics: Dict[str, float] | None = None

    for name, cols in feature_sets.items():
        use_cols = [c for c in cols if c in X.columns]
        if not use_cols:
            rows.append({
                'feature_set': name,
                'n_columns': 0,
                'skipped': True,
                'reason': 'no columns in dataset',
            })
            continue

        print(f'  Running feature set {name} ({len(use_cols)} columns)...', flush=True)
        metrics = oof_detection_metrics(
            X[use_cols], y, n_splits, device, random_state, fold_prefix=f'    [{name}]'
        )
        if name == 'legacy_static_flags':
            baseline_metrics = metrics

        row: Dict[str, Any] = {
            'feature_set': name,
            'n_columns': len(use_cols),
            'columns': use_cols,
            **metrics,
        }
        if baseline_metrics is not None:
            row['delta_vs_legacy_f1_weighted'] = metrics['f1_weighted'] - baseline_metrics['f1_weighted']
            row['delta_vs_legacy_f1_macro'] = metrics['f1_macro'] - baseline_metrics['f1_macro']
            row['delta_vs_legacy_f1_malicious'] = metrics['f1_malicious'] - baseline_metrics['f1_malicious']
            row['delta_vs_legacy_f1_score'] = metrics['f1_score'] - baseline_metrics['f1_score']
        rows.append(row)
        cleanup_gpu(device)

    return {
        'baseline_feature_set': 'legacy_static_flags',
        'baseline': baseline_metrics,
        'feature_sets': rows,
        'n_splits': n_splits,
        'random_state': random_state,
    }


def run_leave_group_out_ablation(
    X: pd.DataFrame,
    y: pd.Series,
    groups: Dict[str, List[str]],
    n_splits: int,
    device: str,
    random_state: int,
    full_baseline: Dict[str, float] | None = None,
) -> Dict[str, Any]:
    baseline = full_baseline or oof_detection_metrics(X, y, n_splits, device, random_state)
    rows = []

    for name, cols in groups.items():
        if not cols:
            rows.append({
                'group': name,
                'n_columns': 0,
                'skipped': True,
                'reason': 'no columns in dataset',
            })
            continue
        use_cols = [c for c in cols if c in X.columns]
        X_drop = X.drop(columns=use_cols, errors='ignore')
        if X_drop.shape[1] == 0:
            rows.append({
                'group': name,
                'n_columns': len(use_cols),
                'skipped': True,
                'reason': 'would remove all features',
            })
            continue

        print(f'  Dropping group {name} ({len(use_cols)} columns removed)...', flush=True)
        metrics = oof_detection_metrics(
            X_drop, y, n_splits, device, random_state, fold_prefix=f'    [drop {name}]'
        )
        rows.append({
            'group': name,
            'n_columns_removed': len(use_cols),
            'columns_removed': use_cols,
            'precision': metrics['precision'],
            'recall': metrics['recall'],
            'f1_score': metrics['f1_score'],
            'tp': metrics['tp'],
            'fn': metrics['fn'],
            'tn': metrics['tn'],
            'fp': metrics['fp'],
            'n_samples': metrics['n_samples'],
            'f1_weighted': metrics['f1_weighted'],
            'f1_macro': metrics['f1_macro'],
            'f1_malicious': metrics['f1_malicious'],
            'delta_f1_weighted': metrics['f1_weighted'] - baseline['f1_weighted'],
            'delta_f1_macro': metrics['f1_macro'] - baseline['f1_macro'],
            'delta_f1_malicious': metrics['f1_malicious'] - baseline['f1_malicious'],
            'delta_f1_score': metrics['f1_score'] - baseline['f1_score'],
        })
        cleanup_gpu(device)

    return {
        'baseline': baseline,
        'baseline_reused': full_baseline is not None,
        'ablation_groups': rows,
        'n_splits': n_splits,
        'random_state': random_state,
    }


def run_rq2_script_feature_checks(
    X: pd.DataFrame,
    y: pd.Series,
    groups: Dict[str, List[str]],
    n_splits: int,
    device: str,
    random_state: int,
    detail: str = 'core',
    full_baseline: Dict[str, float] | None = None,
) -> Dict[str, Any]:
    feature_sets = build_rq2_script_feature_sets(list(X.columns), groups, detail=detail)
    rows: List[Dict[str, Any]] = []
    full_metrics: Dict[str, float] | None = full_baseline

    for name, cols in feature_sets.items():
        use_cols = [c for c in cols if c in X.columns]
        if not use_cols:
            rows.append({
                'feature_set': name,
                'n_columns': 0,
                'skipped': True,
                'reason': 'no columns in dataset',
            })
            continue

        if name == 'full' and full_baseline is not None:
            row = {
                'feature_set': name,
                'n_columns': len(use_cols),
                'columns': use_cols,
                'reused_from': 'existing_full_baseline',
                **full_baseline,
            }
            rows.append(row)
            continue

        print(f'  Running RQ2 feature set {name} ({len(use_cols)} columns)...', flush=True)
        metrics = oof_detection_metrics(
            X[use_cols], y, n_splits, device, random_state, fold_prefix=f'    [RQ2 {name}]'
        )
        if name == 'full':
            full_metrics = metrics

        row: Dict[str, Any] = {
            'feature_set': name,
            'n_columns': len(use_cols),
            'columns': use_cols,
            **metrics,
        }
        rows.append(row)
        cleanup_gpu(device)

    if full_metrics is not None:
        for row in rows:
            if row.get('skipped') or row['feature_set'] == 'full':
                continue
            row['delta_vs_full_f1_weighted'] = row['f1_weighted'] - full_metrics['f1_weighted']
            row['delta_vs_full_f1_macro'] = row['f1_macro'] - full_metrics['f1_macro']
            row['delta_vs_full_f1_malicious'] = row['f1_malicious'] - full_metrics['f1_malicious']
            row['delta_vs_full_f1_score'] = row['f1_score'] - full_metrics['f1_score']

    return {
        'full_baseline': full_metrics,
        'feature_sets': rows,
        'script_analysis_columns': groups.get('script_analysis', []),
        'detail': detail,
        'n_splits': n_splits,
        'random_state': random_state,
    }


def write_metric_rows_csv(rows: List[Dict[str, Any]], path: Path, name_key: str = 'feature_set') -> None:
    out_rows: List[Dict[str, Any]] = []
    for row in rows:
        if row.get('skipped'):
            continue
        out_rows.append({
            name_key: row.get(name_key),
            'n_columns': row.get('n_columns', row.get('n_columns_removed')),
            'precision': row.get('precision'),
            'recall': row.get('recall'),
            'f1_score': row.get('f1_score'),
            'fn': row.get('fn'),
            'fp': row.get('fp'),
            'tp': row.get('tp'),
            'tn': row.get('tn'),
            'delta_f1_score': row.get(
                'delta_vs_full_f1_score',
                row.get('delta_vs_legacy_f1_score', row.get('delta_f1_score')),
            ),
        })
    pd.DataFrame(out_rows).to_csv(path, index=False)


def main() -> None:
    parser = argparse.ArgumentParser(
        description='Spearman correlation matrix + forward ablation (TabPFN OOF F1)'
    )
    parser.add_argument('--benign-dir', type=str, required=True)
    parser.add_argument('--malicious-dir', type=str, nargs='+', required=True)
    parser.add_argument(
        '--output-dir',
        type=str,
        default='feature_ablation_out',
        help='Output directory (default: feature_ablation_out)',
    )
    parser.add_argument('--n-splits', type=int, default=10)
    parser.add_argument('--device', type=str, default='cuda', choices=['cpu', 'cuda'])
    parser.add_argument('--random-state', type=int, default=42)
    parser.add_argument(
        '--corr-threshold',
        type=float,
        default=0.85,
        help='Threshold for high-correlation pairs (default: 0.85)',
    )
    parser.add_argument(
        '--skip-ablation',
        action='store_true',
        help='Only compute correlation matrix, skip ablation',
    )
    parser.add_argument(
        '--skip-corr',
        action='store_true',
        help='Only run ablation, skip correlation matrix',
    )
    parser.add_argument(
        '--ablation-mode',
        type=str,
        default='forward',
        choices=['forward', 'leave-group-out', 'rq2-script', 'all'],
        help=(
            'forward = paper-facing 6-set ablation; '
            'leave-group-out = diagnostic; '
            'rq2-script = package.json/LLM feature sensitivity checks; '
            'all = run all ablations'
        ),
    )
    parser.add_argument(
        '--rq2-detail',
        type=str,
        default='core',
        choices=['core', 'extended'],
        help='core runs the paper-facing RQ2 checks; extended also runs single-field diagnostics',
    )
    args = parser.parse_args()

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    X, y, _names = prepare_data(args.benign_dir, args.malicious_dir)
    groups = build_feature_groups(list(X.columns))

    report: Dict[str, Any] = {
        'n_samples': len(X),
        'n_features': X.shape[1],
        'feature_groups_definition': dict(groups),
    }

    if not args.skip_corr:
        corr, high, meta = spearman_correlation_matrix(X, high_corr_threshold=args.corr_threshold)
        corr_path = out_dir / 'spearman_correlation.csv'
        if not corr.empty:
            corr.to_csv(corr_path)
            print(f'[OK] Spearman matrix: {corr_path} ({corr.shape[0]}x{corr.shape[1]})')
        else:
            print('[WARN] No usable columns for correlation matrix')

        high_path = out_dir / 'high_correlation_pairs.csv'
        if not high.empty:
            high.to_csv(high_path, index=False)
            print(f'[OK] High-correlation pairs: {high_path} ({len(high)} pairs)')
        else:
            pd.DataFrame(columns=['feature_a', 'feature_b', 'spearman_r']).to_csv(high_path, index=False)
            print(f'[OK] No |r| >= {args.corr_threshold} pairs; wrote empty file: {high_path}')

        with open(out_dir / 'correlation_meta.json', 'w', encoding='utf-8') as f:
            json.dump(meta, f, indent=2)
        report['correlation'] = {'meta': meta, 'high_pair_count': int(len(high))}

    if not args.skip_ablation:
        print('=' * 60)
        print(
            f'Running TabPFN OOF ablation ({args.n_splits}-fold, device={args.device}, '
            f'mode={args.ablation_mode}) ...'
        )
        reusable_full_baseline = None

        if args.ablation_mode in ('forward', 'all'):
            forward = run_forward_ablation(X, y, groups, args.n_splits, args.device, args.random_state)
            report['forward_ablation'] = forward
            forward_path = out_dir / 'forward_ablation_results.json'
            with open(forward_path, 'w', encoding='utf-8') as f:
                json.dump(report, f, indent=2)
            print(f'[OK] Forward ablation results: {forward_path}')
            write_metric_rows_csv(
                forward['feature_sets'],
                out_dir / 'forward_ablation_metrics.csv',
            )

            b = forward['baseline']
            if b is not None:
                print()
                print('Forward baseline (legacy_static_flags):')
                print(f"  F1 weighted: {b['f1_weighted']:.6f}")
                print(f"  F1 macro:    {b['f1_macro']:.6f}")
                print(f"  F1 malicious:{b['f1_malicious']:.6f}")
                print()
                print('Forward ablation (relative to legacy_static_flags):')
                for row in forward['feature_sets']:
                    if row.get('skipped'):
                        print(f"  {row['feature_set']}: SKIPPED — {row.get('reason', '')}")
                        continue
                    if row['feature_set'] == 'legacy_static_flags':
                        print(
                            f"  {row['feature_set']}: {row['n_columns']} cols | "
                            f"F1_w={row['f1_weighted']:.6f}  F1_mal={row['f1_malicious']:.6f}"
                        )
                    else:
                        print(
                            f"  {row['feature_set']}: {row['n_columns']} cols | "
                            f"ΔF1_w={row['delta_vs_legacy_f1_weighted']:+.6f}  "
                            f"ΔF1_mal={row['delta_vs_legacy_f1_malicious']:+.6f}"
                        )

        if args.ablation_mode in ('leave-group-out', 'all'):
            if reusable_full_baseline is None and 'forward_ablation' in report:
                for row in report['forward_ablation'].get('feature_sets', []):
                    if row.get('feature_set') == 'full' and not row.get('skipped'):
                        reusable_full_baseline = {
                            'precision': row['precision'],
                            'recall': row['recall'],
                            'f1_score': row['f1_score'],
                            'tp': row['tp'],
                            'fn': row['fn'],
                            'tn': row['tn'],
                            'fp': row['fp'],
                            'n_samples': row['n_samples'],
                            'f1_weighted': row['f1_weighted'],
                            'f1_macro': row['f1_macro'],
                            'f1_malicious': row['f1_malicious'],
                            'f1_benign': row['f1_benign'],
                        }
                        break
            leave = run_leave_group_out_ablation(
                X,
                y,
                groups,
                args.n_splits,
                args.device,
                args.random_state,
                full_baseline=reusable_full_baseline,
            )
            report['leave_group_out_ablation'] = leave
            leave_path = out_dir / 'leave_group_out_ablation_results.json'
            with open(leave_path, 'w', encoding='utf-8') as f:
                json.dump(report, f, indent=2)
            print(f'[OK] Leave-group-out results: {leave_path}')
            write_metric_rows_csv(
                leave['ablation_groups'],
                out_dir / 'leave_group_out_metrics.csv',
                name_key='group',
            )

            b = leave['baseline']
            print()
            print('Leave-group-out baseline (full features):')
            print(f"  F1 weighted: {b['f1_weighted']:.6f}")
            print(f"  F1 macro:    {b['f1_macro']:.6f}")
            print(f"  F1 malicious:{b['f1_malicious']:.6f}")
            print()
            print('Leave-group-out ΔF1 (relative to full baseline):')
            for row in leave['ablation_groups']:
                if row.get('skipped'):
                    print(f"  {row['group']}: SKIPPED — {row.get('reason', '')}")
                    continue
                print(
                    f"  {row['group']}: removed {row['n_columns_removed']} cols | "
                    f"ΔF1_w={row['delta_f1_weighted']:+.6f}  "
                    f"ΔF1_mal={row['delta_f1_malicious']:+.6f}"
                )

        if reusable_full_baseline is None and 'forward_ablation' in report:
            for row in report['forward_ablation'].get('feature_sets', []):
                if row.get('feature_set') == 'full' and not row.get('skipped'):
                    reusable_full_baseline = {
                        'precision': row['precision'],
                        'recall': row['recall'],
                        'f1_score': row['f1_score'],
                        'tp': row['tp'],
                        'fn': row['fn'],
                        'tn': row['tn'],
                        'fp': row['fp'],
                        'n_samples': row['n_samples'],
                        'f1_weighted': row['f1_weighted'],
                        'f1_macro': row['f1_macro'],
                        'f1_malicious': row['f1_malicious'],
                        'f1_benign': row['f1_benign'],
                    }
                    break

        if args.ablation_mode in ('rq2-script', 'all'):
            rq2 = run_rq2_script_feature_checks(
                X,
                y,
                groups,
                args.n_splits,
                args.device,
                args.random_state,
                detail=args.rq2_detail,
                full_baseline=reusable_full_baseline,
            )
            report['rq2_script_feature_checks'] = rq2
            rq2_path = out_dir / 'rq2_script_feature_results.json'
            with open(rq2_path, 'w', encoding='utf-8') as f:
                json.dump(report, f, indent=2)
            print(f'[OK] RQ2 script-analysis feature results: {rq2_path}')
            write_metric_rows_csv(
                rq2['feature_sets'],
                out_dir / 'rq2_script_feature_metrics.csv',
            )

            b = rq2['full_baseline']
            if b is not None:
                print()
                print('RQ2 full baseline:')
                print(f"  F1 weighted: {b['f1_weighted']:.6f}")
                print(f"  F1 macro:    {b['f1_macro']:.6f}")
                print(f"  F1 malicious:{b['f1_malicious']:.6f}")
            print()
            print('RQ2 script-analysis checks:')
            for row in rq2['feature_sets']:
                if row.get('skipped'):
                    print(f"  {row['feature_set']}: SKIPPED - {row.get('reason', '')}")
                    continue
                if row['feature_set'] == 'full':
                    print(
                        f"  {row['feature_set']}: {row['n_columns']} cols | "
                        f"F1_w={row['f1_weighted']:.6f}  F1_mal={row['f1_malicious']:.6f}"
                    )
                else:
                    delta = row.get('delta_vs_full_f1_malicious')
                    delta_text = '' if delta is None else f"  dF1_mal_vs_full={delta:+.6f}"
                    print(
                        f"  {row['feature_set']}: {row['n_columns']} cols | "
                        f"F1_w={row['f1_weighted']:.6f}  F1_mal={row['f1_malicious']:.6f}"
                        f"{delta_text}"
                    )

        report_path = out_dir / 'ablation_results.json'
        with open(report_path, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2)
        print(f'[OK] Summary results: {report_path}')

    else:
        report_path = out_dir / 'ablation_results.json'
        with open(report_path, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2)

    print(f'Done. Output dir: {out_dir.resolve()}')


if __name__ == '__main__':
    main()
