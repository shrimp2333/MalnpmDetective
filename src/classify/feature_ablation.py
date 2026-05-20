#!/usr/bin/env python3
"""
特征冗余分析：Spearman 相关矩阵 + 按特征组 leave-group-out 的 OOF ΔF1（与 classify.py 相同 TabPFN + StratifiedKFold）。

用法:
  python feature_ablation.py --benign-dir /path/to/unzip_benign --malicious-dir /path/to/unzip_malicious \\
      --output-dir ./feature_ablation_out --n-splits 5 --device cuda
"""

from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

import numpy as np
import pandas as pd
from sklearn.metrics import f1_score
from sklearn.model_selection import StratifiedKFold
from tabpfn import TabPFNClassifier

# 与 classify.py 同目录加载，避免包名冲突
_CLASSIFY_PATH = Path(__file__).resolve().parent / 'classify.py'
_spec = importlib.util.spec_from_file_location('malnpm_classify', _CLASSIFY_PATH)
if _spec is None or _spec.loader is None:
    raise RuntimeError(f'Cannot load classify.py from {_CLASSIFY_PATH}')
_m = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_m)
prepare_data = _m.prepare_data

LABELS = ['benign', 'malicious']

# 互斥分组（列名与 featureExtract index.ts 一致）；不存在的列会在运行时过滤
GROUP_LEGACY_FLAGS: List[str] = [
    'includeIP', 'useBase64Conversion', 'includeBase64String', 'includeByteString',
    'includeDomain', 'useBuffer', 'useEval', 'useProcess', 'useFileSystem',
    'useNetwork', 'useProcessEnv', 'containSuspicousString', 'useEncryptAndEncode',
    'useOperatingSystem', 'hasSyntaxError',
]

GROUP_SCRIPT_ANALYSIS: List[str] = [
    'hasMaliciousScript', 'hasInstallScript', 'packageJSONRiskScore',
    'potentialTyposquattingPacName',
]

GROUP_API_COUNTS: List[str] = [
    'count_child_process_spawn', 'count_child_process_exec', 'count_child_process_fork',
    'count_child_process_other',
    'count_fs_read', 'count_fs_write', 'count_fs_meta', 'count_fs_danger',
    'count_net_http_https', 'count_net_fetch', 'count_net_dns', 'count_net_socket',
    'count_buffer_from', 'count_base64_atob_btoa', 'count_crypto_hash',
    'count_dynamic_import', 'count_require_non_literal',
]

GROUP_OBFUSCATION: List[str] = [
    'includeSuspiciousObfuscate', 'obfuscation_score',
    'count_eval_like', 'count_string_encoding',
]

GROUP_URL_IP: List[str] = [
    'count_url_like_strings', 'count_ip_like_strings',
]


def _ext_columns(columns: List[str]) -> List[str]:
    return sorted(c for c in columns if c.startswith('.'))


def build_feature_groups(columns: List[str]) -> Dict[str, List[str]]:
    """仅包含当前 DataFrame 中存在的列；file_extensions 为所有 . 前缀列。"""
    s = set(columns)
    groups: Dict[str, List[str]] = {
        'legacy_flags': [c for c in GROUP_LEGACY_FLAGS if c in s],
        'script_analysis': [c for c in GROUP_SCRIPT_ANALYSIS if c in s],
        'api_behavior_counts': [c for c in GROUP_API_COUNTS if c in s],
        'obfuscation_related': [c for c in GROUP_OBFUSCATION if c in s],
        'url_ip_strings': [c for c in GROUP_URL_IP if c in s],
        'file_extensions_91': _ext_columns(list(columns)),
    }
    # 未划入任何组的列（用于检查遗漏）
    covered = set()
    for cols in groups.values():
        covered.update(cols)
    leftover = sorted(s - covered)
    if leftover:
        groups['uncategorized'] = leftover
    return groups


def spearman_correlation_matrix(
    X: pd.DataFrame,
    high_corr_threshold: float = 0.85,
) -> Tuple[pd.DataFrame, pd.DataFrame, Dict[str, Any]]:
    """
    返回 (完整 Spearman 矩阵, 高相关对 |r|>=threshold 的窄表, meta)。
    常数列剔除后再算，避免全 NaN。
    """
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


def oof_f1_scores(
    X: pd.DataFrame,
    y: pd.Series,
    n_splits: int,
    device: str,
    random_state: int,
) -> Dict[str, float]:
    """与 classify.cross_validate_classification 相同的 OOF 拼接，返回多种 F1。"""
    cv = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=random_state)
    y_true_all: List[str] = []
    y_pred_all: List[str] = []

    for train_idx, test_idx in cv.split(X.values, y.values):
        X_train, X_test = X.iloc[train_idx].values, X.iloc[test_idx].values
        y_train, y_test = y.iloc[train_idx].values, y.iloc[test_idx].values
        clf = TabPFNClassifier(device=device)
        clf.fit(X_train, y_train)
        y_pred = clf.predict(X_test)
        y_true_all.extend(y_test.tolist())
        y_pred_all.extend(y_pred.tolist())

    yt = np.array(y_true_all)
    yp = np.array(y_pred_all)

    out = {
        'f1_weighted': float(f1_score(yt, yp, average='weighted', labels=LABELS, zero_division=0)),
        'f1_macro': float(f1_score(yt, yp, average='macro', labels=LABELS, zero_division=0)),
        'f1_malicious': float(f1_score(yt, yp, average='binary', pos_label='malicious', zero_division=0)),
        'f1_benign': float(f1_score(yt, yp, average='binary', pos_label='benign', zero_division=0)),
    }
    return out


def run_ablation(
    X: pd.DataFrame,
    y: pd.Series,
    groups: Dict[str, List[str]],
    n_splits: int,
    device: str,
    random_state: int,
) -> Dict[str, Any]:
    baseline = oof_f1_scores(X, y, n_splits, device, random_state)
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
        missing = [c for c in cols if c not in X.columns]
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

        metrics = oof_f1_scores(X_drop, y, n_splits, device, random_state)
        row: Dict[str, Any] = {
            'group': name,
            'n_columns_removed': len(use_cols),
            'columns_removed': use_cols,
            'f1_weighted': metrics['f1_weighted'],
            'f1_macro': metrics['f1_macro'],
            'f1_malicious': metrics['f1_malicious'],
            'delta_f1_weighted': metrics['f1_weighted'] - baseline['f1_weighted'],
            'delta_f1_macro': metrics['f1_macro'] - baseline['f1_macro'],
            'delta_f1_malicious': metrics['f1_malicious'] - baseline['f1_malicious'],
        }
        if missing:
            row['columns_not_in_X'] = missing
        rows.append(row)

    return {
        'baseline': baseline,
        'ablation_groups': rows,
        'n_splits': n_splits,
        'random_state': random_state,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description='Spearman 相关矩阵 + 特征组 TabPFN OOF ablation (ΔF1)'
    )
    parser.add_argument('--benign-dir', type=str, required=True)
    parser.add_argument('--malicious-dir', type=str, required=True)
    parser.add_argument(
        '--output-dir',
        type=str,
        default='feature_ablation_out',
        help='输出目录（默认 feature_ablation_out）',
    )
    parser.add_argument('--n-splits', type=int, default=10)
    parser.add_argument('--device', type=str, default='cuda', choices=['cpu', 'cuda'])
    parser.add_argument('--random-state', type=int, default=42)
    parser.add_argument(
        '--corr-threshold',
        type=float,
        default=0.85,
        help='高相关对输出阈值 |Spearman|（默认 0.85）',
    )
    parser.add_argument(
        '--skip-ablation',
        action='store_true',
        help='只算相关矩阵，不跑 TabPFN ablation',
    )
    parser.add_argument(
        '--skip-corr',
        action='store_true',
        help='只跑 ablation，不算相关矩阵',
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
        thr = args.corr_threshold
        corr, high, meta = spearman_correlation_matrix(X, high_corr_threshold=thr)

        corr_path = out_dir / 'spearman_correlation.csv'
        if not corr.empty:
            corr.to_csv(corr_path)
            print(f'[OK] Spearman 矩阵: {corr_path} ({corr.shape[0]}×{corr.shape[1]})')
        else:
            print('[WARN] 无有效列用于相关矩阵')

        high_path = out_dir / 'high_correlation_pairs.csv'
        if not high.empty:
            high.to_csv(high_path, index=False)
            print(f'[OK] 高相关对 (|r|≥{thr}): {high_path} ({len(high)} 对)')
        else:
            pd.DataFrame(columns=['feature_a', 'feature_b', 'spearman_r']).to_csv(high_path, index=False)
            print(f'[OK] 无 |r|≥{thr} 的对，已写空表: {high_path}')

        with open(out_dir / 'correlation_meta.json', 'w') as f:
            json.dump(meta, f, indent=2)
        report['correlation'] = {'meta': meta, 'high_pair_count': int(len(high))}

    if not args.skip_ablation:
        print('=' * 60)
        print(f'Running TabPFN OOF ablation ({args.n_splits}-fold, device={args.device}) ...')
        ab = run_ablation(X, y, groups, args.n_splits, args.device, args.random_state)
        report['ablation'] = ab

        ab_path = out_dir / 'ablation_results.json'
        with open(ab_path, 'w') as f:
            json.dump(report, f, indent=2)
        print(f'[OK] Ablation 结果: {ab_path}')

        b = ab['baseline']
        print()
        print('Baseline (全部特征) OOF:')
        print(f"  F1 weighted: {b['f1_weighted']:.6f}")
        print(f"  F1 macro:    {b['f1_macro']:.6f}")
        print(f"  F1 malicious:{b['f1_malicious']:.6f}")
        print()
        print('Leave-group-out ΔF1 (相对 baseline，负值表示去掉该组后变差):')
        for row in ab['ablation_groups']:
            if row.get('skipped'):
                print(f"  {row['group']}: SKIPPED — {row.get('reason', '')}")
                continue
            dw = row['delta_f1_weighted']
            dm = row['delta_f1_malicious']
            print(
                f"  {row['group']}: removed {row['n_columns_removed']} cols | "
                f'ΔF1_w={dw:+.6f}  ΔF1_mal={dm:+.6f}'
            )
        print()
        print('解读: ΔF1 接近 0 或为正 → 该组对当前验证集边际贡献有限或可删；'
              '明显为负 → 去掉会伤性能，不宜删。')
    else:
        with open(out_dir / 'ablation_results.json', 'w') as f:
            json.dump(report, f, indent=2)

    print(f'完成。输出目录: {out_dir.resolve()}')


if __name__ == '__main__':
    main()
