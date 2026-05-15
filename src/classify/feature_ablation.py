#!/usr/bin/env python3
"""
特征冗余分析 + 论文用特征消融实验。

支持两类 TabPFN OOF 消融（与 classify.py 相同 TabPFN + StratifiedKFold）：
  1. forward: 从基础 AST/API 特征出发，逐步加入 Script / Obfuscation / Package 特征。
  2. leave-group-out: 以 full 特征为基线，每次移除一个特征组观察 ΔF1。

目录与 malnpmCoTresist 检测器一致：特征 CSV 位于项目根下 ``src/conf/settings.json`` 的
``path.features``（默认 ``data/features/<数据集名>/``）。

推荐（与 ``python cli.py classify --benign-dataset ...`` 同名）::

  cd malnpmCoTresist/src/classify
  python3 feature_ablation.py --benign-dataset unzip_benign --malicious-dataset unzip_malicious

或直接给出绝对路径（等价于上式）::

  python3 feature_ablation.py \\
    --benign-dir  <项目根>/data/features/unzip_benign \\
    --malicious-dir <项目根>/data/features/unzip_malicious

默认 ``--output-dir`` 为项目根下的 ``feature_ablation_out``（与运行 ``--help`` 中显示的路径一致）。
"""

from __future__ import annotations

import argparse
import gc
import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Tuple, Union

import numpy as np
import pandas as pd
from sklearn.metrics import f1_score
from sklearn.model_selection import StratifiedKFold

LABELS = ['benign', 'malicious']


def parse_tabpfn_device(s: str) -> str:
    """与 classify.parse_tabpfn_device 一致：cpu、cuda、cuda:N。"""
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


# 论文用互斥分组；不存在的列会在运行时过滤。
# base = legacy_static_flags + api_behavior_counts
# script_analysis = LLM package.json analysis features
# obfuscation_patterns = 11 维混淆模式及兼容旧字段
# package_structure = 文件扩展名分布 + 语法错误
GROUP_LEGACY_FLAGS: List[str] = [
    'includeIP', 'useBase64Conversion', 'includeBase64String', 'includeByteString',
    'includeDomain', 'useBuffer', 'useEval', 'useProcess', 'useFileSystem',
    'useNetwork', 'useProcessEnv', 'containSuspicousString', 'useEncryptAndEncode',
    'useOperatingSystem',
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
    'count_string_encoding', 'count_eval_like',
    'count_dynamic_import', 'count_require_non_literal',
    'count_url_like_strings', 'count_ip_like_strings',
]

GROUP_OBFUSCATION: List[str] = [
    'includeSuspiciousObfuscate', 'obfuscation_score',
    'obfStringArray', 'obfPacker', 'obfArrayJoin', 'obfCommentChar',
    'obfBase64Tamper', 'obfDynamicMethod', 'obfBase64Exec',
    'obfHexModule', 'obfHexExec', 'obfHexBuffer', 'obfJsShell',
]


def _ext_columns(columns: List[str]) -> List[str]:
    return sorted(c for c in columns if c.startswith('.'))


def _existing(columns: Iterable[str], available: set[str]) -> List[str]:
    return [c for c in columns if c in available]


def load_features_from_directory(features_dir: str, label: str) -> Tuple[pd.DataFrame, List[str]]:
    """Load per-package feature CSV files in feature,value format."""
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

    features_df = pd.DataFrame(rows).fillna(0.0)
    features_df = features_df.reindex(sorted(features_df.columns), axis=1)
    features_df['label'] = label
    print(f'Loaded {len(features_df)} samples with {len(features_df.columns) - 1} features')
    return features_df, names


def _normalize_malicious_dirs(malicious_dirs: Union[str, List[str]]) -> List[str]:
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
    malicious_dirs: Union[str, List[str]],
) -> Tuple[pd.DataFrame, pd.Series, List[str]]:
    """Prepare labeled feature matrix from benign and one or more malicious dirs."""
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
    """仅包含当前 DataFrame 中存在的列；file_extensions 为所有 . 前缀列。"""
    s = set(columns)
    groups: Dict[str, List[str]] = {
        'legacy_static_flags': _existing(GROUP_LEGACY_FLAGS, s),
        'api_behavior_counts': _existing(GROUP_API_COUNTS, s),
        'script_analysis': _existing(GROUP_SCRIPT_ANALYSIS, s),
        'obfuscation_patterns': _existing(GROUP_OBFUSCATION, s),
        'package_structure': _existing(['hasSyntaxError'], s) + _ext_columns(list(columns)),
    }
    # 未划入任何组的列（用于检查遗漏）
    covered = set()
    for cols in groups.values():
        covered.update(cols)
    leftover = sorted(s - covered)
    if leftover:
        groups['uncategorized'] = leftover
    return groups


def unique_columns(groups: Iterable[List[str]]) -> List[str]:
    seen = set()
    out: List[str] = []
    for cols in groups:
        for col in cols:
            if col not in seen:
                seen.add(col)
                out.append(col)
    return out


def build_forward_feature_sets(
    all_columns: List[str],
    groups: Dict[str, List[str]],
    include_uncategorized_in_full: bool = True,
) -> Dict[str, List[str]]:
    """构造论文用正向消融特征集合。"""
    base = unique_columns([
        groups.get('legacy_static_flags', []),
        groups.get('api_behavior_counts', []),
    ])
    script = groups.get('script_analysis', [])
    obf = groups.get('obfuscation_patterns', [])
    pkg = groups.get('package_structure', [])

    sets: Dict[str, List[str]] = {
        'base_static_api': base,
        'base_plus_script': unique_columns([base, script]),
        'base_plus_obfuscation': unique_columns([base, obf]),
        'base_plus_package': unique_columns([base, pkg]),
        'base_plus_script_obfuscation': unique_columns([base, script, obf]),
        'base_plus_script_package': unique_columns([base, script, pkg]),
        'base_plus_obfuscation_package': unique_columns([base, obf, pkg]),
    }
    if include_uncategorized_in_full:
        sets['full'] = list(all_columns)
    else:
        sets['full'] = unique_columns([base, script, obf, pkg])
    return {name: cols for name, cols in sets.items() if cols}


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


def cleanup_gpu(device: str) -> None:
    """Best-effort cleanup between repeated TabPFN fits."""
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


def oof_f1_scores(
    X: pd.DataFrame,
    y: pd.Series,
    n_splits: int,
    device: str,
    random_state: int,
    cleanup_each_fold: bool = True,
) -> Dict[str, float]:
    """与 classify.cross_validate_classification 相同的 OOF 拼接，返回多种 F1。"""
    try:
        from tabpfn import TabPFNClassifier
    except ModuleNotFoundError as exc:
        raise ModuleNotFoundError(
            'TabPFN is required for ablation. Install project classification dependencies '
            'or run with --skip-ablation to compute correlations only.'
        ) from exc

    cv = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=random_state)
    y_true_all: List[str] = []
    y_pred_all: List[str] = []
    X_values = X.to_numpy(dtype=np.float32, copy=True)
    y_values = y.to_numpy(copy=True)

    for fold_idx, (train_idx, test_idx) in enumerate(cv.split(X_values, y_values), start=1):
        X_train, X_test = X_values[train_idx], X_values[test_idx]
        y_train, y_test = y_values[train_idx], y_values[test_idx]
        clf = TabPFNClassifier(device=device)
        try:
            clf.fit(X_train, y_train)
            y_pred = clf.predict(X_test)
            y_true_all.extend(y_test.tolist())
            y_pred_all.extend(y_pred.tolist())
            print(f'    Fold {fold_idx}/{n_splits}: {len(y_test)} test samples')
        finally:
            # TabPFN keeps sizeable GPU tensors; ablation runs many fits back-to-back.
            # Explicitly drop references and release CUDA cache after every fold.
            clf = None
            X_train = X_test = y_train = y_test = None
            if 'y_pred' in locals():
                y_pred = None
            if cleanup_each_fold:
                cleanup_gpu(device)

    yt = np.array(y_true_all)
    yp = np.array(y_pred_all)

    out = {
        'f1_weighted': float(f1_score(yt, yp, average='weighted', labels=LABELS, zero_division=0)),
        'f1_macro': float(f1_score(yt, yp, average='macro', labels=LABELS, zero_division=0)),
        'f1_malicious': float(f1_score(yt, yp, average='binary', pos_label='malicious', zero_division=0)),
        'f1_benign': float(f1_score(yt, yp, average='binary', pos_label='benign', zero_division=0)),
    }
    return out


def run_forward_ablation(
    X: pd.DataFrame,
    y: pd.Series,
    feature_sets: Dict[str, List[str]],
    n_splits: int,
    device: str,
    random_state: int,
    cleanup_each_fold: bool,
) -> Dict[str, Any]:
    rows: List[Dict[str, Any]] = []
    baseline_metrics: Dict[str, float] | None = None

    for name, cols in feature_sets.items():
        use_cols = [c for c in cols if c in X.columns]
        if not use_cols:
            rows.append({
                'feature_set': name,
                'skipped': True,
                'reason': 'no columns in dataset',
            })
            continue

        print(f'  Feature set: {name} ({len(use_cols)} columns)')
        metrics = oof_f1_scores(
            X[use_cols], y, n_splits, device, random_state, cleanup_each_fold
        )
        cleanup_gpu(device)
        if name == 'base_static_api':
            baseline_metrics = metrics

        row: Dict[str, Any] = {
            'feature_set': name,
            'n_columns': len(use_cols),
            'columns': use_cols,
            **metrics,
        }
        rows.append(row)

    if baseline_metrics is None:
        baseline_metrics = {}

    full_metrics = next((r for r in rows if r.get('feature_set') == 'full' and not r.get('skipped')), None)
    for row in rows:
        if row.get('skipped'):
            continue
        if baseline_metrics:
            row['delta_vs_base_f1_weighted'] = row['f1_weighted'] - baseline_metrics['f1_weighted']
            row['delta_vs_base_f1_macro'] = row['f1_macro'] - baseline_metrics['f1_macro']
            row['delta_vs_base_f1_malicious'] = row['f1_malicious'] - baseline_metrics['f1_malicious']
        if full_metrics:
            row['delta_vs_full_f1_weighted'] = row['f1_weighted'] - full_metrics['f1_weighted']
            row['delta_vs_full_f1_macro'] = row['f1_macro'] - full_metrics['f1_macro']
            row['delta_vs_full_f1_malicious'] = row['f1_malicious'] - full_metrics['f1_malicious']

    return {
        'feature_sets': rows,
        'base_feature_set': 'base_static_api',
        'full_feature_set': 'full',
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
    cleanup_each_fold: bool,
) -> Dict[str, Any]:
    print(f'  Full baseline ({X.shape[1]} columns)')
    baseline = oof_f1_scores(X, y, n_splits, device, random_state, cleanup_each_fold)
    cleanup_gpu(device)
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

        print(f'  Drop group: {name} (remove {len(use_cols)} columns, keep {X_drop.shape[1]})')
        metrics = oof_f1_scores(
            X_drop, y, n_splits, device, random_state, cleanup_each_fold
        )
        cleanup_gpu(device)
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


def _detector_project_root() -> Path:
    """malnpmCoTresist 项目根目录（与 src 同级）；本文件位于 src/classify/。"""
    return Path(__file__).resolve().parents[2]


def _load_detector_settings_paths() -> Dict[str, Path]:
    """与 cli.load_settings 一致：读取 src/conf/settings.json，path.* 相对项目根。"""
    root = _detector_project_root()
    settings_path = root / 'src' / 'conf' / 'settings.json'
    with open(settings_path, 'r', encoding='utf-8') as f:
        cfg = json.load(f)
    out: Dict[str, Path] = {}
    for key, val in cfg.get('path', {}).items():
        if not val or not isinstance(val, str):
            continue
        p = Path(val)
        out[key] = p.resolve() if p.is_absolute() else (root / p).resolve()
    return out


def _feature_dataset_names(features_base: Path) -> List[str]:
    if not features_base.is_dir():
        return []
    return sorted(x.name for x in features_base.iterdir() if x.is_dir())


def rows_to_csv(rows: List[Dict[str, Any]], path: Path, drop_columns_field: bool = True) -> None:
    table_rows: List[Dict[str, Any]] = []
    for row in rows:
        r = dict(row)
        if drop_columns_field:
            r.pop('columns', None)
            r.pop('columns_removed', None)
        table_rows.append(r)
    pd.DataFrame(table_rows).to_csv(path, index=False)


def main() -> None:
    root = _detector_project_root()
    try:
        settings_paths = _load_detector_settings_paths()
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        settings_paths = {}
    features_base = settings_paths.get('features', root / 'data' / 'features')
    feature_choices = _feature_dataset_names(features_base)

    parser = argparse.ArgumentParser(
        description='Spearman 相关矩阵 + TabPFN OOF feature ablation',
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        '--benign-dataset',
        type=str,
        default=None,
        choices=feature_choices if feature_choices else None,
        help='benign 特征集目录名（位于 settings path.features，与 cli.py classify 一致）',
    )
    parser.add_argument(
        '--benign-dir',
        type=str,
        default=None,
        help='benign 特征 CSV 目录绝对路径（与 --benign-dataset 二选一）',
    )
    parser.add_argument(
        '--malicious-dataset',
        type=str,
        nargs='+',
        default=None,
        choices=feature_choices if feature_choices else None,
        metavar='NAME',
        help='一个或多个 malicious 特征集目录名（位于 settings path.features）',
    )
    parser.add_argument(
        '--malicious-dir',
        type=str,
        nargs='+',
        default=None,
        metavar='PATH',
        help='一个或多个 malicious 特征 CSV 目录绝对路径（与 --malicious-dataset 二选一）',
    )
    default_out = root / 'feature_ablation_out'
    parser.add_argument(
        '--output-dir',
        type=str,
        default=str(default_out),
        help=f'输出目录（默认: {default_out}）',
    )
    parser.add_argument('--n-splits', type=int, default=10)
    parser.add_argument(
        '--device',
        type=parse_tabpfn_device,
        default='cuda',
        help='cpu | cuda | cuda:N（GPU0 占满时可用 cuda:1）',
    )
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
    parser.add_argument(
        '--ablation-mode',
        choices=['all', 'forward', 'leave-group-out'],
        default='all',
        help='消融模式：forward / leave-group-out / all（默认 all）',
    )
    parser.add_argument(
        '--strict-full-groups',
        action='store_true',
        help='full 只包含已定义特征组，默认 full 包含所有列（含 uncategorized）',
    )
    parser.add_argument(
        '--only-feature-set',
        action='append',
        default=None,
        help='只运行指定 forward feature set，可重复传入。示例: --only-feature-set full',
    )
    parser.add_argument(
        '--only-group',
        action='append',
        default=None,
        help='只运行指定 leave-group-out group，可重复传入。示例: --only-group script_analysis',
    )
    parser.add_argument(
        '--no-cleanup-each-fold',
        action='store_true',
        help='默认每折释放 CUDA cache；该开关仅用于调试以禁用清理',
    )
    args = parser.parse_args()

    if (args.benign_dataset is None) == (args.benign_dir is None):
        parser.error('请指定其一：--benign-dataset 或 --benign-dir')
    if (args.malicious_dataset is None) == (args.malicious_dir is None):
        parser.error('请指定其一：--malicious-dataset 或 --malicious-dir')

    if args.benign_dataset:
        benign_dir = str(features_base / args.benign_dataset)
    else:
        benign_dir = args.benign_dir

    if args.malicious_dataset:
        malicious_dirs = [str(features_base / d) for d in args.malicious_dataset]
    else:
        malicious_dirs = list(args.malicious_dir)

    if not Path(benign_dir).is_dir():
        parser.error(f'找不到 benign 目录: {benign_dir}')
    for md in malicious_dirs:
        if not Path(md).is_dir():
            parser.error(f'找不到 malicious 目录: {md}')

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    mal_for_prepare = malicious_dirs if len(malicious_dirs) > 1 else malicious_dirs[0]
    X, y, _names = prepare_data(benign_dir, mal_for_prepare)
    groups = build_feature_groups(list(X.columns))
    feature_sets = build_forward_feature_sets(
        list(X.columns),
        groups,
        include_uncategorized_in_full=not args.strict_full_groups,
    )
    if args.only_feature_set:
        wanted = set(args.only_feature_set)
        missing = sorted(wanted - set(feature_sets))
        if missing:
            parser.error(f'未知 feature set: {missing}; 可选: {sorted(feature_sets)}')
        feature_sets = {k: v for k, v in feature_sets.items() if k in wanted}

    if args.only_group:
        wanted_groups = set(args.only_group)
        missing_groups = sorted(wanted_groups - set(groups))
        if missing_groups:
            parser.error(f'未知 group: {missing_groups}; 可选: {sorted(groups)}')
        groups = {k: v for k, v in groups.items() if k in wanted_groups}

    report: Dict[str, Any] = {
        'n_samples': len(X),
        'n_features': X.shape[1],
        'feature_groups_definition': dict(groups),
        'forward_feature_sets_definition': dict(feature_sets),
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

        if args.ablation_mode in ('all', 'forward'):
            print('Running forward feature-set ablation ...')
            forward = run_forward_ablation(
                X, y, feature_sets, args.n_splits, args.device, args.random_state,
                cleanup_each_fold=not args.no_cleanup_each_fold,
            )
            report['forward_ablation'] = forward
            forward_csv = out_dir / 'forward_ablation.csv'
            rows_to_csv(forward['feature_sets'], forward_csv)
            print(f'[OK] Forward ablation CSV: {forward_csv}')

        if args.ablation_mode in ('all', 'leave-group-out'):
            print('Running leave-group-out ablation ...')
            leave_out = run_leave_group_out_ablation(
                X, y, groups, args.n_splits, args.device, args.random_state,
                cleanup_each_fold=not args.no_cleanup_each_fold,
            )
            report['leave_group_out_ablation'] = leave_out
            leave_csv = out_dir / 'leave_group_out.csv'
            rows_to_csv(leave_out['ablation_groups'], leave_csv)
            print(f'[OK] Leave-group-out CSV: {leave_csv}')

        ab_path = out_dir / 'ablation_results.json'
        with open(ab_path, 'w') as f:
            json.dump(report, f, indent=2)
        print(f'[OK] Ablation 结果: {ab_path}')

        if 'forward_ablation' in report:
            print()
            print('Forward ablation (相对 base_static_api，正值表示加入后提升):')
            for row in report['forward_ablation']['feature_sets']:
                if row.get('skipped'):
                    print(f"  {row['feature_set']}: SKIPPED — {row.get('reason', '')}")
                    continue
                print(
                    f"  {row['feature_set']}: {row['n_columns']} cols | "
                    f"F1_w={row['f1_weighted']:.6f} "
                    f"Δbase={row.get('delta_vs_base_f1_weighted', 0.0):+.6f}"
                )

        if 'leave_group_out_ablation' in report:
            b = report['leave_group_out_ablation']['baseline']
            print()
            print('Full baseline OOF:')
            print(f"  F1 weighted: {b['f1_weighted']:.6f}")
            print(f"  F1 macro:    {b['f1_macro']:.6f}")
            print(f"  F1 malicious:{b['f1_malicious']:.6f}")
            print()
            print('Leave-group-out ΔF1 (相对 full，负值表示去掉该组后变差):')
            for row in report['leave_group_out_ablation']['ablation_groups']:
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
        print('解读: forward 中 Δbase 为正表示加入该组后提升；'
              'leave-group-out 中 ΔF1 明显为负表示去掉该组会伤性能。')
    else:
        with open(out_dir / 'ablation_results.json', 'w') as f:
            json.dump(report, f, indent=2)

    print(f'完成。输出目录: {out_dir.resolve()}')


if __name__ == '__main__':
    main()
