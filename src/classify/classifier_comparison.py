#!/usr/bin/env python3
"""
TabPFN vs Random Forest / XGBoost 对比实验。

与 classify.py 使用相同的数据加载与 StratifiedKFold OOF 评估流程，
用于说明检测性能主要来自融合特征而非仅更换为 TabPFN。

用法（与 feature_ablation / cli classify 同名数据集）::

  cd malnpmCoTresist/src/classify
  conda activate test
  python classifier_comparison.py \\
    --benign-dataset unzip_benign --malicious-dataset unzip_malicious

结果写入 src/classify/results/classifier_comparison<N>.json 与
classifier_comparison_summary<N>.csv
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

import numpy as np
import pandas as pd
from sklearn.base import BaseEstimator, ClassifierMixin
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
)
from sklearn.model_selection import StratifiedKFold
from sklearn.preprocessing import LabelEncoder

# 与 classify.py 同目录
_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

from classify import DEFAULT_RESULTS_DIR, prepare_data  # noqa: E402


def parse_tabpfn_device(s: str) -> str:
    t = str(s).strip()
    if t in ('cpu', 'cuda') or re.fullmatch(r'cuda:\d+', t):
        return t
    raise argparse.ArgumentTypeError(
        f"invalid device {s!r}: use 'cpu', 'cuda', or 'cuda:N'"
    )

# 树基线：RF + XGB（CPU）；TabPFN 放最后（GPU）
ALL_CLASSIFIERS = ('random_forest', 'xgboost', 'tabpfn')


class _StringLabelWrapper(BaseEstimator, ClassifierMixin):
    """将 0/1 训练的基学习器包装为 benign/malicious 字符串标签接口。"""

    def __init__(self, estimator: BaseEstimator):
        self.estimator = estimator
        self.le_ = LabelEncoder()

    def fit(self, X: np.ndarray, y: np.ndarray) -> '_StringLabelWrapper':
        self.le_.fit(y)
        self.estimator.fit(X, self.le_.transform(y))
        self.classes_ = self.le_.classes_
        return self

    def predict(self, X: np.ndarray) -> np.ndarray:
        return self.le_.inverse_transform(self.estimator.predict(X))

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        return self.estimator.predict_proba(X)


def _detector_project_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _load_detector_settings_paths() -> Dict[str, Path]:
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


def next_comparison_run_id(results_dir: Path) -> int:
    results_dir.mkdir(parents=True, exist_ok=True)
    max_n = 0
    pat = re.compile(r'^classifier_comparison(\d+)\.json$')
    for path in results_dir.iterdir():
        if path.is_file():
            m = pat.match(path.name)
            if m:
                max_n = max(max_n, int(m.group(1)))
    return max_n + 1


def _malicious_proba(estimator: Any, X_test: np.ndarray, classes: np.ndarray) -> np.ndarray:
    """返回每个样本属于 malicious 类的概率。"""
    if not hasattr(estimator, 'predict_proba'):
        return np.full(len(X_test), 0.5)
    proba = estimator.predict_proba(X_test)
    if proba.shape[1] < 2:
        return proba[:, 0]
    try:
        idx = list(classes).index('malicious')
    except ValueError:
        idx = 1
    return proba[:, idx]


def cross_validate_classifier(
    name: str,
    X: pd.DataFrame,
    y: pd.Series,
    package_names: List[str],
    estimator_factory: Callable[[], Any],
    n_splits: int,
    random_state: int,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """与 classify.cross_validate_classification 相同的 OOF 流程。"""
    print('=' * 60, flush=True)
    print(f'Classifier: {name}', flush=True)
    print(f'Starting {n_splits}-fold stratified cross-validation...', flush=True)
    print(f'Dataset size: {len(X)} samples, {X.shape[1]} features', flush=True)

    cv = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=random_state)
    X_arr = X.values
    y_arr = y.values

    all_y_true: List[str] = []
    all_y_pred: List[str] = []
    all_test_indices: List[int] = []
    all_y_proba: List[float] = []
    fold_f1_weighted: List[float] = []
    fold_acc_scores: List[float] = []

    for fold_idx, (train_idx, test_idx) in enumerate(cv.split(X_arr, y_arr), 1):
        X_train, X_test = X_arr[train_idx], X_arr[test_idx]
        y_train, y_test = y_arr[train_idx], y_arr[test_idx]

        fold_est = estimator_factory()
        fold_est.fit(X_train, y_train)
        y_pred = fold_est.predict(X_test)
        mal_proba = _malicious_proba(fold_est, X_test, getattr(fold_est, 'classes_', np.array(['benign', 'malicious'])))

        all_y_true.extend(y_test.tolist())
        all_y_pred.extend(y_pred.tolist())
        all_test_indices.extend(test_idx.tolist())
        all_y_proba.extend(mal_proba.tolist())

        fold_acc = float(accuracy_score(y_test, y_pred))
        fold_acc_scores.append(fold_acc)
        fold_f1_weighted.append(
            float(f1_score(y_test, y_pred, average='weighted', labels=['benign', 'malicious'], zero_division=0))
        )
        print(
            f'  Fold {fold_idx}: acc={fold_acc:.4f}  '
            f'f1_w={fold_f1_weighted[-1]:.4f}  n_test={len(y_test)}',
            flush=True,
        )

    cv_scores = np.array(fold_acc_scores)

    accuracy = accuracy_score(all_y_true, all_y_pred)
    report = classification_report(
        all_y_true, all_y_pred, output_dict=True, target_names=['benign', 'malicious']
    )
    cm = confusion_matrix(all_y_true, all_y_pred, labels=['benign', 'malicious'])

    misclassified_samples: List[Dict[str, Any]] = []
    for idx, (true_label, pred_label, proba) in enumerate(zip(all_y_true, all_y_pred, all_y_proba)):
        if true_label != pred_label:
            sample_idx = all_test_indices[idx]
            misclassified_samples.append({
                'package_name': package_names[sample_idx],
                'true_label': str(true_label),
                'predicted_label': str(pred_label),
                'p_malicious': float(proba),
                'error_type': (
                    'false_positive' if true_label == 'benign' and pred_label == 'malicious'
                    else 'false_negative' if true_label == 'malicious' and pred_label == 'benign'
                    else 'unknown'
                ),
            })

    f1_w = float(report['weighted avg']['f1-score'])
    f1_macro = float(report['macro avg']['f1-score'])
    f1_mal = float(report['malicious']['f1-score'])

    results: Dict[str, Any] = {
        'classifier': name,
        'cv_accuracy_mean': float(cv_scores.mean()) if len(cv_scores) else 0.0,
        'cv_accuracy_std': float(cv_scores.std()) if len(cv_scores) else 0.0,
        'cv_accuracy_scores': cv_scores.tolist(),
        'cv_f1_weighted_mean': float(np.mean(fold_f1_weighted)),
        'cv_f1_weighted_std': float(np.std(fold_f1_weighted)),
        'cv_f1_weighted_scores': fold_f1_weighted,
        'overall_accuracy': float(accuracy),
        'f1_weighted': f1_w,
        'f1_macro': f1_macro,
        'f1_malicious': f1_mal,
        'classification_report': report,
        'confusion_matrix': cm.tolist(),
        'n_splits': n_splits,
        'n_samples': len(X),
        'n_features': int(X.shape[1]),
        'n_misclassified': len(misclassified_samples),
        'random_state': random_state,
    }
    return results, misclassified_samples


def make_tabpfn_factory(device: str) -> Callable[[], Any]:
    from tabpfn import TabPFNClassifier

    def factory() -> TabPFNClassifier:
        return TabPFNClassifier(device=device)

    return factory


def make_random_forest_factory(random_state: int) -> Callable[[], RandomForestClassifier]:
    def factory() -> RandomForestClassifier:
        return RandomForestClassifier(
            n_estimators=200,
            max_depth=None,
            min_samples_split=2,
            class_weight='balanced_subsample',
            n_jobs=-1,
            random_state=random_state,
        )

    return factory


def make_xgboost_factory(random_state: int) -> Callable[[], Any]:
    import xgboost as xgb

    def factory() -> _StringLabelWrapper:
        base = xgb.XGBClassifier(
            n_estimators=200,
            max_depth=8,
            learning_rate=0.05,
            subsample=0.9,
            colsample_bytree=0.9,
            objective='binary:logistic',
            eval_metric='logloss',
            tree_method='hist',
            n_jobs=-1,
            random_state=random_state,
            verbosity=0,
        )
        return _StringLabelWrapper(base)

    return factory


def build_comparison_summary(
    per_classifier: Dict[str, Dict[str, Any]],
) -> Dict[str, Any]:
    rows = []
    for name, res in per_classifier.items():
        rows.append({
            'classifier': name,
            'overall_accuracy': res['overall_accuracy'],
            'f1_weighted': res['f1_weighted'],
            'f1_macro': res['f1_macro'],
            'f1_malicious': res['f1_malicious'],
            'cv_accuracy_mean': res['cv_accuracy_mean'],
            'n_misclassified': res['n_misclassified'],
        })
    rows.sort(key=lambda r: r['f1_weighted'], reverse=True)

    tree_names = [r['classifier'] for r in rows if r['classifier'] != 'tabpfn']
    tree_best = max(
        (r for r in rows if r['classifier'] in tree_names),
        key=lambda r: r['f1_weighted'],
        default=None,
    )
    tabpfn_row = next((r for r in rows if r['classifier'] == 'tabpfn'), None)

    interpretation: Dict[str, Any] = {}
    if tabpfn_row and tree_best:
        gap = tabpfn_row['f1_weighted'] - tree_best['f1_weighted']
        interpretation = {
            'best_tree_classifier': tree_best['classifier'],
            'best_tree_f1_weighted': tree_best['f1_weighted'],
            'tabpfn_f1_weighted': tabpfn_row['f1_weighted'],
            'tabpfn_minus_best_tree_f1_weighted': gap,
            'note': (
                '若各树模型在相同融合特征上已接近 TabPFN，则提升主要来自特征而非分类器选择；'
                '若树模型明显低于 TabPFN，则 TabPFN 亦带来额外收益。'
            ),
        }

    return {'ranking_by_f1_weighted': rows, 'interpretation': interpretation}


def print_summary_table(summary: Dict[str, Any]) -> None:
    print('=' * 60)
    print('CLASSIFIER COMPARISON (OOF, same features & CV splits)')
    print('=' * 60)
    for row in summary['ranking_by_f1_weighted']:
        print(
            f"  {row['classifier']:16s}  "
            f"acc={row['overall_accuracy']:.4f}  "
            f"F1_w={row['f1_weighted']:.4f}  "
            f"F1_macro={row['f1_macro']:.4f}  "
            f"F1_mal={row['f1_malicious']:.4f}  "
            f"misclassified={row['n_misclassified']}"
        )
    interp = summary.get('interpretation') or {}
    if interp:
        print()
        print('Interpretation:')
        print(f"  Best tree model: {interp.get('best_tree_classifier')} "
              f"(F1_w={interp.get('best_tree_f1_weighted', 0):.4f})")
        print(f"  TabPFN F1_w:     {interp.get('tabpfn_f1_weighted', 0):.4f}")
        print(f"  TabPFN − best tree (F1_w): {interp.get('tabpfn_minus_best_tree_f1_weighted', 0):+.4f}")
        print(f"  {interp.get('note', '')}")
    print('=' * 60)


def main() -> None:
    root = _detector_project_root()
    try:
        settings_paths = _load_detector_settings_paths()
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        settings_paths = {}
    features_base = settings_paths.get('features', root / 'data' / 'features')
    feature_choices = _feature_dataset_names(features_base)

    parser = argparse.ArgumentParser(
        description='Compare TabPFN vs Random Forest / XGBoost on fused npm features',
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument('--benign-dataset', type=str, default=None, choices=feature_choices or None)
    parser.add_argument('--benign-dir', type=str, default=None)
    parser.add_argument('--malicious-dataset', type=str, nargs='+', default=None, choices=feature_choices or None)
    parser.add_argument('--malicious-dir', type=str, nargs='+', default=None)
    parser.add_argument('--n-splits', type=int, default=10)
    parser.add_argument('--random-state', type=int, default=42)
    parser.add_argument(
        '--device',
        type=parse_tabpfn_device,
        default='cuda',
        help='TabPFN only: cpu | cuda | cuda:N',
    )
    parser.add_argument(
        '--classifiers',
        type=str,
        default=','.join(ALL_CLASSIFIERS),
        help=f'Comma-separated subset of: {",".join(ALL_CLASSIFIERS)}',
    )
    parser.add_argument(
        '--results-dir',
        type=str,
        default=str(DEFAULT_RESULTS_DIR),
        help=f'Output directory (default: {DEFAULT_RESULTS_DIR})',
    )
    parser.add_argument('--run-id', type=int, default=None)
    args = parser.parse_args()

    if (args.benign_dataset is None) == (args.benign_dir is None):
        parser.error('请指定其一：--benign-dataset 或 --benign-dir')
    if (args.malicious_dataset is None) == (args.malicious_dir is None):
        parser.error('请指定其一：--malicious-dataset 或 --malicious-dir')

    benign_dir = str(features_base / args.benign_dataset) if args.benign_dataset else args.benign_dir
    if args.malicious_dataset:
        malicious_dirs = [str(features_base / d) for d in args.malicious_dataset]
    else:
        malicious_dirs = list(args.malicious_dir)

    for d in [benign_dir, *malicious_dirs]:
        if not Path(d).is_dir():
            parser.error(f'目录不存在: {d}')

    selected = [c.strip().lower() for c in args.classifiers.split(',') if c.strip()]
    unknown = set(selected) - set(ALL_CLASSIFIERS)
    if unknown:
        parser.error(f'未知分类器: {unknown}；可选 {ALL_CLASSIFIERS}')

    results_dir = Path(args.results_dir).resolve()
    run_id = args.run_id if args.run_id is not None else next_comparison_run_id(results_dir)

    mal_for_prepare = malicious_dirs if len(malicious_dirs) > 1 else malicious_dirs[0]
    X, y, package_names = prepare_data(benign_dir, mal_for_prepare)

    per_classifier: Dict[str, Dict[str, Any]] = {}
    misclassified_by_classifier: Dict[str, List[Dict[str, Any]]] = {}

    factories: Dict[str, Callable[[], Any]] = {
        'tabpfn': make_tabpfn_factory(args.device),
        'random_forest': make_random_forest_factory(args.random_state),
        'xgboost': make_xgboost_factory(args.random_state),
    }

    for clf_name in selected:
        try:
            res, misc = cross_validate_classifier(
                clf_name,
                X,
                y,
                package_names,
                factories[clf_name],
                args.n_splits,
                args.random_state,
            )
        except Exception as exc:
            print(f'[ERROR] {clf_name} failed: {exc}')
            import traceback
            traceback.print_exc()
            res = {'classifier': clf_name, 'error': str(exc)}
            misc = []
        per_classifier[clf_name] = res
        misclassified_by_classifier[clf_name] = misc

    summary = build_comparison_summary(
        {k: v for k, v in per_classifier.items() if 'error' not in v}
    )
    print_summary_table(summary)

    payload: Dict[str, Any] = {
        'run_id': run_id,
        'results_dir': str(results_dir),
        'benign_dir': str(Path(benign_dir).resolve()),
        'malicious_dirs': [str(Path(p).resolve()) for p in malicious_dirs],
        'n_splits': args.n_splits,
        'random_state': args.random_state,
        'tabpfn_device': args.device,
        'classifiers': selected,
        'n_samples': len(X),
        'n_features': int(X.shape[1]),
        'per_classifier': per_classifier,
        'summary': summary,
        'hyperparameters': {
            'random_forest': {
                'n_estimators': 200,
                'class_weight': 'balanced_subsample',
            },
            'xgboost': {
                'n_estimators': 200,
                'max_depth': 8,
                'learning_rate': 0.05,
                'tree_method': 'hist',
            },
        },
    }

    results_dir.mkdir(parents=True, exist_ok=True)
    json_path = results_dir / f'classifier_comparison{run_id}.json'
    csv_path = results_dir / f'classifier_comparison_summary{run_id}.csv'

    with open(json_path, 'w', encoding='utf-8') as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)

    if summary.get('ranking_by_f1_weighted'):
        pd.DataFrame(summary['ranking_by_f1_weighted']).to_csv(csv_path, index=False)

    misc_path = results_dir / f'classifier_comparison_misclassified{run_id}.json'
    with open(misc_path, 'w', encoding='utf-8') as f:
        json.dump(misclassified_by_classifier, f, indent=2, ensure_ascii=False)

    print(f'[OK] JSON: {json_path}')
    print(f'[OK] Summary CSV: {csv_path}')
    print(f'[OK] Misclassified: {misc_path}')


if __name__ == '__main__':
    main()
