#!/usr/bin/env python3
"""
使用 TabPFN 对 npm 包特征进行分类
预测 benign 或 malicious 标签
"""

import os
import re
import sys
import pandas as pd
import numpy as np
from pathlib import Path
from sklearn.model_selection import cross_val_score, StratifiedKFold
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
from tabpfn import TabPFNClassifier
import json
from typing import Tuple, List, Union
import argparse

# 默认分类结果目录（与 classify.py 同级，便于消融实验归档）
_CLASSIFY_SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_RESULTS_DIR = _CLASSIFY_SCRIPT_DIR / 'results'


def next_classification_run_id(results_dir: Path) -> int:
    """
    根据 results 目录下已有 classification_results<number>.json /
    misclassified_samples<number>.json 取最大编号 + 1；无编号文件时从 1 开始。
    """
    results_dir.mkdir(parents=True, exist_ok=True)
    max_n = 0
    pat_results = re.compile(r'^classification_results(\d+)\.json$')
    pat_misc = re.compile(r'^misclassified_samples(\d+)\.json$')
    pat_predict = re.compile(r'^predictions_unknown(\d+)\.json$')
    for path in results_dir.iterdir():
        if not path.is_file():
            continue
        for pat in (pat_results, pat_misc, pat_predict):
            m = pat.match(path.name)
            if m:
                max_n = max(max_n, int(m.group(1)))
                break
    return max_n + 1


def load_features_from_directory(features_dir: str, label: str) -> Tuple[pd.DataFrame, List[str]]:
    """
    从目录中加载所有 CSV 特征文件
    
    Args:
        features_dir: 特征文件目录路径
        label: 标签（'benign' 或 'malicious'）
    
    Returns:
        (特征 DataFrame, 包名列表)
    """
    features_dir = Path(features_dir)
    csv_files = list(features_dir.glob('*.csv'))
    
    if not csv_files:
        print(f'Warning: No CSV files found in {features_dir}')
        return pd.DataFrame(), []
    
    print(f'Loading {len(csv_files)} CSV files from {features_dir}...')
    
    all_features = []
    package_names = []
    
    for csv_file in csv_files:
        try:
            # 读取 CSV 文件（格式：特征名,值）
            df = pd.read_csv(csv_file, header=None, names=['feature', 'value'])
            
            # 转换为字典格式
            feature_dict = {}
            for _, row in df.iterrows():
                feature_name = row['feature']
                value = row['value']
                
                # 转换 boolean 字符串和数值
                if value == 'true':
                    feature_dict[feature_name] = 1
                elif value == 'false':
                    feature_dict[feature_name] = 0
                else:
                    try:
                        feature_dict[feature_name] = float(value)
                    except ValueError:
                        feature_dict[feature_name] = 0
            
            all_features.append(feature_dict)
            package_names.append(csv_file.stem)  # 文件名（不含扩展名）
            
        except Exception as e:
            print(f'Error loading {csv_file}: {e}')
            continue
    
    if not all_features:
        return pd.DataFrame(), []
    
    # 转换为 DataFrame
    features_df = pd.DataFrame(all_features)
    
    # 确保所有 CSV 文件有相同的特征列
    # 如果某个特征缺失，填充为 0
    all_feature_names = set()
    for feat_dict in all_features:
        all_feature_names.update(feat_dict.keys())
    
    # 确保 DataFrame 包含所有特征列
    for feat_name in all_feature_names:
        if feat_name not in features_df.columns:
            features_df[feat_name] = 0
    
    # 按特征名排序列
    features_df = features_df.reindex(sorted(features_df.columns), axis=1)
    
    # 添加标签列
    features_df['label'] = label
    
    print(f'Loaded {len(features_df)} samples with {len(features_df.columns) - 1} features')
    
    return features_df, package_names


def _normalize_malicious_dirs(malicious_dirs: Union[str, List[str]]) -> List[str]:
    if isinstance(malicious_dirs, str):
        return [malicious_dirs]
    return list(malicious_dirs)


def _concat_labeled_feature_dfs(dfs: List[pd.DataFrame]) -> pd.DataFrame:
    """按列名并集对齐后纵向合并（缺失列填 0）。"""
    if not dfs:
        return pd.DataFrame()
    all_columns: set = set()
    for df in dfs:
        all_columns |= set(df.columns)
    aligned: List[pd.DataFrame] = []
    ordered_cols = sorted(all_columns)
    for df in dfs:
        d = df.copy()
        for col in all_columns:
            if col not in d.columns:
                d[col] = 0
        aligned.append(d.reindex(columns=ordered_cols))
    return pd.concat(aligned, ignore_index=True)


def prepare_data(
    benign_dir: str,
    malicious_dirs: Union[str, List[str]],
) -> Tuple[pd.DataFrame, pd.Series, List[str]]:
    """
    准备训练数据
    
    Args:
        benign_dir: benign 特征文件目录
        malicious_dirs: 一个或多个 malicious 特征文件目录
    
    Returns:
        (特征 DataFrame, 标签 Series, 包名列表)
    """
    m_paths = _normalize_malicious_dirs(malicious_dirs)
    print('=' * 60)
    print('Loading benign samples...')
    benign_df, benign_names = load_features_from_directory(benign_dir, 'benign')

    malicious_dfs: List[pd.DataFrame] = []
    malicious_names: List[str] = []
    for i, mdir in enumerate(m_paths, start=1):
        print('=' * 60)
        print(f'Loading malicious samples ({i}/{len(m_paths)}): {mdir}')
        mdf, mnames = load_features_from_directory(mdir, 'malicious')
        malicious_dfs.append(mdf)
        print(f'  rows this dir: {len(mdf)}')
        malicious_names.extend(mnames)

    malicious_df = _concat_labeled_feature_dfs(malicious_dfs)

    if benign_df.empty or malicious_df.empty:
        raise ValueError('Empty dataset! Please check the feature directories.')
    
    # 合并数据
    print('=' * 60)
    print('Merging datasets...')
    
    # 确保两个 DataFrame 有相同的列
    all_columns = set(benign_df.columns) | set(malicious_df.columns)
    for col in all_columns:
        if col not in benign_df.columns:
            benign_df[col] = 0
        if col not in malicious_df.columns:
            malicious_df[col] = 0
    
    # 按列名排序
    benign_df = benign_df.reindex(sorted(benign_df.columns), axis=1)
    malicious_df = malicious_df.reindex(sorted(malicious_df.columns), axis=1)
    
    # 合并
    combined_df = pd.concat([benign_df, malicious_df], ignore_index=True)
    
    # 合并包名列表
    all_package_names = benign_names + malicious_names
    
    # 分离特征和标签
    X = combined_df.drop(columns=['label'])
    y = combined_df['label']
    
    print(f'Total samples: {len(combined_df)}')
    print(f'  - Benign: {len(benign_df)}')
    print(f'  - Malicious: {len(malicious_df)}')
    print(f'Total features: {len(X.columns)}')
    
    return X, y, all_package_names


def load_query_features(features_dir: str) -> Tuple[pd.DataFrame, List[str]]:
    """加载无标签查询集（与 labeled CSV 格式相同，不落 label 列）。"""
    df, names = load_features_from_directory(features_dir, label='benign')
    if df.empty:
        return pd.DataFrame(), []
    if 'label' in df.columns:
        df = df.drop(columns=['label'])
    return df, names


def align_feature_matrices(
    X_train: pd.DataFrame,
    X_query: pd.DataFrame,
) -> Tuple[pd.DataFrame, pd.DataFrame]:
    """训练集与查询集列名对齐，缺失列填 0，列顺序一致。"""
    all_cols = sorted(set(X_train.columns) | set(X_query.columns))
    return (
        X_train.reindex(columns=all_cols, fill_value=0),
        X_query.reindex(columns=all_cols, fill_value=0),
    )


def detection_summary_from_predictions(y_true: List[str], y_pred: List[str]) -> dict:
    report = classification_report(
        y_true,
        y_pred,
        labels=['benign', 'malicious'],
        target_names=['benign', 'malicious'],
        output_dict=True,
        zero_division=0,
    )
    cm = confusion_matrix(y_true, y_pred, labels=['benign', 'malicious'])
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


def predict_on_unknown(
    benign_dir: str,
    malicious_dirs: Union[str, List[str]],
    unknown_dir: str,
    *,
    device: str = 'cuda',
    random_state: int = 42,
) -> dict:
    """
    在全量 benign+malicious 上 fit TabPFN，对 unknown 目录中的样本预测类别与概率。
    """
    print('=' * 60)
    print('PREDICT mode: fit on labeled benign + malicious, predict unknown')
    print(f'Device: {device}')
    X, y, _ = prepare_data(benign_dir, malicious_dirs)
    print('=' * 60)
    print('Loading unknown (query) samples...')
    X_q, q_names = load_query_features(unknown_dir)
    if X_q.empty:
        raise ValueError(f'Empty unknown dataset: {unknown_dir}')

    X, X_q = align_feature_matrices(X, X_q)
    print(f'Aligned feature dim: {X.shape[1]}')

    clf = TabPFNClassifier(device=device)
    clf.fit(X.values, y.values)

    y_pred = clf.predict(X_q.values)
    try:
        proba = clf.predict_proba(X_q.values)
        classes = list(clf.classes_)
    except Exception:
        proba = None
        classes = ['benign', 'malicious']

    predictions: List[dict] = []
    n_ben = 0
    n_mal = 0
    for i, name in enumerate(q_names):
        pred_lbl = str(y_pred[i])
        p_ben = 0.5
        p_mal = 0.5
        if proba is not None and proba.shape[1] >= 2:
            try:
                ib = classes.index('benign')
                im = classes.index('malicious')
            except ValueError:
                ib, im = 0, 1
            p_ben = float(proba[i, ib])
            p_mal = float(proba[i, im])
        elif proba is not None and proba.shape[1] == 1:
            p_mal = float(proba[i, 0])
            p_ben = 1.0 - p_mal

        if pred_lbl == 'benign':
            n_ben += 1
        else:
            n_mal += 1

        predictions.append({
            'package_name': name,
            'predicted_label': pred_lbl,
            'p_benign': p_ben,
            'p_malicious': p_mal,
        })

    n_labeled = len(X)
    n_query = len(q_names)

    res_mal_dirs = [str(Path(p).resolve()) for p in _normalize_malicious_dirs(malicious_dirs)]

    return {
        'mode': 'predict',
        'n_labeled_benign_malicious': n_labeled,
        'n_query': n_query,
        'benign_dir': str(Path(benign_dir).resolve()),
        'malicious_dirs': res_mal_dirs,
        'malicious_dir': res_mal_dirs[0],
        'query_dir': str(Path(unknown_dir).resolve()),
        'n_features': int(X.shape[1]),
        'device': device,
        'random_state': random_state,
        'summary': {
            'total': n_query,
            'predicted_benign': n_ben,
            'predicted_malicious': n_mal,
            'by_predicted_label': {
                'benign': n_ben,
                'malicious': n_mal,
            },
        },
        'predictions': predictions,
    }


def cross_validate_classification(X: pd.DataFrame, y: pd.Series, package_names: List[str],
                                   n_splits: int = 5, device: str = 'cuda',
                                   random_state: int = 42) -> Tuple[dict, List[dict]]:
    """
    使用交叉验证进行分类
    
    Args:
        X: 特征 DataFrame
        y: 标签 Series
        package_names: 包名列表
        n_splits: 交叉验证折数
        device: 设备 ('cpu' 或 'cuda')
        random_state: 随机种子
    
    Returns:
        (包含评估指标的字典, 错误分类样本列表)
    """
    print('=' * 60)
    print(f'Starting {n_splits}-fold cross-validation...')
    print(f'Device: {device}')
    print(f'Dataset size: {len(X)} samples')
    
    # 初始化分类器
    classifier = TabPFNClassifier(device=device)
    
    # 使用分层 K 折交叉验证（保持类别比例）
    cv = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=random_state)
    
    # 交叉验证
    cv_scores = cross_val_score(classifier, X.values, y.values, cv=cv,
                                scoring='accuracy', n_jobs=1)
    
    # 计算详细指标
    print('=' * 60)
    print('Computing detailed metrics...')
    
    all_y_true = []
    all_y_pred = []
    all_test_indices = []  # 记录测试集的索引
    all_y_proba = []  # 记录预测概率
    
    for fold_idx, (train_idx, test_idx) in enumerate(cv.split(X.values, y.values), 1):
        X_train, X_test = X.iloc[train_idx].values, X.iloc[test_idx].values
        y_train, y_test = y.iloc[train_idx].values, y.iloc[test_idx].values
        
        # 每次折叠都重新初始化分类器
        fold_classifier = TabPFNClassifier(device=device)
        
        # 训练和预测
        fold_classifier.fit(X_train, y_train)
        y_pred = fold_classifier.predict(X_test)
        
        # 获取预测概率
        try:
            y_proba = fold_classifier.predict_proba(X_test)
            # 假设恶意类的索引是1（benign=0, malicious=1）
            malicious_proba = y_proba[:, 1] if y_proba.shape[1] > 1 else y_proba[:, 0]
        except Exception:
            # 如果无法获取概率，使用0.5作为占位
            malicious_proba = np.full(len(y_test), 0.5)
        
        all_y_true.extend(y_test)
        all_y_pred.extend(y_pred)
        all_test_indices.extend(test_idx.tolist())
        all_y_proba.extend(malicious_proba.tolist() if hasattr(malicious_proba, 'tolist') else malicious_proba)
        
        print(f'  Fold {fold_idx}: {len(y_test)} test samples')
    
    # 计算指标
    accuracy = accuracy_score(all_y_true, all_y_pred)
    report = classification_report(all_y_true, all_y_pred, output_dict=True, 
                                   target_names=['benign', 'malicious'])
    cm = confusion_matrix(all_y_true, all_y_pred, labels=['benign', 'malicious'])
    
    # 识别错误分类的样本
    misclassified_samples = []
    for idx, (true_label, pred_label, proba) in enumerate(zip(all_y_true, all_y_pred, all_y_proba)):
        if true_label != pred_label:
            sample_idx = all_test_indices[idx]
            misclassified_samples.append({
                'package_name': package_names[sample_idx],
                'true_label': str(true_label),
                'predicted_label': str(pred_label),
                'p_malicious': float(proba),  # 预测为恶意的概率
                'error_type': 'false_positive' if (true_label == 'benign' and pred_label == 'malicious') 
                             else 'false_negative' if (true_label == 'malicious' and pred_label == 'benign')
                             else 'unknown'
            })
    
    results = {
        'cv_accuracy_mean': float(cv_scores.mean()),
        'cv_accuracy_std': float(cv_scores.std()),
        'cv_accuracy_scores': cv_scores.tolist(),
        'overall_accuracy': float(accuracy),
        'classification_report': report,
        'confusion_matrix': cm.tolist(),
        'detection_summary': detection_summary_from_predictions(all_y_true, all_y_pred),
        'n_splits': n_splits,
        'n_samples': len(X),
        'n_features': len(X.columns),
        'n_misclassified': len(misclassified_samples)
    }
    
    return results, misclassified_samples


def print_results(results: dict):
    """打印结果"""
    print('=' * 60)
    print('CROSS-VALIDATION RESULTS')
    print('=' * 60)
    print(f'Number of folds: {results["n_splits"]}')
    print(f'Number of samples: {results["n_samples"]}')
    print(f'Number of features: {results["n_features"]}')
    print()
    print(f'Cross-validation Accuracy: {results["cv_accuracy_mean"]:.4f} ± {results["cv_accuracy_std"]:.4f}')
    print()
    print('Per-fold Accuracy Scores:')
    for i, score in enumerate(results['cv_accuracy_scores'], 1):
        print(f'  Fold {i}: {score:.4f}')
    print()
    print(f'Overall Accuracy: {results["overall_accuracy"]:.4f}')
    print()
    print('Classification Report:')
    report = results['classification_report']
    print(f'              precision    recall  f1-score   support')
    print()
    for label in ['benign', 'malicious']:
        if label in report:
            metrics = report[label]
            print(f'{label:15s}  {metrics["precision"]:7.4f}    {metrics["recall"]:7.4f}  {metrics["f1-score"]:7.4f}  {metrics["support"]:8d}')
    if 'accuracy' in report:
        print()
        print(f'    accuracy                          {report["accuracy"]:7.4f}  {report["macro avg"]["support"]:8.0f}')
        print(f'   macro avg    {report["macro avg"]["precision"]:7.4f}    {report["macro avg"]["recall"]:7.4f}  {report["macro avg"]["f1-score"]:7.4f}  {report["macro avg"]["support"]:8.0f}')
        print(f'weighted avg    {report["weighted avg"]["precision"]:7.4f}    {report["weighted avg"]["recall"]:7.4f}  {report["weighted avg"]["f1-score"]:7.4f}  {report["weighted avg"]["support"]:8.0f}')
    print()
    print('Confusion Matrix:')
    cm = np.array(results['confusion_matrix'])
    print(f'                Predicted')
    print(f'              Benign  Malicious')
    print(f'Actual Benign    {cm[0][0]:5d}    {cm[0][1]:5d}')
    print(f'      Malicious  {cm[1][0]:5d}    {cm[1][1]:5d}')


def main():
    parser = argparse.ArgumentParser(description='Classify npm packages using TabPFN')
    parser.add_argument(
        '--benign-dir',
        type=str,
        required=True,
        help='Directory containing benign feature CSV files'
    )
    parser.add_argument(
        '--malicious-dir',
        type=str,
        nargs='+',
        required=True,
        help='One or more directories containing malicious feature CSV files',
    )
    parser.add_argument(
        '--predict',
        action='store_true',
        help=(
            '在全量 benign+malicious 上训练 TabPFN，并对 --unknown-dir 中的特征 CSV 做预测 '
            '(不写交叉验证结果；输出见 --predict-output 或 predictions_unknown<N>.json)'
        ),
    )
    parser.add_argument(
        '--unknown-dir',
        type=str,
        default=None,
        help='无标签查询集：与训练集相同格式的特征 CSV 目录（与 --predict 联用）',
    )
    parser.add_argument(
        '--predict-output',
        type=str,
        default=None,
        help=(
            '可选：--predict 时写入的 JSON 完整路径；默认写入 '
            f'{DEFAULT_RESULTS_DIR}/predictions_unknown<N>.json（N 同 --run-id 或自动编号）'
        ),
    )
    parser.add_argument(
        '--n-splits',
        type=int,
        default=5,
        help='Number of folds for cross-validation (default: 5)'
    )
    parser.add_argument(
        '--device',
        type=str,
        default='cuda',
        choices=['cpu', 'cuda'],
        help='Device to use (default: cuda)'
    )
    parser.add_argument(
        '--results-dir',
        type=str,
        default=None,
        help=(
            '分类结果目录；写入 classification_results<N>.json 与 misclassified_samples<N>.json '
            f'(默认: {DEFAULT_RESULTS_DIR})'
        ),
    )
    parser.add_argument(
        '--run-id',
        type=int,
        default=None,
        help=(
            '结果文件编号 N；若不指定，则自动取目录下已有编号最大值 + 1'
        ),
    )
    parser.add_argument(
        '--output',
        type=str,
        default=None,
        help=(
            '可选：显式指定分类结果 JSON 的完整路径（写入此路径，且不按编号命名）。'
            '误分类样本仍写入 --results-dir 下 misclassified_samples<N>.json（N 同 --run-id 或自动编号）。'
        ),
    )
    parser.add_argument(
        '--random-state',
        type=int,
        default=42,
        help='Random state for reproducibility (default: 42)'
    )
    
    args = parser.parse_args()

    results_dir = Path(args.results_dir).resolve() if args.results_dir else DEFAULT_RESULTS_DIR
    run_id = args.run_id if args.run_id is not None else next_classification_run_id(results_dir)

    # 检查目录是否存在
    if not os.path.exists(args.benign_dir):
        print(f'Error: Benign directory not found: {args.benign_dir}')
        sys.exit(1)

    for md in args.malicious_dir:
        if not os.path.exists(md):
            print(f'Error: Malicious directory not found: {md}')
            sys.exit(1)

    if args.predict:
        if not args.unknown_dir:
            print('Error: --predict requires --unknown-dir')
            sys.exit(1)
        if not os.path.exists(args.unknown_dir):
            print(f'Error: Unknown directory not found: {args.unknown_dir}')
            sys.exit(1)

    try:
        if args.predict:
            out = predict_on_unknown(
                args.benign_dir,
                args.malicious_dir,
                args.unknown_dir,
                device=args.device,
                random_state=args.random_state,
            )
            results_dir.mkdir(parents=True, exist_ok=True)
            if args.predict_output:
                predict_path = Path(args.predict_output).resolve()
                predict_path.parent.mkdir(parents=True, exist_ok=True)
            else:
                predict_path = results_dir / f'predictions_unknown{run_id}.json'
            out['run_id'] = run_id
            out['results_dir'] = str(results_dir)
            out['predictions_path'] = str(predict_path)
            with open(predict_path, 'w', encoding='utf-8') as f:
                json.dump(out, f, indent=2)
            print('=' * 60)
            print('PREDICT results')
            print(f"  Labeled (benign + malicious): {out['n_labeled_benign_malicious']}")
            print(f"  Query (unknown): {out['n_query']}")
            print(f"  Predicted benign: {out['summary']['predicted_benign']}")
            print(f"  Predicted malicious: {out['summary']['predicted_malicious']}")
            print(f'  Saved to: {predict_path}')
            print('=' * 60)
            return

        # 准备数据
        X, y, package_names = prepare_data(args.benign_dir, args.malicious_dir)
        
        # 交叉验证
        results, misclassified_samples = cross_validate_classification(
            X, y, package_names,
            n_splits=args.n_splits,
            device=args.device,
            random_state=args.random_state
        )
        
        # 打印结果
        print_results(results)

        results_dir.mkdir(parents=True, exist_ok=True)

        if args.output:
            classification_output_path = Path(args.output).resolve()
            classification_output_path.parent.mkdir(parents=True, exist_ok=True)
        else:
            classification_output_path = results_dir / f'classification_results{run_id}.json'

        misclassified_output = results_dir / f'misclassified_samples{run_id}.json'

        # 便于消融实验追溯
        results['run_id'] = run_id
        results['results_dir'] = str(results_dir)
        results['classification_results_path'] = str(classification_output_path)
        results['misclassified_samples_path'] = str(misclassified_output)

        with open(classification_output_path, 'w') as f:
            json.dump(results, f, indent=2)

        print('=' * 60)
        print(f'Run id: {run_id}')
        print(f'Results directory: {results_dir}')
        print(f'Classification results saved to: {classification_output_path}')

        # 保存错误分类样本（与 classification 使用同一编号）
        misclassified_data = {
            'run_id': run_id,
            'total_misclassified': len(misclassified_samples),
            'false_positives': len([s for s in misclassified_samples if s['error_type'] == 'false_positive']),
            'false_negatives': len([s for s in misclassified_samples if s['error_type'] == 'false_negative']),
            'samples': misclassified_samples
        }

        with open(misclassified_output, 'w') as f:
            json.dump(misclassified_data, f, indent=2)

        print(f'Misclassified samples saved to: {misclassified_output}')
        print(f'  - Total misclassified: {len(misclassified_samples)}')
        print(f'  - False positives (benign predicted as malicious): {misclassified_data["false_positives"]}')
        print(f'  - False negatives (malicious predicted as benign): {misclassified_data["false_negatives"]}')
        print('=' * 60)
        
    except Exception as e:
        print(f'Error: {e}')
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()
