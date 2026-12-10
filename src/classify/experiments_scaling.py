#!/usr/bin/env python3
import os as _os
_REPO = _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
"""数据扩充三组实验 (E0/E1/E2): 特征不变, 扩充恶意训练集的影响.

E0: 旧集随机分层 CV        (benign 3243 vs malicious 3258)
E1: 合并集随机分层 CV      (benign 3243 vs malicious 3258+5454)
E2: 合并集按包名分组 CV    (GroupKFold, 消除同包/家族泄漏)

分类器: RandomForest (与 train_rf_deploy_model.build_rf 同配置)
输出:   results/guo_eval/scaling/scaling_results.json + 控制台汇总
"""

import json
import re
import sys
import time
from pathlib import Path

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                             precision_score, recall_score)
from sklearn.model_selection import StratifiedKFold, GroupKFold

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from classify import prepare_data  # noqa: E402

FEAT = Path(_REPO + '/data/features')
OUT = SCRIPT_DIR / 'results' / 'guo_eval' / 'scaling'
OUT.mkdir(parents=True, exist_ok=True)
RANDOM_STATE = 42
N_SPLITS = 10

_VER_TAIL = re.compile(r'-[0-9]+(?:\.[0-9]+)+(?:[-+].*)?$')


def pkg_group(name: str) -> str:
    """从 'pkg-1.2.3' / '@scope#name-1.2.3' 提取包名作为分组键."""
    return _VER_TAIL.sub('', name)


def build_rf():
    return RandomForestClassifier(
        n_estimators=200, max_depth=None, min_samples_split=2,
        class_weight='balanced_subsample', n_jobs=-1, random_state=RANDOM_STATE,
    )


def run_cv(X, y, groups, tag, splitter):
    """返回逐折与汇总指标."""
    Xv, yv = X.values, y.values
    records = []
    conf = np.zeros((2, 2), dtype=int)
    t0 = time.time()
    for fold, (tr, te) in enumerate(splitter.split(Xv, yv, groups), 1):
        clf = build_rf()
        clf.fit(Xv[tr], yv[tr])
        yp = clf.predict(Xv[te])
        # 标签约定: 'benign'/'malicious'; confusion 用位置 [benign, malicious]
        classes = list(clf.classes_)
        ib, im = classes.index('benign'), classes.index('malicious')
        cm = confusion_matrix(yv[te], yp, labels=classes)
        conf += cm
        rec = {
            'fold': fold,
            'accuracy': float(accuracy_score(yv[te], yp)),
            'macro_f1': float(f1_score(yv[te], yp, average='macro')),
            'malicious_recall': float(recall_score(yv[te], yp, pos_label='malicious')),
            'malicious_precision': float(precision_score(yv[te], yp, pos_label='malicious')),
            'fpr': float(cm[ib][im] / max(1, cm[ib].sum())),
        }
        records.append(rec)
        print(f"  [{tag}] fold {fold}: acc={rec['accuracy']:.4f} "
              f"macroF1={rec['macro_f1']:.4f} malRecall={rec['malicious_recall']:.4f} "
              f"FPR={rec['fpr']:.4f}", flush=True)
    agg = {k: {'mean': float(np.mean([r[k] for r in records if k != 'fold'])),
               'std': float(np.std([r[k] for r in records if k != 'fold']))}
           for k in records[0] if k != 'fold'}
    tn, fp, fn, tp = conf.ravel()
    summary = {
        'tag': tag, 'n_samples': int(len(yv)), 'n_malicious': int((yv == 'malicious').sum()),
        'n_benign': int((yv == 'benign').sum()), 'n_folds': len(records),
        'elapsed_sec': round(time.time() - t0, 1),
        'agg': agg,
        'overall': {
            'accuracy': float((tp + tn) / conf.sum()),
            'macro_f1': float(f1_score(yv, build_rf().fit(Xv, yv).predict(Xv), average='macro'))
            if False else None,
            'malicious_recall_from_confusion': float(tp / max(1, tp + fn)),
            'fpr_from_confusion': float(fp / max(1, fp + tn)),
            'confusion_matrix_benign_malicious': conf.tolist(),
        },
        'folds': records,
    }
    return summary


def main():
    benign_dir = str(FEAT / 'unzip_benign')
    old_mal = str(FEAT / 'unzip_malicious')
    new_mal = str(FEAT / 'guo_unique_malicious')

    results = {'random_state': RANDOM_STATE, 'n_splits': N_SPLITS, 'experiments': {}}

    print('== E0: 旧集 (MalnpmDB only) ==', flush=True)
    X0, y0, names0 = prepare_data(benign_dir, [old_mal])
    groups0 = [pkg_group(n) for n in names0]
    results['experiments']['E0_old_only_random'] = run_cv(
        X0, y0, groups0, 'E0',
        StratifiedKFold(n_splits=N_SPLITS, shuffle=True, random_state=RANDOM_STATE))

    print('== E1: 合并集 随机分层 CV ==', flush=True)
    X1, y1, names1 = prepare_data(benign_dir, [old_mal, new_mal])
    groups1 = [pkg_group(n) for n in names1]
    results['experiments']['E1_merged_random'] = run_cv(
        X1, y1, groups1, 'E1',
        StratifiedKFold(n_splits=N_SPLITS, shuffle=True, random_state=RANDOM_STATE))

    print('== E2: 合并集 按包名分组 CV ==', flush=True)
    results['experiments']['E2_merged_grouped'] = run_cv(
        X1, y1, groups1, 'E2', GroupKFold(n_splits=N_SPLITS))

    out_path = OUT / 'scaling_results.json'
    with open(out_path, 'w', encoding='utf-8') as f:
        json.dump(results, f, ensure_ascii=False, indent=2)

    print('\n' + '=' * 72)
    print(f"{'实验':<26}{'样本':>7}{'恶意':>7}{'Acc':>9}{'macroF1':>9}{'malRecall':>11}{'FPR':>8}")
    print('-' * 72)
    for key, exp in results['experiments'].items():
        a = exp['agg']
        print(f"{key:<26}{exp['n_samples']:>7}{exp['n_malicious']:>7}"
              f"{a['accuracy']['mean']:>9.4f}{a['macro_f1']['mean']:>9.4f}"
              f"{a['malicious_recall']['mean']:>11.4f}{a['fpr']['mean']:>8.4f}")
    print('=' * 72)
    print(f'结果已写入: {out_path}')


if __name__ == '__main__':
    main()
