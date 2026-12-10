#!/usr/bin/env python3
import os as _os
_REPO = _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
"""对抗鲁棒性对比: 词法特征(142) vs 142+LPEG图特征, 在语义保持代码变换下的召回衰减.

训练: 原始 pilot 1200 包 (B0=142, B1=142+49图)
测试: 300 个旧恶意包的 原始版 vs 对抗变换版 (adversarial_malicious)
      召回衰减 = R_orig - R_adv; 图特征的假设: 衰减显著小于纯词法特征.
"""

import json
import os
import sys
import warnings
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import recall_score

warnings.filterwarnings('ignore')

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from classify import load_features_from_directory  # noqa: E402
from experiments_lpeg_pilot import graph_features, GRAPH_DIR  # noqa: E402

FEAT = Path(_REPO + '/data/features')
ADV_GRAPHS = Path(_REPO + '/data/lpeg_pilot/adv_graphs')
OUT = SCRIPT_DIR / 'results' / 'guo_eval' / 'lpeg_pilot'
RANDOM_STATE = 42


def main():
    # ---------- 训练集: 原始 pilot 1200 ----------
    pilot_dir = _REPO + '/data/lpeg_pilot/pilot_packages'
    src_map = {'old_malicious__': ('malicious', FEAT / 'unzip_malicious'),
               'guo_malicious__': ('malicious', FEAT / 'guo_unique_malicious'),
               'old_benign__': ('benign', FEAT / 'unzip_benign'),
               'ext_benign__': ('benign', FEAT / 'external_top_download_benign')}
    rows, names, labels = [], [], []
    for prefix, (label, d) in src_map.items():
        sub = [n for n in os.listdir(pilot_dir) if n.startswith(prefix)]
        df, fnames = load_features_from_directory(str(d), label)
        keep = [i for i, nm in enumerate(fnames) if f'{prefix}{nm}' in set(sub)]
        if keep:
            rows.append(df.iloc[keep])
            names += [fnames[i] for i in keep]
            labels += [label] * len(keep)
    X142 = pd.concat(rows, ignore_index=True).drop(columns=['label'], errors='ignore')
    y = pd.Series(labels)

    from experiments_lpeg_pilot import load_graphs
    graph_names = []
    for n in names:
        for prefix in src_map:
            if f'{prefix}{n}' in set(os.listdir(pilot_dir)):
                graph_names.append(f'{prefix}{n}')
                break
    Xg, gy, have = load_graphs([(n, l) for n, l in zip(graph_names, labels)])
    idx = [graph_names.index(h) for h in have]
    X142 = X142.iloc[idx].reset_index(drop=True)
    y = y.iloc[idx].reset_index(drop=True)
    Xg = Xg.reset_index(drop=True)
    Xg = Xg.reindex(sorted(Xg.columns), axis=1)

    # ---------- 测试集: 300 旧恶意包 原始 vs 对抗 ----------
    adv_names = sorted(os.listdir(ADV_GRAPHS))
    adv_names = [a[:-11] for a in adv_names if a.endswith('.graph.json')]  # strip .graph.json
    print(f'对抗测试包: {len(adv_names)}')

    def load_142(directory, want):
        df, fnames = load_features_from_directory(str(directory), 'malicious')
        keep = [i for i, nm in enumerate(fnames) if nm in set(want)]
        return df.iloc[keep], [fnames[i] for i in keep]

    X_adv142, adv_order = load_142(FEAT / 'adversarial_malicious', adv_names)
    # 对齐顺序
    X_adv142 = X_adv142.assign(_n=adv_order).sort_values('_n').drop(columns=['_n']).reset_index(drop=True)
    ordered = sorted(adv_order)
    # 图特征 (对抗)
    g_rows = []
    for pkg in ordered:
        g = json.load(open(ADV_GRAPHS / f'{pkg}.graph.json'))
        g_rows.append(graph_features(g))
    X_advg = pd.DataFrame(g_rows).reindex(columns=Xg.columns, fill_value=0)

    # 原始恶意 300 (对齐顺序)
    m = {n: i for i, n in enumerate(names)}
    orig_idx = [m[p] for p in ordered]
    Xo142 = X142.iloc[orig_idx].reset_index(drop=True)
    Xog = Xg.iloc[orig_idx].reset_index(drop=True)

    # ---------- 训练 B0 / B1 ----------
    clf_b0 = RandomForestClassifier(n_estimators=200, class_weight='balanced_subsample',
                                    n_jobs=-1, random_state=RANDOM_STATE)
    clf_b0.fit(X142.fillna(0).values, y.values)
    clf_b1 = RandomForestClassifier(n_estimators=200, class_weight='balanced_subsample',
                                    n_jobs=-1, random_state=RANDOM_STATE)
    clf_b1.fit(pd.concat([X142, Xg], axis=1).fillna(0).values, y.values)

    def cols_for(df, ref):
        return df.reindex(columns=ref.columns, fill_value=0).fillna(0).values

    y300 = pd.Series(['malicious'] * len(ordered)).values

    def eval_on(clf, X):
        return float(recall_score(y300, clf.predict(X), pos_label='malicious'))

    b0_orig = eval_on(clf_b0, cols_for(Xo142, X142))
    b0_adv = eval_on(clf_b0, cols_for(X_adv142, X142))
    Xo_both = pd.concat([Xo142, Xog], axis=1)
    Xa_both = pd.concat([X_adv142, X_advg], axis=1)
    b1_orig = eval_on(clf_b1, cols_for(Xo_both, Xo_both))
    b1_adv = eval_on(clf_b1, cols_for(Xa_both, Xo_both))

    print('=' * 64)
    print(f'{"特征配置":<22}{"原始召回":>10}{"对抗召回":>10}{"衰减":>10}')
    print('-' * 64)
    print(f"{'B0: 142 词法特征':<20}{b0_orig:>10.4f}{b0_adv:>10.4f}{b0_orig - b0_adv:>10.4f}")
    print(f"{'B1: 142 + LPEG 图特征':<20}{b1_orig:>10.4f}{b1_adv:>10.4f}{b1_orig - b1_adv:>10.4f}")
    print('=' * 64)

    out = {'n_test': len(ordered),
           'B0_base142': {'recall_orig': b0_orig, 'recall_adv': b0_adv,
                          'drop': b0_orig - b0_adv},
           'B1_142+graph': {'recall_orig': b1_orig, 'recall_adv': b1_adv,
                            'drop': b1_orig - b1_adv}}
    with open(OUT / 'robustness_results.json', 'w', encoding='utf-8') as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
    print(f'已写入: {OUT / "robustness_results.json"}')


if __name__ == '__main__':
    main()
