#!/usr/bin/env python3
import os as _os
_REPO = _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
"""全量难例消融 (5467 包: 恶意难例 1317 + 良性 4150).

配置: R0=142全 | R1=142无LLM | R2=R1+PDCG | R3=R1+LPEG | R5=R1+both | R4a/R4b=仅图
"""

import json
import os
import sys
import time
import warnings
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (accuracy_score, f1_score, precision_score,
                             recall_score)
from sklearn.model_selection import StratifiedKFold

warnings.filterwarnings('ignore')

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from experiments_lpeg_pilot import graph_features as lpeg_features  # noqa: E402
from experiments_pdcg_fusion import pdcg_features  # noqa: E402

FEAT = Path(_REPO + '/data/features')
LPEG_DIR = Path(_REPO + '/data/lpeg_pilot/graphs_full')
PDCG_DIR = Path(_REPO + '/data/lpeg_pilot/pdcg_graphs_full')
OUT = SCRIPT_DIR / 'results' / 'guo_eval' / 'hard_full'
OUT.mkdir(parents=True, exist_ok=True)
RANDOM_STATE = 42

SCRIPT_ANALYSIS_FEATURES = [
    'hasMaliciousScript', 'hasInstallScript', 'packageJSONRiskScore',
    'potentialTyposquattingPacName', 'hasSuspiciousPackageJson',
]
SRC_MAP = {'old_malicious__': ('malicious', FEAT / 'unzip_malicious'),
           'guo_malicious__': ('malicious', FEAT / 'guo_unique_malicious'),
           'old_benign__': ('benign', FEAT / 'unzip_benign'),
           'ext_benign__': ('benign', FEAT / 'external_top_download_benign')}


def load_142(pkg_names):
    frames, labels = [], []
    for name in pkg_names:
        for prefix, (label, d) in SRC_MAP.items():
            if name.startswith(prefix):
                pkg = name[len(prefix):]
                df = pd.read_csv(d / f'{pkg}.csv', header=None, names=['f', 'v'])
                s = df.set_index('f')['v']
                s = s[~s.index.duplicated(keep='first')]
                frames.append(s)
                labels.append(label)
                break
    wide = pd.DataFrame(frames)
    wide.index = pkg_names
    wide = wide.drop(columns=['label'], errors='ignore')
    return wide, pd.Series(labels, index=pkg_names)


def clean_df(X):
    """true/false -> 1/0; 可转数值 -> 数值; 其余字符串 -> 类别码."""
    X = X.copy()
    for c in X.columns:
        v = X[c]
        if v.dtype == object:
            lv = v.astype(str).str.strip().str.lower()
            mapped = lv.map({'true': 1, 'false': 0})
            if mapped.notna().all():
                X[c] = mapped.astype(float)
            else:
                num = pd.to_numeric(v, errors='coerce')
                if num.notna().mean() > 0.9:
                    X[c] = num.fillna(num.median()).astype(float)
                else:
                    X[c] = lv.astype('category').cat.codes.astype(float)
    return X.fillna(0)


def rf_cv(X, y, tag, n_splits=5):
    skf = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=RANDOM_STATE)
    Xv, yv = X.values, y.values
    accs, f1s, recs, pres = [], [], [], []
    for tr, te in skf.split(Xv, yv):
        clf = RandomForestClassifier(n_estimators=200, class_weight='balanced_subsample',
                                     n_jobs=-1, random_state=RANDOM_STATE)
        clf.fit(Xv[tr], yv[tr])
        yp = clf.predict(Xv[te])
        accs.append(accuracy_score(yv[te], yp))
        f1s.append(f1_score(yv[te], yp, average='macro'))
        recs.append(recall_score(yv[te], yp, pos_label='malicious'))
        pres.append(precision_score(yv[te], yp, pos_label='malicious'))
    r = {'tag': tag, 'n': int(len(yv)), 'n_mal': int((yv == 'malicious').sum()),
         'n_features': int(X.shape[1]), 'acc': float(np.mean(accs)),
         'macro_f1': float(np.mean(f1s)), 'mal_recall': float(np.mean(recs)),
         'mal_precision': float(np.mean(pres)), 'f1_std': float(np.std(f1s))}
    print(f"  {tag:<22} dim={r['n_features']:>4} acc={r['acc']:.4f} "
          f"macroF1={r['macro_f1']:.4f} malRecall={r['mal_recall']:.4f} "
          f"malPrec={r['mal_precision']:.4f}", flush=True)
    return r


def main():
    t0 = time.time()
    pkg_names = sorted(os.listdir(
        _REPO + '/data/lpeg_pilot/full_packages'))
    print(f'全量难例包: {len(pkg_names)}', flush=True)

    print('加载 142 特征...', flush=True)
    X142, y = load_142(pkg_names)
    print(f'142 维: {X142.shape}', flush=True)

    print('加载 LPEG 图特征...', flush=True)
    lrows, lhave = [], []
    for n in pkg_names:
        p = LPEG_DIR / f'{n}.graph.json'
        if p.exists():
            try:
                lrows.append(lpeg_features(json.load(open(p)))); lhave.append(n)
            except Exception:
                pass
    XL = pd.DataFrame(lrows).reindex(sorted(pd.DataFrame(lrows).columns), axis=1)
    y = y.loc[lhave]
    X142 = X142.loc[lhave]
    XL = XL.reset_index(drop=True)

    print('加载 PDCG 图特征...', flush=True)
    prows, phave = [], []
    for n in pkg_names:
        p = PDCG_DIR / f'{n}.pdcg.json'
        if p.exists():
            try:
                prows.append(pdcg_features(json.load(open(p)))); phave.append(n)
            except Exception:
                pass
    XP = pd.DataFrame(prows).reindex(sorted(pd.DataFrame(prows).columns), axis=1)
    common = sorted(set(lhave) & set(phave))
    row_l = {n: i for i, n in enumerate(lhave)}
    row_p = {n: i for i, n in enumerate(phave)}
    X142 = X142.loc[common].reset_index(drop=True)
    y = y.loc[common].reset_index(drop=True)
    XL = XL.iloc[[row_l[n] for n in common]].reset_index(drop=True)
    XP = XP.iloc[[row_p[n] for n in common]].reset_index(drop=True)
    X142 = clean_df(X142)
    XL = clean_df(XL)
    XP = clean_df(XP)
    print(f'对齐后样本: {len(y)} (恶意 {(y == "malicious").sum()}, '
          f'良性 {(y == "benign").sum()})', flush=True)

    sa_cols = [c for c in SCRIPT_ANALYSIS_FEATURES if c in X142.columns]
    X142_noLLM = X142.drop(columns=sa_cols)

    results = []
    print('\n== 全量难例消融 ==', flush=True)
    results.append(rf_cv(X142, y, 'R0_142_full'))
    results.append(rf_cv(X142_noLLM, y, 'R1_142_noLLM'))
    results.append(rf_cv(pd.concat([X142_noLLM, XP], axis=1), y, 'R2_noLLM+PDCG'))
    results.append(rf_cv(pd.concat([X142_noLLM, XL], axis=1), y, 'R3_noLLM+LPEG'))
    results.append(rf_cv(pd.concat([X142_noLLM, XP, XL], axis=1), y, 'R5_noLLM+both'))
    results.append(rf_cv(XP, y, 'R4a_pdcg_only'))
    results.append(rf_cv(XL, y, 'R4b_lpeg_only'))

    clf = RandomForestClassifier(n_estimators=200, class_weight='balanced_subsample',
                                 n_jobs=-1, random_state=RANDOM_STATE)
    Xr2 = pd.concat([X142_noLLM, XP], axis=1)
    clf.fit(Xr2.values, y.values)
    imp = sorted(zip(Xr2.columns, clf.feature_importances_), key=lambda x: -x[1])
    top = [{'feature': k, 'importance': float(v)} for k, v in imp
           if k.startswith(('p_', 'lp_', 'g_'))][:20]

    with open(OUT / 'hard_full_results.json', 'w', encoding='utf-8') as f:
        json.dump({'results': results, 'top_graph_features_r2': top}, f,
                  ensure_ascii=False, indent=2)
    print('\nR2 中图特征重要性 Top:')
    for t in top[:12]:
        print(f"  {t['importance']:.4f}  {t['feature']}")
    print(f'\n结果已写入: {OUT / "hard_full_results.json"} (总用时 {time.time()-t0:.0f}s)')


if __name__ == '__main__':
    main()
