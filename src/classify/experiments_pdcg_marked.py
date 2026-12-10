#!/usr/bin/env python3
import os as _os
_REPO = _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
"""带敏感标记的 PDCG 特征融合实验 (难例子集, 回应用户指出的修正).

对比 (全量难例 5454 包, RF 5 折):
  M0 : 142 全特征
  M0': 142 - script_analysis 组
  M1 : M0' + PDCG 标记特征 (R+28, 含规则匹配+敏感子图结构)
  M2 : M0' + PDCG 无标记统计 (31, 上一轮的负结果对照组)
  M3 : M0' + LPEG (49)
  M4 : 仅 PDCG 标记特征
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
sys.path.insert(0, _REPO + '/src/secg')
from experiments_lpeg_pilot import graph_features as lpeg_features  # noqa: E402
from experiments_pdcg_fusion import pdcg_features  # noqa: E402
from mark_features import mark_and_features  # noqa: E402

FEAT = Path(_REPO + '/data/features')
LPEG_DIR = Path(_REPO + '/data/lpeg_pilot/graphs_full')
PDCG_DIR = Path(_REPO + '/data/lpeg_pilot/pdcg_graphs_full')
RULES = json.load(open(_REPO + '/src/secg/rules.json'))['rules']
OUT = SCRIPT_DIR / 'results' / 'guo_eval' / 'pdcg_marked'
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
    return wide.drop(columns=['label'], errors='ignore'), pd.Series(labels, index=pkg_names)


def clean_df(X):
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
    print(f"  {tag:<26} dim={r['n_features']:>4} acc={r['acc']:.4f} "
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

    print('加载 LPEG 特征...', flush=True)
    lrows, lhave = [], []
    for n in pkg_names:
        p = LPEG_DIR / f'{n}.graph.json'
        if p.exists():
            try:
                lrows.append(lpeg_features(json.load(open(p)))); lhave.append(n)
            except Exception:
                pass
    XL = pd.DataFrame(lrows).reindex(sorted(pd.DataFrame(lrows).columns), axis=1)
    y = y.loc[lhave]; X142 = X142.loc[lhave]; XL = XL.reset_index(drop=True)

    print('加载 PDCG 特征 (无标记 31 维 + 敏感标记 R+28 维)...', flush=True)
    prow, prows_mark, phave = [], [], []
    for n in pkg_names:
        p = PDCG_DIR / f'{n}.pdcg.json'
        if p.exists():
            try:
                g = json.load(open(p))
                prow.append(pdcg_features(g))
                feats, sensitive = mark_and_features(g, RULES)
                prows_mark.append(feats)
                phave.append(n)
            except Exception as e:
                if len(prows_mark) < 3:
                    print('  mark 失败:', n, str(e)[:80])
    print(f'PDCG 特征包: {len(phave)}', flush=True)

    common = sorted(set(lhave) & set(phave))
    row_p = {n: i for i, n in enumerate(phave)}
    X142 = X142.loc[common].reset_index(drop=True)
    y = y.loc[common].reset_index(drop=True)
    XL = XL.iloc[[lhave.index(n) for n in common]].reset_index(drop=True)
    XPu = pd.DataFrame(prow).iloc[[phave.index(n) for n in common]].reset_index(drop=True)
    XPm = pd.DataFrame(prows_mark).iloc[[phave.index(n) for n in common]].reset_index(drop=True)
    X142 = clean_df(X142); XL = clean_df(XL); XPu = clean_df(XPu); XPm = clean_df(XPm)
    # 标记特征中的稀疏规则列
    XPm = XPm.loc[:, XPm.sum(axis=0) > 0] if (XPm.sum(axis=0) > 0).sum() < len(XPm.columns) else XPm
    print(f'对齐后样本: {len(y)} (恶意 {(y == "malicious").sum()}, '
          f'良性 {(y == "benign").sum()}) | 标记特征有效列: {XPm.shape[1]}', flush=True)

    sa_cols = [c for c in SCRIPT_ANALYSIS_FEATURES if c in X142.columns]
    X142_noLLM = X142.drop(columns=sa_cols)

    results = []
    print('\n== 难例集对比 (带敏感标记的 PDCG) ==', flush=True)
    results.append(rf_cv(X142, y, 'M0_142_full'))
    results.append(rf_cv(X142_noLLM, y, "M0'_142_noLLM"))
    results.append(rf_cv(pd.concat([X142_noLLM, XPm], axis=1), y, "M1_noLLM+PDCG_marked"))
    results.append(rf_cv(pd.concat([X142_noLLM, XPu], axis=1), y, "M2_noLLM+PDCG_unmarked"))
    results.append(rf_cv(pd.concat([X142_noLLM, XL], axis=1), y, 'M3_noLLM+LPEG'))
    results.append(rf_cv(XPm, y, 'M4_pdcg_marked_only'))

    clf = RandomForestClassifier(n_estimators=200, class_weight='balanced_subsample',
                                 n_jobs=-1, random_state=RANDOM_STATE)
    Xm1 = pd.concat([X142_noLLM, XPm], axis=1)
    clf.fit(Xm1.values, y.values)
    imp = sorted(zip(Xm1.columns, clf.feature_importances_), key=lambda x: -x[1])
    top_marked = [{'feature': k, 'importance': float(v)} for k, v in imp
                  if k.startswith(('rule_', 'hit_', 'sensitive_', 'IG_', 'DT_', 'DE_',
                                   'PE_', 'SP_', 'category_', 'mean_', 'max_', 'sum_',
                                   'num_'))][:20]

    with open(OUT / 'pdcg_marked_results.json', 'w', encoding='utf-8') as f:
        json.dump({'results': results, 'top_marked_features': top_marked}, f,
                  ensure_ascii=False, indent=2)
    print('\n标记特征重要性 Top (M1 模型):')
    for t in top_marked[:12]:
        print(f"  {t['importance']:.4f}  {t['feature']}")
    print(f'\n结果已写入: {OUT / "pdcg_marked_results.json"} (总用时 {time.time()-t0:.0f}s)')


if __name__ == '__main__':
    main()
