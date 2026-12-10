#!/usr/bin/env python3
import os as _os
_REPO = _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
"""难例子集消融: 剔除有 install script 的恶意包 (恶意逻辑在源码中的难例).

假设: 图特征 (PDCG/LPEG) 的增益集中在源码级恶意包上;
     lifecycle 层恶意已被 script_analysis (LLM) 特征覆盖, 淹没了图的增量.

子集: 恶意 = hasInstallScript == False 的包 (旧集 + Guo 集);
     良性 = 全部保留 (贴近真实检测场景).

配置 (RF, StratifiedKFold 5 折):
  R0: 142 全特征
  R1: 142 - script_analysis 组 (LLM 元数据特征)
  R2: R1 + PDCG 图特征
  R3: R1 + LPEG 图特征
  R4a: 仅 PDCG / R4b: 仅 LPEG
"""

import json
import os
import sys
import warnings
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, f1_score, recall_score, precision_score
from sklearn.model_selection import StratifiedKFold

warnings.filterwarnings('ignore')

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from classify import load_features_from_directory  # noqa: E402
from experiments_lpeg_pilot import graph_features as lpeg_features, GRAPH_DIR  # noqa: E402
from experiments_pdcg_fusion import pdcg_features, PDCG_DIR  # noqa: E402

FEAT = Path(_REPO + '/data/features')
PILOT_DIR = _REPO + '/data/lpeg_pilot/pilot_packages'
OUT = SCRIPT_DIR / 'results' / 'guo_eval' / 'hard_subset'
OUT.mkdir(parents=True, exist_ok=True)
RANDOM_STATE = 42

# script_analysis (LLM package.json 语义) 组特征 —— 难例上方差趋零, R1 中剔除
SCRIPT_ANALYSIS_FEATURES = [
    'hasMaliciousScript', 'hasInstallScript', 'packageJSONRiskScore',
    'potentialTyposquattingPacName', 'hasSuspiciousPackageJson',
]


def rf_cv(X, y, tag, n_splits=5):
    skf = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=RANDOM_STATE)
    Xv, yv = X.fillna(0).values, y.values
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
         'n_features': int(X.shape[1]),
         'acc': float(np.mean(accs)), 'macro_f1': float(np.mean(f1s)),
         'mal_recall': float(np.mean(recs)), 'mal_precision': float(np.mean(pres)),
         'f1_std': float(np.std(f1s))}
    print(f"  {tag:<24} dim={r['n_features']:>4} acc={r['acc']:.4f} "
          f"macroF1={r['macro_f1']:.4f} malRecall={r['mal_recall']:.4f} "
          f"malPrec={r['mal_precision']:.4f}", flush=True)
    return r


def main():
    pilot_set = set(os.listdir(PILOT_DIR))
    src_map = {'old_malicious__': ('malicious', FEAT / 'unzip_malicious'),
               'guo_malicious__': ('malicious', FEAT / 'guo_unique_malicious'),
               'old_benign__': ('benign', FEAT / 'unzip_benign'),
               'ext_benign__': ('benign', FEAT / 'external_top_download_benign')}

    print('加载 142 维 / LPEG / PDCG 特征 (pilot 1200)...', flush=True)
    rows, names, labels = [], [], []
    for prefix, (label, d) in src_map.items():
        sub = {n[len(prefix):] for n in pilot_set if n.startswith(prefix)}
        df, fnames = load_features_from_directory(str(d), label)
        keep = [i for i, nm in enumerate(fnames) if nm in sub]
        rows.append(df.iloc[keep])
        names += [fnames[i] for i in keep]
        labels += [label] * len(keep)
    X142 = pd.concat(rows, ignore_index=True).drop(columns=['label'], errors='ignore')
    y = pd.Series(labels)
    graph_names = []
    for n in names:
        for prefix in src_map:
            if f'{prefix}{n}' in pilot_set:
                graph_names.append(f'{prefix}{n}')
                break

    # LPEG 特征
    lg, gy, lhave = [], [], []
    for n, l in zip(graph_names, labels):
        p = GRAPH_DIR / f'{n}.graph.json'
        if p.exists():
            try:
                lg.append(lpeg_features(json.load(open(p)))); gy.append(l); lhave.append(n)
            except Exception:
                pass
    idx_l = [graph_names.index(h) for h in lhave]
    XL = pd.DataFrame(lg).reindex(sorted(pd.DataFrame(lg).columns), axis=1).reset_index(drop=True)

    # PDCG 特征
    pg, phave = [], []
    for n, l in zip(graph_names, labels):
        p = PDCG_DIR / f'{n}.pdcg.json'
        if p.exists():
            try:
                pg.append(pdcg_features(json.load(open(p)))); phave.append(n)
            except Exception:
                pass
    XP = pd.DataFrame(pg).reindex(sorted(pd.DataFrame(pg).columns), axis=1).reset_index(drop=True)

    # 统一对齐 (取 LPEG/PDCG 交集; 三个 DataFrame 按同一 graph 名序列对齐)
    common = sorted(set(lhave) & set(phave))
    row_l = {n: i for i, n in enumerate(lhave)}     # XL 行位置
    row_p = {n: i for i, n in enumerate(phave)}     # XP 行位置
    pos_g = {n: i for i, n in enumerate(graph_names)}  # X142/y 行位置
    XL = XL.iloc[[row_l[n] for n in common]].reset_index(drop=True)
    XP = XP.iloc[[row_p[n] for n in common]].reset_index(drop=True)
    X142 = X142.iloc[[pos_g[n] for n in common]].reset_index(drop=True)
    y = y.iloc[[pos_g[n] for n in common]].reset_index(drop=True)

    # ---- 难例过滤: 恶意中剔除 hasInstallScript == True; 良性全保留 ----
    if 'hasInstallScript' not in X142.columns:
        raise SystemExit('142 特征中未找到 hasInstallScript 列')
    his = X142['hasInstallScript'].astype(str).str.lower().map(
        {'true': 1, '1': 1, 'false': 0, '0': 0})
    mask = ~((y == 'malicious') & (his == 1))
    X142h = X142[mask].reset_index(drop=True)
    XLh = XL[mask].reset_index(drop=True)
    XPh = XP[mask].reset_index(drop=True)
    yh = y[mask].reset_index(drop=True)
    print(f'\n难例子集: {len(yh)} 样本 (恶意 {(yh == "malicious").sum()}, '
          f'良性 {(yh == "benign").sum()}); 剔除带 install script 的恶意包 '
          f'{int((y == "malicious").sum() - (yh == "malicious").sum())} 个', flush=True)

    # R1 的特征: 142 - script_analysis 组
    sa_cols = [c for c in SCRIPT_ANALYSIS_FEATURES if c in X142h.columns]
    X142_noLLM = X142h.drop(columns=sa_cols)

    results = []
    print('\n== 难例子集对比 ==', flush=True)
    results.append(rf_cv(X142h, yh, 'R0_142_full'))
    results.append(rf_cv(X142_noLLM, yh, 'R1_142_noLLM'))
    results.append(rf_cv(pd.concat([X142_noLLM, XPh], axis=1), yh, 'R2_noLLM+PDCG'))
    results.append(rf_cv(pd.concat([X142_noLLM, XLh], axis=1), yh, 'R3_noLLM+LPEG'))
    results.append(rf_cv(pd.concat([X142_noLLM, XPh, XLh], axis=1), yh, 'R5_noLLM+both'))
    results.append(rf_cv(XPh, yh, 'R4a_pdcg_only'))
    results.append(rf_cv(XLh, yh, 'R4b_lpeg_only'))

    # 图特征重要性 (R2 模型)
    clf = RandomForestClassifier(n_estimators=200, class_weight='balanced_subsample',
                                 n_jobs=-1, random_state=RANDOM_STATE)
    Xr2 = pd.concat([X142_noLLM, XPh], axis=1)
    clf.fit(Xr2.fillna(0).values, yh.values)
    imp = sorted(zip(Xr2.columns, clf.feature_importances_), key=lambda x: -x[1])
    top_pdcg = [{'feature': k, 'importance': float(v)} for k, v in imp
                if k.startswith(('p_', 'lp_', 'g_'))][:15]

    with open(OUT / 'hard_subset_results.json', 'w', encoding='utf-8') as f:
        json.dump({'results': results, 'top_graph_features_r2': top_pdcg,
                   'n_excluded_hasInstallScript': int((y == 'malicious').sum()
                                                      - (yh == 'malicious').sum())},
                  f, ensure_ascii=False, indent=2)

    print('\n难例子集上图特征重要性 Top (R2):')
    for t in top_pdcg[:10]:
        print(f"  {t['importance']:.4f}  {t['feature']}")
    print(f'\n结果已写入: {OUT / "hard_subset_results.json"}')


if __name__ == '__main__':
    main()
