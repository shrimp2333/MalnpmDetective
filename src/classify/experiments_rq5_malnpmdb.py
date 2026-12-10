#!/usr/bin/env python3
import os as _os
_REPO = _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
"""RQ5 同口径重跑: 清洗版 MalnpmDB 6501 样本, TabPFN 10 折（与 RQ1-RQ4 一致）.

行设置:
  A full_142            完整 142 维
  B no_llm_138          142 - script_analysis(4)
  C no_llm+marked_578   138 + PDCG 标记特征(440)
  D full+marked+v3_620  142 + 标记(440) + 结构(38)
  E graph_only_478      440 + 38

证据仲裁: 使用 A 行的折外预测, 按图中是否存在敏感调用划分.
"""
import json, sys, time, warnings
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import (accuracy_score, f1_score, precision_score,
                             recall_score)
from sklearn.model_selection import StratifiedKFold

warnings.filterwarnings('ignore')

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
sys.path.insert(0, _REPO + '/src/secg')
from mark_features import mark_and_features, mark_sensitive  # noqa: E402
from structural_features import v3_features  # noqa: E402

BASE = Path(_REPO + '')
GRAPH_DIR = BASE / 'data/lpeg_pilot/pdcg_graphs_malnpmdb'
FEAT = BASE / 'data/features'
META = SCRIPT_DIR / 'results/guo_eval/rf_for_guo_eval.metadata.json'
OUT = SCRIPT_DIR / 'results/guo_eval/rq5_malnpmdb'
OUT.mkdir(parents=True, exist_ok=True)
RULES = json.load(open(_REPO + '/src/secg/rules.json'))['rules']
SEED = 42

# ---------- 特征缓存 ----------
CACHE = OUT / 'graph_features_cache.jsonl'
if CACHE.exists():
    print('特征缓存已存在, 跳过计算')
else:
    print('计算图特征...')
    t0 = time.time()
    n = 0
    with open(CACHE, 'w') as fh:
        for gi, gf in enumerate(sorted(GRAPH_DIR.glob('*.pdcg.json'))):
            name = gf.name[:-len('.pdcg.json')]
            try:
                g = json.load(open(gf))
                marked, sensitive = mark_and_features(g, RULES)   # 规则 + 27 结构; 返回 (feats, sensitive)
                v3 = v3_features(g, sensitive)                    # 38 结构模式
            except Exception as e:
                print('特征失败:', name, str(e)[:80])
                continue
            rec = {'pkg': name,
                   'marked': {k: float(v) for k, v in marked.items()},
                   'v3': {k: float(v) for k, v in v3.items()}}
            fh.write(json.dumps(rec) + '\n')
            n += 1
            if n % 1000 == 0:
                print(f'  {n}  {time.time()-t0:.0f}s')
    print(f'特征缓存完成: {n} 包, {time.time()-t0:.0f}s')

marked_map, v3_map = {}, {}
for line in open(CACHE):
    d = json.loads(line)
    marked_map[d['pkg']] = d['marked']
    v3_map[d['pkg']] = d['v3']

# ---------- 142 维特征 ----------
cols142 = json.load(open(META))['feature_columns']
DROP_LLM = [c for c in ['hasMaliciousScript', 'hasInstallScript', 'packageJSONRiskScore',
                        'potentialTyposquattingPacName', 'hasSuspiciousPackageJson'] if c in cols142]

def load142(pkg):
    for d in (FEAT / 'unzip_benign', FEAT / 'unzip_malicious'):
        p = d / f'{pkg}.csv'
        if p.exists():
            df = pd.read_csv(p, header=None, names=['f', 'v'])
            s = df.set_index('f')['v']
            s = s[~s.index.duplicated(keep='first')]
            return s
    return None

pkgs, ys = [], []
vecs = []
for d in (FEAT / 'unzip_benign', FEAT / 'unzip_malicious'):
    label = 0 if d.name.endswith('benign') else 1
    for p in sorted(d.glob('*.csv')):
        s = load142(p.stem)
        if s is None:
            continue
        vecs.append(s)
        pkgs.append(p.stem)
        ys.append(label)
X142 = pd.DataFrame(vecs, index=pkgs)
X142 = X142.reindex(columns=cols142)          # 对齐到规范 142 列
y = pd.Series(ys, index=pkgs)
X142 = X142.apply(pd.to_numeric, errors='coerce').fillna(0)
# 仅保留有图的包
have = [p for p in X142.index if p in marked_map]
X142 = X142.loc[have]
y = y.loc[have]
print(f'样本: {len(y)} (恶意 {int(y.sum())}), 缺图/缺特征: {len(vecs)-len(have)}')

def mat(df):
    return df.to_numpy(dtype=np.float32)

# 组装各行
marked_df = pd.DataFrame.from_dict(marked_map, orient='index').reindex(X142.index).fillna(0)
v3_df = pd.DataFrame.from_dict(v3_map, orient='index').reindex(X142.index).fillna(0)
settings = {
    'A_full_142': X142.copy(),
    'B_no_llm_138': X142.drop(columns=DROP_LLM),
    'C_no_llm+marked_578': pd.concat([X142.drop(columns=DROP_LLM), marked_df], axis=1),
    'D_full+marked+v3_620': pd.concat([X142, marked_df, v3_df], axis=1),
    'E_graph_only': pd.concat([marked_df, v3_df], axis=1),
}
for k, df in settings.items():
    print(k, df.shape)

# ---------- TabPFN 10 折 ----------
from tabpfn import TabPFNClassifier  # noqa: E402

skf = StratifiedKFold(n_splits=10, shuffle=True, random_state=SEED)
splits = list(skf.split(X142, y))
results, oof_store = {}, {}

for name, df in settings.items():
    X = mat(df)
    oof = np.zeros(len(y))
    t0 = time.time()
    for tr, te in splits:
        kw = {}
        if X.shape[1] > 500:
            kw['ignore_pretraining_limits'] = True
        m = TabPFNClassifier(device='cuda', **kw)
        m.fit(X[tr], y.to_numpy()[tr])
        oof[te] = m.predict_proba(X[te])[:, 1]
    pred = (oof >= 0.5).astype(int)
    r = {'tag': name, 'n': int(len(y)), 'n_mal': int(y.sum()), 'n_features': int(X.shape[1]),
         'acc': round(float(accuracy_score(y, pred)), 4),
         'macro_f1': round(float(f1_score(y, pred, average='macro')), 4),
         'mal_recall': round(float(recall_score(y, pred)), 4),
         'mal_precision': round(float(precision_score(y, pred)), 4),
         'seconds': round(time.time() - t0, 1)}
    results[name] = r
    oof_store[name] = oof.tolist()
    json.dump({'results': results}, open(OUT / 'rq5_results.json', 'w'), indent=1)
    print(name, r)

json.dump({'results': results, 'oof': oof_store, 'pkgs': pkgs, 'y': y.tolist()},
          open(OUT / 'rq5_oof.json', 'w'))

# ---------- 证据仲裁（基于 A 行折外预测）----------
oof = np.array(oof_store['A_full_142'])
pred = (oof >= 0.5).astype(int)
# 仲裁需要逐包敏感调用数与分类别计数, 特征缓存中无此粒度 —— 重扫图精确统计
CATS = ['IG', 'DT', 'DE', 'PE', 'SP']
import re as _re
cat_rules = {}
for r in RULES:
    if r['node_type'] == 'CALL':
        cat_rules.setdefault(r['category'], []).append(_re.compile(r['regex']))
_cc_cache = {}
def call_cat(label):
    for c in ('IG', 'DT', 'DE', 'PE', 'SP'):
        if any(rx.search(label) for rx in cat_rules.get(c, [])):
            return c
    return None

sens_counts, cat_counts, ncalls = {}, {}, {}
for i, p in enumerate(pkgs):
    g = json.load(open(GRAPH_DIR / f'{p}.pdcg.json'))
    cnt, cc, nc = 0, {c: 0 for c in CATS}, 0
    for n_ in g['nodes']:
        if n_['type'] == 'CALL':
            nc += 1
            c = call_cat(n_['label'])
            if c:
                cnt += 1
                cc[c] += 1
    sens_counts[p] = cnt
    cat_counts[p] = cc
    ncalls[p] = nc
    if (i + 1) % 1000 == 0:
        print(f'仲裁扫描 {i+1}/{len(pkgs)}')

st = np.array([sens_counts[p] for p in pkgs])
nc_arr = np.array([ncalls[p] for p in pkgs])
is_mal = y.to_numpy()
pm = pred == 1
anchor = (st >= 1) & pm
zeroev = (st == 0) & pm
is_ben = is_mal == 0
fp_mask = pm & is_ben
tn_mask = (~pm) & is_ben
arb = {
    'n_verdicts_mal': int(pm.sum()),
    'anchor_verdicts': int(anchor.sum()),
    'anchor_true': int((is_mal[anchor] == 1).sum()),
    'anchor_precision': round(float((is_mal[anchor] == 1).mean()), 4),
    'zeroev_verdicts': int(zeroev.sum()),
    'zeroev_true': int((is_mal[zeroev] == 1).sum()),
    'zeroev_precision': round(float((is_mal[zeroev] == 1).mean()), 4),
    'category_precision': {},
    'fp_total': int(fp_mask.sum()),
    'fp_zero_sens': int((fp_mask & (st == 0)).sum()),
    'fp_ncalls_median': float(np.median(nc_arr[fp_mask])) if fp_mask.sum() else None,
    'tn_ncalls_median': float(np.median(nc_arr[tn_mask])) if tn_mask.sum() else None,
    'zeroev_tp_nocode': int((zeroev & (is_mal == 1) & (nc_arr == 0)).sum()),
    'zeroev_tp_withcode': int((zeroev & (is_mal == 1) & (nc_arr > 0)).sum()),
}
for c in CATS:
    m_ = np.array([cat_counts[p][c] > 0 for p in pkgs]) & pm
    if m_.sum():
        arb['category_precision'][c] = {
            'verdicts': int(m_.sum()),
            'true': int((is_mal[m_] == 1).sum()),
            'precision': round(float((is_mal[m_] == 1).mean()), 4),
        }
json.dump({'results': results, 'arbitration': arb},
          open(OUT / 'rq5_results.json', 'w'), indent=1, ensure_ascii=False)
print('\n=== 汇总 ===')
for k, r in results.items():
    print(r)
print(json.dumps(arb, indent=1, ensure_ascii=False))
