#!/usr/bin/env python3
import os as _os
_REPO = _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
"""RQ5 证据仲裁补跑: 基于 A_full_142 折外预测, 修复包名对齐与缺失图容错."""
import json, re
from pathlib import Path

import numpy as np
import pandas as pd

BASE = Path(_REPO + '')
GRAPH_DIR = BASE / 'data/lpeg_pilot/pdcg_graphs_malnpmdb'
FEAT = BASE / 'data/features'
OUT = BASE / 'src/classify/results/guo_eval/rq5_malnpmdb'
RULES = json.load(open(_REPO + '/src/secg/rules.json'))['rules']

# 1) 复现主脚本的特征对齐顺序
marked_map = {}
for line in open(OUT / 'graph_features_cache.jsonl'):
    d = json.loads(line)
    marked_map[d['pkg']] = d

all_pkgs, ys = [], []
for d, label in ((FEAT / 'unzip_benign', 0), (FEAT / 'unzip_malicious', 1)):
    for p in sorted(d.glob('*.csv')):
        all_pkgs.append(p.stem)
        ys.append(label)
pkgs = [p for p in all_pkgs if p in marked_map]          # 与主脚本 have 过滤一致
y = np.array(ys)[[all_pkgs.index(p) for p in pkgs]]

oof_doc = json.load(open(OUT / 'rq5_oof.json'))
oof_full = oof_doc['oof']['A_full_142']
assert len(oof_full) == len(pkgs), (len(oof_full), len(pkgs))
pred = (np.array(oof_full) >= 0.5).astype(int)

# 2) 逐包敏感调用统计（容错缺图）
CATS = ['IG', 'DT', 'DE', 'PE', 'SP']
cat_rules = {}
for r in RULES:
    if r['node_type'] == 'CALL':
        cat_rules.setdefault(r['category'], []).append(re.compile(r['regex']))

def call_cat(label):
    for c in ('IG', 'DT', 'DE', 'PE', 'SP'):
        if any(rx.search(label) for rx in cat_rules.get(c, [])):
            return c
    return None

missing = 0
sens_counts, cat_counts, ncalls = np.zeros(len(pkgs), dtype=int), {}, np.zeros(len(pkgs), dtype=int)
for i, p in enumerate(pkgs):
    gf = GRAPH_DIR / f'{p}.pdcg.json'
    if not gf.exists():
        missing += 1
        cat_counts[p] = {c: 0 for c in CATS}
        continue
    g = json.load(open(gf))
    cnt, cc, nc = 0, {c: 0 for c in CATS}, 0
    for n_ in g['nodes']:
        if n_['type'] == 'CALL':
            nc += 1
            c = call_cat(n_['label'])
            if c:
                cnt += 1
                cc[c] += 1
    sens_counts[i] = cnt
    cat_counts[p] = cc
    ncalls[i] = nc
print(f'缺图(按零敏感处理): {missing}')

is_mal = y
pm = pred == 1
anchor = (sens_counts >= 1) & pm
zeroev = (sens_counts == 0) & pm
is_ben = is_mal == 0
fp_mask, tn_mask = pm & is_ben, (~pm) & is_ben
arb = {
    'n_verdicts_mal': int(pm.sum()),
    'anchor_verdicts': int(anchor.sum()),
    'anchor_true': int(is_mal[anchor].sum()),
    'anchor_precision': round(float(is_mal[anchor].mean()), 4) if anchor.sum() else None,
    'zeroev_verdicts': int(zeroev.sum()),
    'zeroev_true': int(is_mal[zeroev].sum()),
    'zeroev_precision': round(float(is_mal[zeroev].mean()), 4) if zeroev.sum() else None,
    'category_precision': {},
    'fp_total': int(fp_mask.sum()),
    'fp_zero_sens': int((fp_mask & (sens_counts == 0)).sum()),
    'fp_ncalls_median': float(np.median(ncalls[fp_mask])) if fp_mask.sum() else None,
    'tn_ncalls_median': float(np.median(ncalls[tn_mask])) if tn_mask.sum() else None,
    'zeroev_tp_nocode': int((zeroev & (is_mal == 1) & (ncalls == 0)).sum()),
    'zeroev_tp_withcode': int((zeroev & (is_mal == 1) & (ncalls > 0)).sum()),
}
for c in CATS:
    m_ = np.array([cat_counts[p][c] > 0 for p in pkgs]) & pm
    if m_.sum():
        arb['category_precision'][c] = {
            'verdicts': int(m_.sum()), 'true': int(is_mal[m_].sum()),
            'precision': round(float(is_mal[m_].mean()), 4)}

doc = json.load(open(OUT / 'rq5_results.json'))
doc['arbitration'] = arb
json.dump(doc, open(OUT / 'rq5_results.json', 'w'), indent=1, ensure_ascii=False)
print(json.dumps(arb, indent=1, ensure_ascii=False))
