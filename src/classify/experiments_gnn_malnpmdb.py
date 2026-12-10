#!/usr/bin/env python3
import os as _os
_REPO = _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
"""RQ5 同口径 GNN 对照: 清洗版 MalnpmDB, GINE 单模型 embedding + TabPFN 10 折.

复用 experiments_gnn_oof 的 to_pyg / GINE; 数据口径与 experiments_rq5_malnpmdb 一致.
"""
import json, sys, time, warnings
from pathlib import Path

import numpy as np
import pandas as pd

warnings.filterwarnings('ignore')
SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
sys.path.insert(0, _REPO + '/src/secg')
from experiments_gnn_oof import to_pyg, GINE, EPOCHS, BATCH, DEVICE, RANDOM_STATE  # noqa: E402
from experiments_pdcg_marked import clean_df  # noqa: E402

BASE = Path(_REPO + '')
GRAPH_DIR = BASE / 'data/lpeg_pilot/pdcg_graphs_malnpmdb'
FEAT = BASE / 'data/features'
META = SCRIPT_DIR / 'results/guo_eval/rf_for_guo_eval.metadata.json'
OUT = SCRIPT_DIR / 'results/guo_eval/rq5_malnpmdb'
RULES = json.load(open(_REPO + '/src/secg/rules.json'))['rules']

import torch  # noqa: E402
from torch_geometric.loader import DataLoader  # noqa: E402
from sklearn.model_selection import StratifiedKFold  # noqa: E402
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score  # noqa: E402

t0 = time.time()
# 1) 与主脚本一致的样本对齐
cols142 = json.load(open(META))['feature_columns']
pkgs, ys, vecs = [], [], []
for d, label in ((FEAT / 'unzip_benign', 0), (FEAT / 'unzip_malicious', 1)):
    for p in sorted(d.glob('*.csv')):
        df = pd.read_csv(p, header=None, names=['f', 'v'])
        s = df.set_index('f')['v']
        s = s[~s.index.duplicated(keep='first')]
        vecs.append(s)
        pkgs.append(p.stem)
        ys.append(label)
X142 = pd.DataFrame(vecs, index=pkgs).reindex(columns=cols142).apply(pd.to_numeric, errors='coerce').fillna(0)
y = pd.Series(ys, index=pkgs)
have = [p for p in X142.index if (GRAPH_DIR / f'{p}.pdcg.json').exists()]
X142, y = X142.loc[have], y.loc[have]
print(f'样本 {len(y)} (恶意 {int(y.sum())})', flush=True)

# 2) PyG 图
datas, gnames = [], []
for n in have:
    try:
        d = to_pyg(json.load(open(GRAPH_DIR / f'{n}.pdcg.json')), RULES)
        if d is None:
            continue
        d.y = torch.tensor([int(y.loc[n])])
        datas.append(d)
        gnames.append(n)
    except Exception as e:
        if len(datas) < 3:
            print('转换失败:', n, str(e)[:60], flush=True)
print(f'PyG 图: {len(datas)} | {time.time()-t0:.0f}s', flush=True)
y_al = y.loc[gnames].reset_index(drop=True)
X_al = clean_df(X142.loc[gnames].reset_index(drop=True))

# 3) 单模型 GINE (80/20 早停) -> 全量 embedding (与 experiments_gnn_oof 相同方案)
from sklearn.model_selection import train_test_split  # noqa: E402
yv = y_al.values
tr_idx, va_idx = train_test_split(range(len(datas)), test_size=0.2,
                                  random_state=RANDOM_STATE, stratify=yv)
torch.manual_seed(RANDOM_STATE)
model = GINE().to(DEVICE)
opt = torch.optim.AdamW(model.parameters(), lr=1e-3, weight_decay=1e-4)
tr_loader = DataLoader([datas[i] for i in tr_idx], batch_size=BATCH, shuffle=True)
va_loader = DataLoader([datas[i] for i in va_idx], batch_size=BATCH, shuffle=False)
best_acc, best_state, bad = 0.0, None, 0
for ep in range(EPOCHS):
    model.train()
    for b in tr_loader:
        b = b.to(DEVICE)
        opt.zero_grad()
        logits = model(b.x, b.edge_index, b.edge_attr, b.batch)
        loss = torch.nn.functional.cross_entropy(logits, b.y)
        loss.backward()
        opt.step()
    model.eval()
    correct = 0
    with torch.no_grad():
        for b in va_loader:
            b = b.to(DEVICE)
            logits = model(b.x, b.edge_index, b.edge_attr, b.batch)
            correct += (logits.argmax(1) == b.y).sum().item()
    va_acc = correct / len(va_idx)
    if va_acc > best_acc:
        best_acc, bad = va_acc, 0
        best_state = {k: v.detach().clone() for k, v in model.state_dict().items()}
    else:
        bad += 1
    if ep % 5 == 0:
        print(f'  epoch {ep}: va_acc={va_acc:.4f} best={best_acc:.4f}', flush=True)
    if bad >= 8:
        break
model.load_state_dict(best_state)
print(f'训练完成 best va_acc={best_acc:.4f} | {time.time()-t0:.0f}s', flush=True)

# 4) 全量 embedding
model.eval()
embs = []
loader = DataLoader(datas, batch_size=256, shuffle=False)
with torch.no_grad():
    for b in loader:
        b = b.to(DEVICE)
        _, e = model(b.x, b.edge_index, b.edge_attr, b.batch, return_emb=True)
        embs.append(e.cpu().numpy())
E = np.vstack(embs)
np.save(OUT / 'gnn_emb_malnpmdb.npy', E)
json.dump(gnames, open(OUT / 'gnn_names_malnpmdb.json', 'w'))

# 5) TabPFN 10 折: 基线 142 与 142+embedding (同 rq5 口径)
from tabpfn import TabPFNClassifier  # noqa: E402
skf = StratifiedKFold(n_splits=10, shuffle=True, random_state=42)
splits = list(skf.split(X_al, y_al))
res = {}
for tag, X in [('B0_142', X_al.to_numpy(dtype=np.float32)),
               ('B0G_142+emb', np.hstack([X_al.to_numpy(dtype=np.float32), E]))]:
    oof = np.zeros(len(y_al))
    for tr, te in splits:
        kw = {'ignore_pretraining_limits': True} if X.shape[1] > 500 else {}
        m = TabPFNClassifier(device='cuda', **kw)
        m.fit(X[tr], y_al.to_numpy()[tr])
        oof[te] = m.predict_proba(X[te])[:, 1]
    p = (oof >= 0.5).astype(int)
    res[tag] = {'tag': tag, 'dim': int(X.shape[1]),
                'acc': round(float(accuracy_score(y_al, p)), 4),
                'macro_f1': round(float(f1_score(y_al, p, average='macro')), 4),
                'mal_recall': round(float(recall_score(y_al, p)), 4),
                'mal_precision': round(float(precision_score(y_al, p)), 4)}
    print(res[tag], flush=True)

doc = json.load(open(OUT / 'rq5_results.json'))
doc['gnn'] = res
json.dump(doc, open(OUT / 'rq5_results.json', 'w'), indent=1, ensure_ascii=False)
print(f'完成, 总用时 {time.time()-t0:.0f}s')
