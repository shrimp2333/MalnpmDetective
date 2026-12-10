#!/usr/bin/env python3
import os as _os
_REPO = _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
"""无泄漏嵌套评估: GINE 嵌入是否真实带来正增益.

每个外层折: GINE 仅在折内训练集训练(内部80/20早停) -> 用同一折模型嵌入
折内训练/测试 -> TabPFN 在嵌入空间训练并预测 -> 折外预测.
配对基线: 同一折的 TabPFN 直接用 142 维原始特征.
无任何跨折信息泄漏.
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

BASE = Path(_REPO + '')
GRAPH_DIR = BASE / 'data/lpeg_pilot/pdcg_graphs_malnpmdb'
FEAT = BASE / 'data/features'
META = SCRIPT_DIR / 'results/guo_eval/rf_for_guo_eval.metadata.json'
OUT = SCRIPT_DIR / 'results/guo_eval/rq5_malnpmdb'

import torch  # noqa: E402
import torch.nn.functional as F  # noqa: E402
from torch_geometric.loader import DataLoader  # noqa: E402
from sklearn.model_selection import StratifiedKFold, train_test_split  # noqa: E402
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score  # noqa: E402
from tabpfn import TabPFNClassifier  # noqa: E402

t0 = time.time()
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

datas, gnames = [], []
for n in have:
    try:
        d = to_pyg(json.load(open(GRAPH_DIR / f'{n}.pdcg.json')), RULES) if (RULES := json.load(open(_REPO + '/src/secg/rules.json'))['rules']) else None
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
X_al = X142.loc[gnames].reset_index(drop=True)
Xraw = X_al.to_numpy(dtype=np.float32)

oof_gnn = np.zeros(len(y_al))
oof_base = np.zeros(len(y_al))
skf = StratifiedKFold(n_splits=10, shuffle=True, random_state=42)
folds = list(skf.split(X_al, y_al))

for k, (tr, te) in enumerate(folds):
    tf = time.time()
    # --- 折内 GINE 训练 (仅用外层训练集, 内部 80/20 早停) ---
    yv = y_al.values[tr]
    itr, iva = train_test_split(tr, test_size=0.2, random_state=RANDOM_STATE, stratify=yv)
    torch.manual_seed(RANDOM_STATE + k)
    model = GINE().to(DEVICE)
    opt = torch.optim.AdamW(model.parameters(), lr=1e-3, weight_decay=1e-4)
    tr_loader = DataLoader([datas[i] for i in itr], batch_size=BATCH, shuffle=True)
    va_loader = DataLoader([datas[i] for i in iva], batch_size=BATCH, shuffle=False)
    best_acc, best_state, bad = 0.0, None, 0
    for ep in range(EPOCHS):
        model.train()
        for b in tr_loader:
            b = b.to(DEVICE)
            opt.zero_grad()
            logits = model(b.x, b.edge_index, b.edge_attr, b.batch)
            loss = F.cross_entropy(logits, b.y)
            loss.backward()
            opt.step()
        model.eval()
        correct = 0
        with torch.no_grad():
            for b in va_loader:
                b = b.to(DEVICE)
                logits = model(b.x, b.edge_index, b.edge_attr, b.batch)
                correct += (logits.argmax(1) == b.y).sum().item()
        va_acc = correct / len(iva)
        if va_acc > best_acc:
            best_acc, bad = va_acc, 0
            best_state = {kk: v.detach().clone() for kk, v in model.state_dict().items()}
        else:
            bad += 1
        if bad >= 6:
            break
    model.load_state_dict(best_state)
    model.eval()

    def embed(idx):
        embs = []
        with torch.no_grad():
            for i in range(0, len(idx), 256):
                batch_ids = idx[i:i+256]
                batch = DataLoader([datas[j] for j in batch_ids], batch_size=256, shuffle=False)
                for b in batch:
                    b = b.to(DEVICE)
                    _, e = model(b.x, b.edge_index, b.edge_attr, b.batch, return_emb=True)
                    embs.append(e.cpu().numpy())
        return np.vstack(embs)

    E_tr, E_te = embed(tr), embed(te)

    # --- 折内 TabPFN: 嵌入 vs 原始142 ---
    m = TabPFNClassifier(device='cuda', ignore_pretraining_limits=True)
    m.fit(E_tr, y_al.values[tr])
    oof_gnn[te] = m.predict_proba(E_te)[:, 1]
    m2 = TabPFNClassifier(device='cuda')
    m2.fit(Xraw[tr], y_al.values[tr])
    oof_base[te] = m2.predict_proba(Xraw[te])[:, 1]
    print(f'fold {k}: gnn_best={best_acc:.4f} 用时 {time.time()-tf:.0f}s', flush=True)

def metrics(oof):
    p = (oof >= 0.5).astype(int)
    return {'acc': round(float(accuracy_score(y_al, p)), 4),
            'macro_f1': round(float(f1_score(y_al, p, average='macro')), 4),
            'mal_recall': round(float(recall_score(y_al, p)), 4),
            'mal_precision': round(float(precision_score(y_al, p)), 4)}

res = {'n': int(len(y_al)), 'n_mal': int(y_al.sum()),
       'base_142_nested': metrics(oof_base), 'gnn_emb_nested': metrics(oof_gnn),
       'per_fold_recall_gain': []}
for k, (tr, te) in enumerate(folds):
    rb = float(((oof_base[te] >= 0.5).astype(int) == y_al.values[te]).mean())
    rg = float(((oof_gnn[te] >= 0.5).astype(int) == y_al.values[te]).mean())
    res['per_fold_recall_gain'].append(round(rg - rb, 4))
json.dump(res, open(OUT / 'gnn_nested_results.json', 'w'), indent=1)
np.save(OUT / 'gnn_nested_oof.npy', np.vstack([oof_base, oof_gnn]))
print(json.dumps(res, indent=1, ensure_ascii=False), flush=True)
print(f'总用时 {time.time()-t0:.0f}s')
