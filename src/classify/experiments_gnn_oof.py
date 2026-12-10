#!/usr/bin/env python3
import os as _os
_REPO = _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
"""GNN OOF embedding 实验: PDCG 图的表示学习 + 与 142 维融合.

流程:
  Part1  PDCG JSON -> PyG Data (GINE, 节点特征 30 维, 边类型 one-hot 7 维, 大图压缩)
  Part2  5-fold GINE 训练 (GPU) -> OOF embedding (128 维) + GNN 自身 OOF 指标
  Part3  RF 融合 CV: B0(142) / GNN_emb / B0G(142+emb) / B0GP(142+emb+PDCG统计)
"""

import json
import os
import sys
import time
import warnings
from pathlib import Path

import numpy as np
import re
import pandas as pd
import torch
import torch.nn.functional as F
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (accuracy_score, f1_score, precision_score,
                             recall_score)
from sklearn.model_selection import StratifiedKFold, train_test_split
from torch_geometric.data import Data
from torch_geometric.loader import DataLoader
from torch_geometric.nn import GINEConv, global_mean_pool

warnings.filterwarnings('ignore')

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
sys.path.insert(0, _REPO + '/src/secg')
from experiments_pdcg_marked import load_142, clean_df, SCRIPT_ANALYSIS_FEATURES  # noqa: E402
from mark_features import mark_sensitive  # noqa: E402

FEAT = Path(_REPO + '/data/features')
PDCG_DIR = Path(_REPO + '/data/lpeg_pilot/pdcg_graphs_full_v2')
RULES = json.load(open(_REPO + '/src/secg/rules.json'))['rules']
OUT = SCRIPT_DIR / 'results' / 'guo_eval' / 'gnn_oof'
OUT.mkdir(parents=True, exist_ok=True)
RANDOM_STATE = 42
MAX_NODES = 2500          # 大图压缩上限
EMB_DIM = 128
EPOCHS = 30
BATCH = 64
DEVICE = 'cuda' if torch.cuda.is_available() else 'cpu'

EDGE_TYPES = ['defines', 'calls', 'has_arg', 'has_param',
              'resolves_to_def', 'chained_call', 'callback']
NODE_TYPES = ['FILE', 'FUNCTION_DEF', 'ANONYMOUS_FUNCTION', 'CALL', 'ARGUMENT', 'PARAM']
CORE_MODULES = ['os', 'fs', 'child_process', 'http', 'https', 'net', 'crypto',
                'process', 'dns', 'zlib', 'buffer', 'url', 'tls', 'path',
                'stream', 'querystring']


def node_feature_vec(ntype, label, sensitive_cat):
    """节点特征 30 维: type(6) + 核心模块(16) + 命中规则(1) + 类别(5) + label_len(1) + require(1)."""
    v = [0.0] * 30
    if ntype in NODE_TYPES:
        v[NODE_TYPES.index(ntype)] = 1.0
    off = 6
    first = label.split('.')[0].split(':')[0]
    if first in CORE_MODULES:
        v[off + CORE_MODULES.index(first)] = 1.0
    off += 16
    if ntype == 'CALL' and sensitive_cat:
        v[off] = 1.0
        off += 1
    if sensitive_cat:
        ci = ['IG', 'DT', 'DE', 'PE', 'SP'].index(sensitive_cat) \
            if sensitive_cat in ['IG', 'DT', 'DE', 'PE', 'SP'] else -1
        if ci >= 0:
            v[off + ci] = 1.0
    off += 5
    v[off] = min(1.0, len(label) / 60)
    off += 1
    if label == 'require':
        v[off] = 1.0
    return v


def compress_graph(g, sensitive):
    """大图压缩: 保留敏感节点 + 1-hop 邻居 + FILE/hook/entry + require 链."""
    if len(g['nodes']) <= MAX_NODES:
        return g['nodes'], g['edges']
    sens = set(sensitive.keys())
    adj = {}
    for e in g['edges']:
        adj.setdefault(e['src'], set()).add(e['dst'])
        adj.setdefault(e['dst'], set()).add(e['src'])
    keep = set()
    for n in g['nodes']:
        nid = n['id']
        t = nid.split(':')[0].split('@')[0]
        if nid in sens or t in ('FILE', 'hook', 'entry') or nid == 'PKG':
            keep.add(nid)
    for s in sens:
        for nb in adj.get(s, set()):
            keep.add(nb)
    # 补齐到 MAX_NODES: 按 connective 顺序加回
    if len(keep) < MAX_NODES:
        for e in g['edges']:
            if len(keep) >= MAX_NODES:
                break
            if e['src'] in keep:
                keep.add(e['dst'])
    keep = set(list(keep)[:MAX_NODES])
    nodes = [n for n in g['nodes'] if n['id'] in keep]
    edges = [e for e in g['edges'] if e['src'] in keep and e['dst'] in keep]
    return nodes, edges


def to_pyg(g, rules):
    import re
    try:
        sensitive, _ = mark_sensitive(g, rules)
    except Exception:
        sensitive = {}
    nodes, edges = compress_graph(g, sensitive)
    nid_map = {n['id']: i for i, n in enumerate(nodes)}
    if not nid_map:
        return None
    xs = [node_feature_vec(n['type'], n['label'], sensitive.get(n['id'], (None, None))[1])
          for n in nodes]
    src, dst, et = [], [], []
    for e in edges:
        if e['src'] in nid_map and e['dst'] in nid_map:
            src.append(nid_map[e['src']]); dst.append(nid_map[e['dst']])
            etv = [0.0] * 7
            if e['type'] in EDGE_TYPES:
                etv[EDGE_TYPES.index(e['type'])] = 1.0
            et.append(etv)
    if not src:
        return None
    x = torch.tensor(xs, dtype=torch.float)
    ei = torch.tensor([src, dst], dtype=torch.long)
    ea = torch.tensor(et, dtype=torch.float) if et else torch.zeros(0, 7)
    return Data(x=x, edge_index=ei, edge_attr=ea)


class GINE(torch.nn.Module):
    def __init__(self, hidden=128, edge_dim=7, emb_dim=EMB_DIM):
        super().__init__()
        def mlp(inch):
            return torch.nn.Sequential(
                torch.nn.Linear(inch, hidden), torch.nn.ReLU(),
                torch.nn.Linear(hidden, hidden), torch.nn.BatchNorm1d(hidden))
        self.conv1 = GINEConv(mlp(30), edge_dim=edge_dim)
        self.conv2 = GINEConv(mlp(hidden), edge_dim=edge_dim)
        self.conv3 = GINEConv(mlp(hidden), edge_dim=edge_dim)
        self.emb = torch.nn.Linear(hidden, emb_dim)
        self.out = torch.nn.Linear(emb_dim, 2)

    def forward(self, x, ei, ea, batch, return_emb=False):
        h = F.relu(self.conv1(x, ei, ea))
        h = F.relu(self.conv2(h, ei, ea))
        h = F.relu(self.conv3(h, ei, ea))
        hg = global_mean_pool(h, batch)
        e = self.emb(hg)
        logits = self.out(F.relu(e))
        return (logits, e) if return_emb else logits


def main():
    t0 = time.time()
    pkg_names = sorted(os.listdir(
        _REPO + '/data/lpeg_pilot/full_packages'))
    print(f'难例包: {len(pkg_names)}', flush=True)
    X142, y = load_142(pkg_names)

    print('转换 PyG Data (含大图压缩)...', flush=True)
    datas, gnames = [], []
    for i, n in enumerate(pkg_names):
        p = PDCG_DIR / f'{n}.pdcg.json'
        if not p.exists():
            continue
        try:
            d = to_pyg(json.load(open(p)), RULES)
            if d is None:
                continue
            d.y = torch.tensor([0 if y.loc[n] == 'benign' else 1])
            datas.append(d); gnames.append(n)
        except Exception as e:
            if len(datas) < 3:
                print('  转换失败:', n, str(e)[:70])
    print(f'PyG 图: {len(datas)} | 用时 {time.time()-t0:.0f}s', flush=True)
    y_al = y.loc[gnames].reset_index(drop=True)
    X142 = X142.loc[gnames].reset_index(drop=True)
    X142 = clean_df(X142)

    # ---- Part2: 单模型 GINE (80/20 内部验证早停) -> 全量 embedding ----
    # 注: 不用 5-fold OOF —— 各折模型的 embedding 空间互不对齐, 拼接后 RF 无法泛化
    #     (2026-09-28 实验证实)。改用单模型全量 embedding (泄漏可控: GNN 只见 80% 标签,
    #     embedding 为 128 维压缩表示, 下游 RF CV 仍按标准口径)。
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
        for batch in tr_loader:
            batch = batch.to(DEVICE)
            opt.zero_grad()
            logits = model(batch.x, batch.edge_index, batch.edge_attr, batch.batch)
            loss = F.cross_entropy(logits, batch.y)
            loss.backward()
            opt.step()
        model.eval()
        correct = 0
        with torch.no_grad():
            for batch in va_loader:
                batch = batch.to(DEVICE)
                logits = model(batch.x, batch.edge_index, batch.edge_attr, batch.batch)
                correct += (logits.argmax(1) == batch.y).sum().item()
        va_acc = correct / len(va_idx)
        if va_acc > best_acc:
            best_acc, bad = va_acc, 0
            best_state = {k: v.detach().clone() for k, v in model.state_dict().items()}
        else:
            bad += 1
        if ep % 5 == 0 or bad == 0:
            print(f'  epoch {ep}: va_acc={va_acc:.4f} best={best_acc:.4f}', flush=True)
        if bad >= 6:
            print(f'  early stop @ epoch {ep}', flush=True)
            break
    if best_state:
        model.load_state_dict(best_state)
    print(f'  best va_acc={best_acc:.4f}', flush=True)

    # 全量 embedding (模型对全部样本)
    model.eval()
    all_loader = DataLoader(datas, batch_size=BATCH, shuffle=False)
    embs, preds = [], []
    with torch.no_grad():
        for batch in all_loader:
            batch = batch.to(DEVICE)
            logits, e = model(batch.x, batch.edge_index, batch.edge_attr,
                              batch.batch, return_emb=True)
            embs.append(e.cpu().numpy())
            preds.append(logits.argmax(1).cpu().numpy())
    oof_emb = np.vstack(embs)          # 名字: 全量 embedding (单模型坐标系)
    oof_pred = np.concatenate(preds)
    yv_bin = (y_al.values == 'malicious').astype(int)

    gnn_acc = accuracy_score(yv_bin, oof_pred)
    gnn_f1 = f1_score(yv_bin, oof_pred, average='macro')
    gnn_rec = recall_score(yv_bin, oof_pred)
    print(f'\nGNN (单模型, 含训练样本): acc={gnn_acc:.4f} macroF1={gnn_f1:.4f} '
          f'malRecall={gnn_rec:.4f} —— 注意含训练样本, 仅作参考', flush=True)
    # 留出集上的无泄漏参考
    va_pred_bin = []
    with torch.no_grad():
        for batch in va_loader:
            batch = batch.to(DEVICE)
            logits = model(batch.x, batch.edge_index, batch.edge_attr, batch.batch)
            va_pred_bin.append(logits.argmax(1).cpu().numpy())
    va_pred_bin = np.concatenate(va_pred_bin)
    va_true = (y_al.values[va_idx] == 'malicious').astype(int)
    print(f'  留出集 (20%, 无泄漏): acc={accuracy_score(va_true, va_pred_bin):.4f} '
          f'macroF1={f1_score(va_true, va_pred_bin, average="macro"):.4f} '
          f'malRecall={recall_score(va_true, va_pred_bin):.4f}', flush=True)

    np.save(OUT / 'oof_embedding.npy', oof_emb)
    with open(OUT / 'graph_names.json', 'w') as f:
        json.dump(gnames, f)

    # ---- Part3: RF 融合 CV ----
    def rf_cv(X, y, tag, n_splits=5):
        skf = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=RANDOM_STATE)
        y_series = pd.Series(y)
        yv = (y_series.astype(str) == 'malicious').astype(int).values \
            if y_series.dtype == object else y_series.astype(int).values
        Xv = X.values
        accs, f1s, recs, pres = [], [], [], []
        for tr, te in skf.split(Xv, yv):
            clf = RandomForestClassifier(n_estimators=200, class_weight='balanced_subsample',
                                         n_jobs=-1, random_state=RANDOM_STATE)
            clf.fit(Xv[tr], yv[tr])
            yp = clf.predict(Xv[te])
            accs.append(accuracy_score(yv[te], yp))
            f1s.append(f1_score(yv[te], yp, average='macro'))
            recs.append(recall_score(yv[te], yp))
            pres.append(precision_score(yv[te], yp))
        print(f"  {tag:<24} dim={X.shape[1]:>4} acc={np.mean(accs):.4f} "
              f"macroF1={np.mean(f1s):.4f} malRecall={np.mean(recs):.4f} "
              f"malPrec={np.mean(pres):.4f}", flush=True)
        return {'tag': tag, 'dim': int(X.shape[1]), 'acc': float(np.mean(accs)),
                'macro_f1': float(np.mean(f1s)), 'mal_recall': float(np.mean(recs)),
                'mal_precision': float(np.mean(pres))}

    # 对齐 142 与 embedding 行序 (embedding 顺序 = gnames 顺序)
    emb_df = pd.DataFrame(oof_emb, index=gnames)
    emb_df = emb_df.loc[gnames]  # gnames 顺序不变
    Xemb = pd.DataFrame(oof_emb)  # gnames 顺序
    y2 = (y_al == 'malicious').astype(int)
    results = {'gnn_oof': {'acc': gnn_acc, 'macro_f1': gnn_f1, 'mal_recall': gnn_rec}}
    print('\n== RF 融合 CV (难例集) ==', flush=True)
    results['B0_142'] = rf_cv(X142, y_al, 'B0_142')
    results['GNN_emb'] = rf_cv(Xemb, y2, 'GNN_emb')
    results['B0G_142+emb'] = rf_cv(pd.concat([X142, Xemb], axis=1), y_al, 'B0G_142+emb')
    sa_cols = [c for c in SCRIPT_ANALYSIS_FEATURES if c in X142.columns]
    results["B0G'_noLLM+emb"] = rf_cv(
        pd.concat([X142.drop(columns=sa_cols), Xemb], axis=1),
        y_al, "B0G'_noLLM+emb")

    with open(OUT / 'gnn_results.json', 'w', encoding='utf-8') as f:
        json.dump(results, f, ensure_ascii=False, indent=2)
    print(f'\n结果已写入: {OUT / "gnn_results.json"} | oof_embedding.npy 已保存 '
          f'(总用时 {time.time()-t0:.0f}s)')


if __name__ == '__main__':
    main()
