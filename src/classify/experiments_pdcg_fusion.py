#!/usr/bin/env python3
import os as _os
_REPO = _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
"""PDCG 图统计特征融合实验: 回答"细粒度参数化图 vs 粗粒度证据图 (LPEG) 的融合增益对比".

对同一 1200 包 pilot 抽样 (RF, StratifiedKFold 5 折):
  B0   : 142 维基线
  B0P  : 142 + PDCG 特征 (~31 维, 参数化/生命周期/结构)
  B0L  : 142 + LPEG 特征 (~29 维, 粗粒度证据图)
  B0PL : 142 + PDCG + LPEG
  P    : 仅 PDCG 特征
  L    : 仅 LPEG 特征
"""

import json
import os
import re
import sys
import warnings
from collections import Counter, deque
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, f1_score, recall_score
from sklearn.model_selection import StratifiedKFold

warnings.filterwarnings('ignore')

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from classify import load_features_from_directory  # noqa: E402
from experiments_lpeg_pilot import graph_features as lpeg_features, GRAPH_DIR  # noqa: E402

PDCG_DIR = Path(_REPO + '/data/lpeg_pilot/pdcg_graphs')
PILOT_DIR = _REPO + '/data/lpeg_pilot/pilot_packages'
FEAT = Path(_REPO + '/data/features')
OUT = SCRIPT_DIR / 'results' / 'guo_eval' / 'pdcg_fusion'
OUT.mkdir(parents=True, exist_ok=True)
RANDOM_STATE = 42

URL_RE = re.compile(r'\bhttps?://', re.I)
IP_RE = re.compile(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b')
B64_RE = re.compile(r'^[A-Za-z0-9+/=]{24,}$')
PATH_RE = re.compile(r'(^/|\./|\.\./|/etc/|\.ssh|\.aws|/home/|/tmp/|\\\\)')


def pdcg_features(g):
    nodes = {n['id']: n for n in g['nodes']}
    ntypes = Counter(n['type'] for n in g['nodes'])
    etypes = Counter(e['type'] for e in g['edges'])
    adj = {}
    for e in g['edges']:
        adj.setdefault(e['src'], set()).add(e['dst'])
        adj.setdefault(e['dst'], set()).add(e['src'])

    f = {}
    # ---- 规模与构成 (7) ----
    f['p_nodes'] = len(g['nodes'])
    f['p_edges'] = len(g['edges'])
    f['p_calls'] = ntypes.get('CALL', 0)
    f['p_args'] = ntypes.get('ARGUMENT', 0)
    f['p_fdef'] = ntypes.get('FUNCTION_DEF', 0)
    f['p_anon'] = ntypes.get('ANONYMOUS_FUNCTION', 0)
    f['p_files'] = ntypes.get('FILE', 0)

    # ---- 参数化语义 (9) ----
    args = [n['label'] for n in g['nodes'] if n['type'] == 'ARGUMENT']
    f['p_arg_mean_per_call'] = round(len(args) / max(1, ntypes.get('CALL', 0)), 3)
    call_arg = Counter(e['src'] for e in g['edges'] if e['type'] == 'has_arg')
    f['p_arg_max_per_call'] = max(call_arg.values()) if call_arg else 0
    f['p_arg_url'] = sum(1 for a in args if URL_RE.search(a))
    f['p_arg_ip'] = sum(1 for a in args if IP_RE.search(a))
    f['p_arg_b64like'] = sum(1 for a in args if B64_RE.match(a))
    f['p_arg_concat'] = sum(1 for a in args if '+' in a)
    f['p_arg_pathlike'] = sum(1 for a in args if PATH_RE.search(a))
    f['p_arg_numeric'] = sum(1 for a in args if a.isdigit())
    f['p_arg_entropy_mean'] = round(float(np.mean([
        -sum((c / len(a)) ** 2 for c in Counter(a).values()) for a in args if len(a) >= 8
    ] or [0.0])), 3)

    # ---- 链式与回调 (4) ----
    chain_adj = {}
    for e in g['edges']:
        if e['type'] == 'chained_call':
            chain_adj.setdefault(e['src'], []).append(e['dst'])
    max_chain = 0
    for s in list(chain_adj):
        seen, q = {s}, deque([(s, 1)])
        while q:
            cur, d = q.popleft()
            max_chain = max(max_chain, d)
            for nxt in chain_adj.get(cur, []):
                if nxt not in seen:
                    seen.add(nxt); q.append((nxt, d + 1))
    f['p_chained_calls'] = etypes.get('chained_call', 0)
    f['p_max_chain_len'] = max_chain
    f['p_callbacks'] = etypes.get('callback', 0)
    f['p_anon_per_file'] = round(f['p_anon'] / max(1, f['p_files']), 3)

    # ---- 解析 (3) ----
    f['p_resolves'] = etypes.get('resolves_to_def', 0)
    f['p_unresolved_ratio'] = round(
        (f['p_calls'] - f['p_resolves']) / max(1, f['p_calls']), 3)
    f['p_fdef_per_file'] = round(f['p_fdef'] / max(1, f['p_files']), 3)

    # ---- 生命周期 (3) ----
    lc_files = [i for i in nodes if nodes[i]['type'] == 'FILE'
                and nodes[i]['label'].startswith('__lifecycle__')]
    lc_set = set(lc_files) | {i for i in nodes if i.startswith(('hook:', 'entry:'))}
    f['p_lifecycle_files'] = len(lc_files)
    f['p_lifecycle_calls'] = sum(1 for e in g['edges'] if e['type'] == 'calls' and e['src'] in lc_set)
    f['p_lifecycle_url_args'] = sum(1 for e in g['edges']
                                    if e['type'] == 'has_arg' and e['src'].startswith(('CALL@',))
                                    and URL_RE.search(nodes.get(e['dst'], {}).get('label', ''))
                                    and nodes[e['src']]['label'] == 'spawn')

    # ---- 结构 (5) ----
    # 弱连通分量 (无向)
    und = {}
    for e in g['edges']:
        und.setdefault(e['src'], set()).add(e['dst'])
        und.setdefault(e['dst'], set()).add(e['src'])
    seen, comps = set(), []
    for nid in nodes:
        if nid in seen:
            continue
        comp, q = set(), deque([nid])
        seen.add(nid)
        while q:
            cur = q.popleft()
            comp.add(cur)
            for nxt in und.get(cur, []):
                if nxt not in seen:
                    seen.add(nxt); q.append(nxt)
        comps.append(comp)
    f['p_weak_components'] = len(comps)
    f['p_max_wcc_ratio'] = round(max((len(c) for c in comps), default=0) / max(1, len(g['nodes'])), 3)
    f['p_density'] = round(len(g['edges']) / max(1, len(g['nodes']) * (len(g['nodes']) - 1)), 5)
    f['p_calls_per_node'] = round(f['p_calls'] / max(1, len(g['nodes'])), 3)
    # 文件级汇聚度: 被最多文件 requires 的外部模块 ARGUMENT (模块多样性)
    req_args = [n['label'] for n in g['nodes'] if n['type'] == 'ARGUMENT'
                and n['label'] in ('os', 'fs', 'child_process', 'http', 'https',
                                   'net', 'crypto', 'process', 'dns', 'vm')]
    f['p_core_module_args'] = len(req_args)
    return f


def rf_cv(X, y, tag, n_splits=5):
    skf = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=RANDOM_STATE)
    Xv, yv = X.fillna(0).values, y.values
    accs, f1s, recs = [], [], []
    for tr, te in skf.split(Xv, yv):
        clf = RandomForestClassifier(n_estimators=200, class_weight='balanced_subsample',
                                     n_jobs=-1, random_state=RANDOM_STATE)
        clf.fit(Xv[tr], yv[tr])
        yp = clf.predict(Xv[te])
        accs.append(accuracy_score(yv[te], yp))
        f1s.append(f1_score(yv[te], yp, average='macro'))
        recs.append(recall_score(yv[te], yp, pos_label='malicious'))
    r = {'tag': tag, 'n': int(len(yv)), 'n_features': int(X.shape[1]),
         'acc': float(np.mean(accs)), 'macro_f1': float(np.mean(f1s)),
         'mal_recall': float(np.mean(recs))}
    print(f"  {tag:<22} dim={r['n_features']:>4} acc={r['acc']:.4f} "
          f"macroF1={r['macro_f1']:.4f} malRecall={r['mal_recall']:.4f}", flush=True)
    return r


def main():
    t0 = time.time() if (time := __import__('time')) else None
    pilot_set = set(os.listdir(PILOT_DIR))
    src_map = {'old_malicious__': ('malicious', FEAT / 'unzip_malicious'),
               'guo_malicious__': ('malicious', FEAT / 'guo_unique_malicious'),
               'old_benign__': ('benign', FEAT / 'unzip_benign'),
               'ext_benign__': ('benign', FEAT / 'external_top_download_benign')}

    print('加载 142 维与 LPEG 图特征 (pilot)...', flush=True)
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
    XL = pd.DataFrame(lg)
    idx = [graph_names.index(h) for h in lhave]
    X142 = X142.iloc[idx].reset_index(drop=True); y = y.iloc[idx].reset_index(drop=True)
    graph_names = [graph_names[i] for i in idx]
    XL = XL.reindex(sorted(XL.columns), axis=1).reset_index(drop=True)

    # PDCG 特征
    print('加载 PDCG 特征...', flush=True)
    pg, phave = [], []
    for n in graph_names:
        p = PDCG_DIR / f'{n}.pdcg.json'
        if p.exists():
            try:
                pg.append(pdcg_features(json.load(open(p)))); phave.append(n)
            except Exception as e:
                print('  pdcg 特征失败:', n, str(e)[:60])
    keep_idx = [graph_names.index(h) for h in phave]
    X142 = X142.iloc[keep_idx].reset_index(drop=True)
    y = y.iloc[keep_idx].reset_index(drop=True)
    XL = XL.iloc[keep_idx].reset_index(drop=True)
    XP = pd.DataFrame(pg)
    XP = XP.reindex(sorted(XP.columns), axis=1).reset_index(drop=True)
    print(f'样本: {len(y)} (恶意 {(y == "malicious").sum()}) | PDCG 特征 {XP.shape[1]} 维 | LPEG 特征 {XL.shape[1]} 维', flush=True)

    results = []
    print('\n== 对比实验 ==', flush=True)
    results.append(rf_cv(X142, y, 'B0_142'))
    results.append(rf_cv(pd.concat([X142, XP], axis=1), y, 'B0P_142+PDCG'))
    results.append(rf_cv(pd.concat([X142, XL], axis=1), y, 'B0L_142+LPEG'))
    results.append(rf_cv(pd.concat([X142, XP, XL], axis=1), y, 'B0PL_142+PDCG+LPEG'))
    results.append(rf_cv(XP, y, 'P_pdcg_only'))
    results.append(rf_cv(XL, y, 'L_lpeg_only'))

    # PDCG 特征重要性
    clf = RandomForestClassifier(n_estimators=200, class_weight='balanced_subsample',
                                 n_jobs=-1, random_state=RANDOM_STATE)
    Xall = pd.concat([X142, XP], axis=1)
    clf.fit(Xall.fillna(0).values, y.values)
    imp = sorted(zip(Xall.columns, clf.feature_importances_), key=lambda x: -x[1])
    top = [{'feature': k, 'importance': float(v)} for k, v in imp[:25]]

    with open(OUT / 'pdcg_fusion_results.json', 'w', encoding='utf-8') as f:
        json.dump({'results': results, 'top_features': top}, f, ensure_ascii=False, indent=2)

    print('\nTop 特征 (142+PDCG 模型):')
    for t in top[:14]:
        print(f"  {t['importance']:.4f}  {t['feature']}")
    print(f'\n结果已写入: {OUT / "pdcg_fusion_results.json"}')


if __name__ == '__main__':
    main()
