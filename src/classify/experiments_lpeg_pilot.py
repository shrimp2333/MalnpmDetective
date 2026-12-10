#!/usr/bin/env python3
import os as _os
_REPO = _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
"""LPEG pilot: 图统计特征 -> 与 142 维融合对比.

对比 (RF, StratifiedKFold 5折, 同一 1200 包分层抽样):
  B0: 142 维基线
  B1: 142 + 18 图特征
  B2: 仅 18 图特征
"""

import json
import glob
import os
import re
import sys
import time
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

GRAPH_DIR = Path(_REPO + '/data/lpeg_pilot/graphs')
FEAT = Path(_REPO + '/data/features')
OUT = SCRIPT_DIR / 'results' / 'guo_eval' / 'lpeg_pilot'
OUT.mkdir(parents=True, exist_ok=True)
RANDOM_STATE = 42

# ---------------- 图特征 ----------------
SENSITIVE_API_CLASSES = ['NET', 'PROC', 'FS', 'DYN', 'ENC', 'ENV', 'BUILD']


def graph_features(g):
    nodes = {n['id']: n for n in g['nodes']}
    adj = {}
    for e in g['edges']:
        adj.setdefault(e['src'], []).append(e['dst'])

    f = {}
    ntypes = Counter(n['type'] for n in g['nodes'])
    etypes = Counter(e['type'] for e in g['edges'])

    f['g_nodes'] = len(g['nodes'])
    f['g_edges'] = len(g['edges'])
    f['g_files'] = ntypes.get('file', 0)
    f['g_hooks'] = ntypes.get('hook', 0)
    f['g_entries'] = ntypes.get('entry', 0)
    f['g_sinks'] = ntypes.get('sink', 0)
    f['g_api_classes'] = sum(1 for c in SENSITIVE_API_CLASSES if f'api:{c}' in nodes)
    for c in SENSITIVE_API_CLASSES:
        f[f'g_api_{c.lower()}'] = 1 if f'api:{c}' in nodes else 0

    # 边型计数
    for et in ['flows', 'strings', 'triggers', 'imports', 'calls']:
        f[f'g_edge_{et}'] = etypes.get(et, 0)

    # 可达性: 从 hook/entry 出发能到达多少 sink / NET 节点
    def reach_from(start_ids):
        seen, q = set(), deque()
        for s in start_ids:
            if s in nodes:
                q.append(s); seen.add(s)
        while q:
            cur = q.popleft()
            for nxt in adj.get(cur, []):
                if nxt not in seen and nxt in nodes:
                    seen.add(nxt); q.append(nxt)
        return seen

    hooks = [i for i in nodes if nodes[i]['type'] == 'hook']
    entries = [i for i in nodes if nodes[i]['type'] == 'entry']
    reach_h = reach_from(hooks)
    reach_e = reach_from(entries)

    sinks = [i for i in nodes if nodes[i]['type'] == 'sink']
    net_node = [i for i in nodes if nodes[i]['id'] == 'api:NET']
    dyn_node = [i for i in nodes if nodes[i]['id'] == 'api:DYN']

    f['g_hook_to_sink_reach'] = sum(1 for s in sinks if s in reach_h)
    f['g_hook_to_net_reach'] = 1 if (net_node and net_node[0] in reach_h) else 0
    f['g_hook_to_dyn_reach'] = 1 if (dyn_node and dyn_node[0] in reach_h) else 0
    f['g_entry_to_sink_reach'] = sum(1 for s in sinks if s in reach_e)
    f['g_hook_sink_ratio'] = (f['g_hook_to_sink_reach'] / f['g_sinks']) if f['g_sinks'] else 0.0

    # 每文件 API 调用强度
    api_deg = Counter()
    for e in g['edges']:
        if e['type'] == 'calls':
            api_deg[e['src']] += 1
    vals = list(api_deg.values())
    f['g_api_calls_max_file'] = max(vals) if vals else 0
    f['g_api_calls_mean_file'] = float(np.mean(vals)) if vals else 0.0
    f['g_files_with_api'] = len(api_deg)
    f['g_files_with_api_ratio'] = len(api_deg) / f['g_files'] if f['g_files'] else 0.0

    # 可疑 TLD sink 计数 (低信誉 TLD)
    f['g_suspicious_sinks'] = sum(
        1 for n in g['nodes'] if n['type'] == 'sink' and
        re.search(r'\.(xyz|top|click|ru|su|tk|ml|ga|cf|pw|cc|buzz|icu|monster)(/|$)', n['label']))

    # ============ v2: 路径模式特征 (路线 A) ============
    # 每文件触达的 API 类别集合
    file_classes = {}
    for e in g['edges']:
        if e['type'] == 'calls' and e['dst'].startswith('api:'):
            file_classes.setdefault(e['src'], set()).add(e['dst'].split(':')[1])

    def has_combo(reach_set, *classes):
        return int(all(f'api:{c}' in nodes and f'api:{c}' in reach_set for c in classes))

    # hook/entry 出发的标志性行为链组合
    combos_h = [('proc_net', ('PROC', 'NET')), ('env_net', ('ENV', 'NET')),
                ('fs_enc', ('FS', 'ENC')), ('dyn_net', ('DYN', 'NET')),
                ('enc_net', ('ENC', 'NET')), ('dyn', ('DYN',))]
    for name, cs in combos_h:
        f[f'lp_hook_combo_{name}'] = has_combo(reach_h, *cs)
    for name, cs in combos_h[:3]:
        f[f'lp_entry_combo_{name}'] = has_combo(reach_e, *cs)

    # 单文件内的危险组合 (经典 info-stealer 单文件模式)
    f['lp_files_proc_net'] = sum(1 for cs in file_classes.values()
                                 if {'PROC', 'NET'} <= cs)
    f['lp_files_env_net'] = sum(1 for cs in file_classes.values()
                                if {'ENV', 'NET'} <= cs)
    f['lp_files_dyn'] = sum(1 for cs in file_classes.values() if 'DYN' in cs)

    # imports 图最深链 (多层包装)
    file_ids = [i for i in nodes if nodes[i]['type'] == 'file']
    imp_adj = {}
    for e in g['edges']:
        if e['type'] == 'imports':
            imp_adj.setdefault(e['src'], []).append(e['dst'])

    def longest_chain(start, seen=None):
        seen = seen or set()
        best = 1
        for nxt in imp_adj.get(start, []):
            if nxt in seen:
                continue
            best = max(best, 1 + longest_chain(nxt, seen | {nxt}))
        return best

    f['lp_import_depth_max'] = max([longest_chain(s) for s in file_ids], default=0) if file_ids else 0

    # hook 直接触发的文件带敏感调用
    trig_files = {e['dst'] for e in g['edges'] if e['type'] == 'triggers'}
    f['lp_hook_target_with_api'] = sum(1 for tf in trig_files if tf in file_classes)

    # entry 与 hook 指向同一文件 (xdefi 模式)
    entry_labels = {nodes[i]['label'] for i in nodes if nodes[i]['type'] == 'entry'}
    hook_label_files = {os.path.basename(t) for t in trig_files}
    f['lp_entry_hook_same_file'] = int(bool(entry_labels & hook_label_files))

    # 跨文件 sink 共现 (同一 sink 被 >=2 文件 flows)
    sink_files = {}
    for e in g['edges']:
        if e['type'] == 'flows':
            sink_files.setdefault(e['dst'], set()).add(e['src'])
    f['lp_sinks_multi_file'] = sum(1 for s in sink_files.values() if len(s) >= 2)

    # 低信誉 TLD 且被 flows (真实外连意图)
    susp_ids = {n['id'] for n in g['nodes'] if n['type'] == 'sink' and
                re.search(r'\.(xyz|top|click|ru|su|tk|ml|ga|cf|pw|cc|buzz|icu|monster)(/|$)', n['label'])}
    f['lp_suspicious_flowed'] = sum(1 for s in susp_ids if s in sink_files)

    # 多生命周期点
    f['lp_hook_variants'] = int(ntypes.get('hook', 0) >= 3)

    # 反向特征: 有 NET 但无任何 hook (良性库常见)
    f['lp_net_no_hook'] = int(('api:NET' in nodes) and ntypes.get('hook', 0) == 0)

    # hook→sink 最短路径 (2=直接, 3=经一文件, 4+)
    min_len = 99
    for h in hooks:
        # BFS from hook
        dist = {h: 0}
        q = deque([h])
        while q:
            cur = q.popleft()
            if nodes[cur]['type'] == 'sink':
                min_len = min(min_len, dist[cur])
                break
            for nxt in adj.get(cur, []):
                if nxt not in dist and nxt in nodes:
                    dist[nxt] = dist[cur] + 1
                    q.append(nxt)
    f['lp_hook_sink_min_hops'] = min_len if min_len < 99 else 0
    return f


def load_graphs(pkg_names):
    feats, labels, have = [], [], []
    for name, label in pkg_names:
        p = GRAPH_DIR / f'{name}.graph.json'
        if not p.exists():
            continue
        try:
            g = json.load(open(p))
        except Exception:
            continue
        feats.append(graph_features(g))
        labels.append(label)
        have.append(name)
    return pd.DataFrame(feats), pd.Series(labels), have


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
         'mal_recall': float(np.mean(recs)),
         'acc_std': float(np.std(accs)), 'f1_std': float(np.std(f1s))}
    print(f"  {tag:<24} n={r['n']} dim={r['n_features']:>4} "
          f"acc={r['acc']:.4f} macroF1={r['macro_f1']:.4f} malRecall={r['mal_recall']:.4f}", flush=True)
    return r, clf if False else None


def main():
    t0 = time.time()
    print('加载 142 维特征 (pilot 包)...', flush=True)
    pkg_names = []
    for label, d in [('malicious', 'old_malicious'), ('malicious', 'guo_malicious'),
                     ('benign', 'old_benign'), ('benign', 'ext_benign')]:
        pkg_names += [(f, label) for f in os.listdir(
            _REPO + '/data/lpeg_pilot/pilot_packages')
            if f.startswith(d + '__')]
    pilot_set = {n for n, _ in pkg_names}

    # 142 维: 从各源目录按 pilot 名单加载
    base_rows, base_names, base_labels = [], [], []
    src_map = {'old_malicious__': ('malicious', FEAT / 'unzip_malicious'),
               'guo_malicious__': ('malicious', FEAT / 'guo_unique_malicious'),
               'old_benign__': ('benign', FEAT / 'unzip_benign'),
               'ext_benign__': ('benign', FEAT / 'external_top_download_benign')}
    for prefix, (label, d) in src_map.items():
        sub = [n for n in pilot_set if n.startswith(prefix)]
        df, names = load_features_from_directory(str(d), label)
        keep = [i for i, nm in enumerate(names) if nm in {s[len(prefix):] for s in sub}]
        if keep:
            base_rows.append(df.iloc[keep])
            base_names += [names[i] for i in keep]
            base_labels += [label] * len(keep)
    X142 = pd.concat(base_rows, ignore_index=True)
    X142 = X142.drop(columns=['label'], errors='ignore')
    # 按 graph 名对齐 (graph 名 = prefix+pkgver, 142 名 = pkgver)
    prefix_of = {}
    for n in base_names:
        for prefix in src_map:
            pass
    # 直接用顺序对齐: base_names 与 graph 名一一对应
    graph_names = []
    for n in base_names:
        for prefix, (label, _) in src_map.items():
            if f'{prefix}{n}' in pilot_set:
                graph_names.append(f'{prefix}{n}')
                break

    y = pd.Series(base_labels)

    print(f'pilot 样本: {len(y)} (恶意 {(y == "malicious").sum()}, 良性 {(y == "benign").sum()})', flush=True)
    print('加载图特征...', flush=True)
    Xg, gy, have = load_graphs([(n, l) for n, l in zip(graph_names, base_labels)])
    assert list(gy) == list(y) or set(gy) == set(y)
    # 对齐 (have 可能少于全部)
    if len(have) < len(y):
        idx = [graph_names.index(h) for h in have]
        X142 = X142.iloc[idx].reset_index(drop=True)
        y = y.iloc[idx].reset_index(drop=True)
    Xg = Xg.reindex(sorted(Xg.columns), axis=1)

    print(f'图特征样本: {len(Xg)}', flush=True)
    results = []
    print('\n== B0: 142 维基线 ==', flush=True)
    r, _ = rf_cv(X142, y, 'B0_base142'); results.append(r)
    print('== B1: 142 + 图特征 ==', flush=True)
    Xboth = pd.concat([X142.reset_index(drop=True), Xg.reset_index(drop=True)], axis=1)
    r, _ = rf_cv(Xboth, y, 'B1_142+graph'); results.append(r)
    print('== B2: 仅图特征 ==', flush=True)
    r, _ = rf_cv(Xg, y, 'B2_graph_only'); results.append(r)

    # 图特征重要性
    clf = RandomForestClassifier(n_estimators=200, class_weight='balanced_subsample',
                                 n_jobs=-1, random_state=RANDOM_STATE)
    clf.fit(Xboth.fillna(0).values, y.values)
    imp = sorted(zip(Xboth.columns, clf.feature_importances_), key=lambda x: -x[1])
    top = [{'feature': k, 'importance': float(v)} for k, v in imp[:20]]

    with open(OUT / 'pilot_results_v2.json', 'w', encoding='utf-8') as f:
        json.dump({'results': results, 'top_graph_features': top,
                   'elapsed': round(time.time() - t0, 1)}, f, ensure_ascii=False, indent=2)
    print('\nTop 图特征 (B1 随机森林重要性):')
    for t in top[:12]:
        print(f"  {t['importance']:.4f}  {t['feature']}")
    print(f'\n结果已写入: {OUT / "pilot_results_v2.json"} (用时 {time.time()-t0:.0f}s)')


if __name__ == '__main__':
    main()
