#!/usr/bin/env python3
import os as _os
_REPO = _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
"""PDCG v3: 结构模式特征 (路线 A 深化) —— 编码"关系"而非"计数".

核心思想 (用户洞察): 良性包也调用敏感 API; 判别信号是敏感 API 与
生命周期入口 / 数据终点之间的"连接结构", 而非敏感节点的数量.

v3 特征 (在 PDCG 敏感标记之上, ~24 维):
  A. 类别对结构关联: 敏感类别对 (A,B) 在图上的行为可达性 + 最短跳数
  B. 生命周期骨架: hook/entry 可达的敏感类别组合 (PDCG 版)
  C. 数据流模式: 拼接/编码参数流入 NET、PARAM 直接流入 NET (外传函数模式)
  D. 跨文件结构: 敏感类别对的同文件 vs 跨文件共现
  E. 归一化: 所有计数按包规模归一

对比 (难例全量, RF 5 折):
  R1  : 142 无 LLM (基线)
  R2v2: R1 + PDCG 标记统计 (31, 上轮负结果对照)
  R3v3: R1 + PDCG 标记统计 + v3 结构模式
  R3v3o: 仅 v3 结构模式 + 标记统计 (无 142)
"""

import json
import re
import os
import sys
import time
import warnings
from collections import Counter, deque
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
PDCG_DIR = Path(_REPO + '/data/lpeg_pilot/pdcg_graphs_full_v2')
RULES = json.load(open(_REPO + '/src/secg/rules.json'))['rules']
OUT = SCRIPT_DIR / 'results' / 'guo_eval' / 'pdcg_v3'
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

CATS = ['IG', 'DT', 'DE', 'PE', 'SP']
# 关键类别对 (恶意行为链的典型组合)
KEY_PAIRS = [('IG', 'DT'), ('IG', 'PE'), ('DT', 'PE'), ('DE', 'DT'),
             ('IG', 'DE'), ('PE', 'DT'), ('DE', 'PE'), ('IG', 'IG')]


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


def v3_features(g, sensitive):
    """结构模式特征: 编码敏感类别间的连接关系."""
    nodes = {n['id']: n for n in g['nodes']}
    f = {}

    # 敏感类别 -> 节点 id 集合
    cat_nodes = {}
    for nid, (rid, cat) in sensitive.items():
        if nid in nodes:
            cat_nodes.setdefault(cat, set()).add(nid)

    # 无向邻接 (跳过 FILE 宿主节点? 保留: 结构路径可经过 FILE)
    und = {}
    for e in g['edges']:
        und.setdefault(e['src'], set()).add(e['dst'])
        und.setdefault(e['dst'], set()).add(e['src'])

    def multi_source_bfs(sources):
        """返回 {node: dist} 从多个源同时 BFS."""
        dist = {}
        q = deque()
        for s in sources:
            if s in nodes and s not in dist:
                dist[s] = 0
                q.append(s)
        while q:
            cur = q.popleft()
            for nxt in und.get(cur, []):
                if nxt not in dist and nxt in nodes:
                    dist[nxt] = dist[cur] + 1
                    q.append(nxt)
        return dist

    # ---- A. 类别对行为可达性 + 最短跳数 ----
    cat_dist = {}
    for cat, ids in cat_nodes.items():
        cat_dist[cat] = multi_source_bfs(ids)
    for a, b in KEY_PAIRS:
        key = f'v3_pair_{a}_{b}'.replace('SP', 'SP')
        if a not in cat_dist or b not in cat_nodes:
            f[f'v3_pair_{a}_{b}_reach'] = 0
            f[f'v3_pair_{a}_{b}_hops'] = 0
            continue
        da = cat_dist[a]
        # B 类任一节点到 A 类任一节点的最短距离
        best = None
        for bid in cat_nodes.get(b, set()):
            # B 节点到 A 类的距离 = 从 A 类多源 BFS 时 B 节点的距离
            d = da.get(bid)
            if d is not None and (best is None or d < best):
                best = d
        reach = 1 if best is not None else 0
        f[f'v3_pair_{a}_{b}_reach'] = reach
        f[f'v3_pair_{a}_{b}_hops'] = (best if best is not None else 0)

    # ---- B. 生命周期骨架可达类别组合 ----
    hooks = [i for i in nodes if i.startswith('hook:')]
    entries = [i for i in nodes if nodes[i]['type'] == 'entry']
    reach_h = multi_source_bfs(hooks) if hooks else {}
    reach_e = multi_source_bfs(entries) if entries else {}
    for src_name, reach in [('hook', reach_h), ('entry', reach_e)]:
        cats_reached = set()
        for cat in CATS:
            if any(i in reach for i in cat_nodes.get(cat, set())):
                cats_reached.add(cat)
        f[f'v3_{src_name}_cats_reached'] = len(cats_reached)
        # 关键组合: 生命周期可达 DT+IG / DT+PE
        f[f'v3_{src_name}_reach_DT_with_IG'] = int({'DT', 'IG'} <= cats_reached)
        f[f'v3_{src_name}_reach_DT_with_PE'] = int({'DT', 'PE'} <= cats_reached)
        f[f'v3_{src_name}_reach_DT_any'] = int('DT' in cats_reached)

    # ---- C. 数据流模式: ARGUMENT/PARAM 与 NET 的连接 ----
    # NET 节点集合
    net_ids = [i for i in nodes if i == 'api:NET' or
               (nodes[i]['type'] == 'CALL' and 'net' in nodes[i]['label'].lower())]
    net_set = set()
    for nid in nodes:
        if nodes[nid]['type'] == 'CALL' and re.search(r'(https?|net|dns|axios|request|fetch)',
                                                      nodes[nid]['label'], re.I):
            net_set.add(nid)
    net_reach = multi_source_bfs(list(net_set))
    # PARAM 节点直接流入 NET 调用 (函数参数被外传) —— "参数即数据外传"模式
    params_into_net = 0
    params_total = sum(1 for n in g['nodes'] if n['type'] == 'PARAM')
    for nid in nodes:
        if nodes[nid]['type'] == 'PARAM' and nid in net_reach and net_reach[nid] <= 3:
            params_into_net += 1
    f['v3_params_into_net'] = params_into_net
    f['v3_params_into_net_ratio'] = round(params_into_net / max(1, params_total), 3)
    # 拼接/编码 ARGUMENT 落在 NET 调用可达范围
    concat_args = [i for i, n in ((i, nodes[i]) for i in nodes)
                   if n['type'] == 'ARGUMENT' and '+' in n['label']]
    f['v3_concat_args_into_net'] = sum(1 for i in concat_args
                                       if i in net_reach and net_reach[i] <= 2)

    # ---- D. 跨文件结构: 敏感类别对的同文件 vs 跨文件共现 ----
    # CALL 节点 → 所属文件: 通过 label 无法知道; 用 ARGUMENT/CALL 的 id 前缀不可靠.
    # 用 contains 边建立 file→内部节点 映射
    file_of = {}
    for e in g['edges']:
        if e['type'] == 'contains':
            for dst in und.get(e['src'], set()):
                pass
    # contains 边: FILE -> file 节点; file 节点内的 CALL 通过 calls 边连接
    # 构建: file 节点 -> 其内部所有节点 (BFS 沿非 contains 边)
    file_nodes = [i for i in nodes if nodes[i]['type'] == 'FILE']
    inner_of_file = {}
    for fn in file_nodes:
        seen = {fn}
        q = deque([fn])
        while q:
            cur = q.popleft()
            for nxt in adj_direct(g, cur):
                if nxt not in seen and nxt in nodes and nodes[nxt]['type'] != 'FILE':
                    seen.add(nxt); q.append(nxt)
        for x in seen:
            if x != fn:
                inner_of_file[x] = fn

    def file_of_node(nid):
        return inner_of_file.get(nid, None)

    for a, b in KEY_PAIRS[:4]:
        same_file = cross_file = 0
        na, nb = cat_nodes.get(a, set()), cat_nodes.get(b, set())
        if a == b:
            # 同类别: 同文件至少 2 个节点
            files_a = [file_of_node(i) for i in na]
            c = Counter(x for x in files_a if x)
            same_file = sum(1 for v in c.values() if v >= 2)
            cross_file = len([x for x in c.values() if x >= 1]) - len(
                [1 for v in c.values() if v >= 2])
        else:
            fa = {file_of_node(i) for i in na}
            fb = {file_of_node(i) for i in nb}
            both = {x for x in fa if x and x in fb}
            same_file = len(both)
            cross_file = len({x for x in fa if x}) + len({x for x in fb if x}) - 2 * len(both)
        key = f'v3_{a}_{b}'.replace('SP', 'SP')
        f[f'{key}_samefile'] = same_file
        f[f'{key}_crossfile'] = cross_file

    # ---- E. require 模块关联 ----
    # require 敏感模块的文件中, 敏感 CALL 的密度 (模块导入与敏感行为的空间关联)
    req_files = set()
    for e in g['edges']:
        if e['type'] == 'calls':
            pass
    sens_calls_by_file = Counter()
    for nid, (rid, cat) in sensitive.items():
        if nodes[nid]['type'] == 'CALL':
            fl = file_of_node(nid)
            if fl:
                sens_calls_by_file[fl] += 1
    f['v3_files_with_sens_calls'] = len(sens_calls_by_file)
    f['v3_sens_calls_max_file'] = max(sens_calls_by_file.values()) if sens_calls_by_file else 0
    f['v3_sens_calls_norm'] = round(sum(sens_calls_by_file.values()) / max(1, len(g['nodes'])), 4)
    return f


def adj_direct(g, node_id):
    """有向出边邻居."""
    return [e['dst'] for e in g['edges'] if e['src'] == node_id]


def rf_cv(X, y, tag, n_splits=5):  # noqa: C901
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

    print('加载 LPEG / PDCG 特征 + 标记...', flush=True)
    lrows, lhave = [], []
    prow, prows_mark, phave = [], [], []
    for n in pkg_names:
        pl = LPEG_DIR / f'{n}.graph.json'
        if pl.exists():
            try:
                lrows.append(lpeg_features(json.load(open(pl)))); lhave.append(n)
            except Exception:
                pass
        pp = PDCG_DIR / f'{n}.pdcg.json'
        if pp.exists():
            try:
                g = json.load(open(pp))
                prow.append(pdcg_features(g))
                feats, sensitive = mark_and_features(g, RULES)
                prows_mark.append(feats)
                phave.append(n)
            except Exception:
                pass

    common = sorted(set(lhave) & set(phave))
    row_l = {n: i for i, n in enumerate(lhave)}
    row_p = {n: i for i, n in enumerate(phave)}
    # 全程保留 pkg 名字索引 (避免 reset 后第二次对齐越界)
    X142 = X142.loc[common]
    y = y.loc[common]
    XL = pd.DataFrame(lrows).iloc[[row_l[n] for n in common]]
    XL.index = common
    XL = XL.reindex(sorted(XL.columns), axis=1)
    XPu = pd.DataFrame(prow).iloc[[row_p[n] for n in common]]
    XPu.index = common
    XPm = pd.DataFrame(prows_mark).iloc[[row_p[n] for n in common]]
    XPm.index = common
    X142 = clean_df(X142); XL = clean_df(XL); XPu = clean_df(XPu); XPm = clean_df(XPm)
    print(f'对齐后样本: {len(y)} (恶意 {(y == "malicious").sum()}, '
          f'良性 {(y == "benign").sum()})', flush=True)

    # v3 结构特征: 逐包计算 + 磁盘断点缓存
    print('计算 v3 结构模式特征...', flush=True)
    cache_path = OUT / 'v3_features_cache.jsonl'
    cache = {}
    if cache_path.exists():
        with open(cache_path) as f:
            for line in f:
                try:
                    rec = json.loads(line)
                    cache[rec['pkg']] = rec['feats']
                except Exception:
                    pass
    print(f'  断点缓存已有: {len(cache)} 包', flush=True)
    v3rows, v3have = [], []
    with open(cache_path, 'a') as cache_f:
        for n in common:
            if n in cache:
                v3rows.append(cache[n]); v3have.append(n); continue
            p = PDCG_DIR / f'{n}.pdcg.json'
            try:
                g = json.load(open(p))
                feats = v3_features(g, _sensitive_cache(g))
                cache_f.write(json.dumps({'pkg': n, 'feats': feats}) + '\n')
                cache_f.flush()
                v3rows.append(feats); v3have.append(n)
            except Exception as e:
                if len(v3rows) < 3 or v3have.__len__() < 3:
                    print('  v3 失败:', n, str(e)[:60])
    common2 = [n for n in common if n in set(v3have)]
    row_v = {n: i for i, n in enumerate(v3have)}
    XV3 = pd.DataFrame(v3rows)
    XV3.index = v3have
    XV3 = XV3.loc[common2].reindex(sorted(XV3.columns), axis=1).reset_index(drop=True)
    X142 = X142.loc[common2].reset_index(drop=True)
    y = y.loc[common2].reset_index(drop=True)
    XL = XL.loc[common2].reset_index(drop=True)
    XPu = XPu.loc[common2].reset_index(drop=True)
    XPm = XPm.loc[common2].reset_index(drop=True)
    XV3 = clean_df(XV3)
    print(f'v3 特征: {XV3.shape[1]} 维 | 样本: {len(y)}', flush=True)

    sa_cols = [c for c in SCRIPT_ANALYSIS_FEATURES if c in X142.columns]
    X142_noLLM = X142.drop(columns=sa_cols)

    results = []
    print('\n== 难例集对比 (v3 结构模式特征) ==', flush=True)
    results.append(rf_cv(X142, y, 'R0_142_full'))
    results.append(rf_cv(X142_noLLM, y, "R1_142_noLLM"))
    results.append(rf_cv(pd.concat([X142_noLLM, XPm], axis=1), y, "R2_noLLM+PDCG_marked"))
    results.append(rf_cv(pd.concat([X142_noLLM, XPm, XV3], axis=1), y,
                         "R3v3_noLLM+PDCG+v3struct"))
    results.append(rf_cv(pd.concat([X142, XPm, XV3], axis=1), y, "R4v3_142+PDCG+v3struct"))
    results.append(rf_cv(pd.concat([X142, XPm, XV3, XL], axis=1), y,
                         "R5v3_142+PDCG+v3+LPEG"))
    results.append(rf_cv(pd.concat([XPm, XV3], axis=1), y, "R6_graph_only"))

    # v3 特征重要性
    clf = RandomForestClassifier(n_estimators=200, class_weight='balanced_subsample',
                                 n_jobs=-1, random_state=RANDOM_STATE)
    Xr3 = pd.concat([X142_noLLM, XPm, XV3], axis=1)
    clf.fit(Xr3.values, y.values)
    imp = sorted(zip(Xr3.columns, clf.feature_importances_), key=lambda x: -x[1])
    top_v3 = [{'feature': k, 'importance': float(v)} for k, v in imp if k.startswith('v3_')][:20]

    with open(OUT / 'pdcg_v3_results.json', 'w', encoding='utf-8') as f:
        json.dump({'results': results, 'top_v3_features': top_v3}, f,
                  ensure_ascii=False, indent=2)
    print('\nv3 结构特征重要性 Top:')
    for t in top_v3[:15]:
        print(f"  {t['importance']:.4f}  {t['feature']}")
    print(f'\n结果已写入: {OUT / "pdcg_v3_results.json"} (总用时 {time.time()-t0:.0f}s)')


# 敏感标记缓存 (避免重复计算)
_sens_cache = {}


def _sensitive_cache(g):
    key = g.get('pkg', '') + str(len(g['nodes']))
    if key not in _sens_cache:
        _sens_cache[key] = mark_and_features(g, RULES)[1]
    return _sens_cache[key]


if __name__ == '__main__':
    main()
