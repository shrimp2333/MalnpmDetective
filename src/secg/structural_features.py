#!/usr/bin/env python3
"""SECG 结构模式特征 (38 维) —— 编码敏感类别间的"连接关系"而非"计数".

设计动机: 良性包也会调用敏感 API; 判别信号是敏感调用与生命周期入口 /
数据终点之间的连接结构, 而非敏感节点的数量.

五组特征 (在 mark_features.mark_sensitive 的标记之上):
  A. 类别对行为可达性 + 最短跳数 (v3_pair_*)
  B. 生命周期骨架可达类别组合 (v3_hook_* / v3_entry_*)
  C. 数据流模式: PARAM/拼接 ARGUMENT 流入网络调用 (v3_params_into_net* 等)
  D. 跨文件结构: 敏感类别对的同文件 vs 跨文件共现 (v3_*_samefile/_crossfile)
  E. require 模块关联: 含敏感调用的文件数与密度 (v3_files_with_sens_calls 等)

用法:
    from structural_features import v3_features
    feats = v3_features(graph_json, sensitive)   # dict, 38 维
"""

import re
from collections import Counter, deque

CATS = ['IG', 'DT', 'DE', 'PE', 'SP']
# 关键类别对 (恶意行为链的典型组合)
KEY_PAIRS = [('IG', 'DT'), ('IG', 'PE'), ('DT', 'PE'), ('DE', 'DT'),
             ('IG', 'DE'), ('PE', 'DT'), ('DE', 'PE'), ('IG', 'IG')]


def adj_direct(g, node_id):
    """有向出边邻居."""
    return [e['dst'] for e in g['edges'] if e['src'] == node_id]


def v3_features(g, sensitive):
    """结构模式特征: 编码敏感类别间的连接关系. 返回 38 维 dict."""
    nodes = {n['id']: n for n in g['nodes']}
    f = {}

    # 敏感类别 -> 节点 id 集合
    cat_nodes = {}
    for nid, (rid, cat) in sensitive.items():
        if nid in nodes:
            cat_nodes.setdefault(cat, set()).add(nid)

    # 无向邻接 (结构路径可经过 FILE)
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
        if a not in cat_dist or b not in cat_nodes:
            f[f'v3_pair_{a}_{b}_reach'] = 0
            f[f'v3_pair_{a}_{b}_hops'] = 0
            continue
        da = cat_dist[a]
        # B 类任一节点到 A 类任一节点的最短距离
        best = None
        for bid in cat_nodes.get(b, set()):
            d = da.get(bid)
            if d is not None and (best is None or d < best):
                best = d
        f[f'v3_pair_{a}_{b}_reach'] = 1 if best is not None else 0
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
    # 构建: file 节点 -> 其内部所有节点 (BFS 沿有向出边)
    file_nodes = [i for i in nodes if nodes[i]['type'] == 'FILE']
    inner_of_file = {}
    for fn in file_nodes:
        seen = {fn}
        q = deque([fn])
        while q:
            cur = q.popleft()
            for nxt in adj_direct(g, cur):
                if nxt not in seen and nxt in nodes and nodes[nxt]['type'] != 'FILE':
                    seen.add(nxt)
                    q.append(nxt)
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
        f[f'v3_{a}_{b}_samefile'] = same_file
        f[f'v3_{a}_{b}_crossfile'] = cross_file

    # ---- E. require 模块关联 ----
    # 含敏感调用的文件数 / 单文件最大敏感调用数 / 归一化密度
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
