#!/usr/bin/env python3
"""SECG 敏感标记 + 图特征提取 (MalnpmDetective 阶段 3 的特征层).

两层特征 (供分类器使用, 共 440 维):
  1. 规则匹配特征 413 维: rule_<id> (412 条规则的 0/1 命中) + hit_rules_count
  2. 敏感子图统计 27 维: basic/connectivity/centrality/pagerank/community

用法:
  from mark_features import mark_and_features
  feats, sensitive = mark_and_features(graph_json, rules)
  # feats: dict (440 维); sensitive: {node_id: (rule_id, category)} 供仲裁层使用
"""

import re
from collections import Counter

import networkx as nx
import numpy as np

CATEGORIES = ['IG', 'DT', 'DE', 'PE', 'SP']


def _resolve_call_name(call_label, aliases_for_file):
    """CALL label 的别名解析: 首段是 require 别名时替换为真实模块名.

    2026-09-28 增强: 处理 TS 编译产物的 .default 层级
    (https_1.default.get → https.get).
    """
    candidates = [call_label]
    parts = call_label.split('.')
    if parts and parts[0] in aliases_for_file:
        base = aliases_for_file[parts[0]]
        resolved = base + ('.' + '.'.join(parts[1:]) if len(parts) > 1 else '')
        candidates.append(resolved)
        segs = resolved.split('.')
        # 剥离 __importDefault 引入的 .default 层级 (保留其它段)
        if 'default' in segs:
            candidates.append('.'.join(s for s in segs if s != 'default'))
        # 逐级剥前缀 (多重包装时从内层模块名开始试)
        for i in range(1, len(segs)):
            candidates.append('.'.join(segs[i:]))
    return candidates


def mark_sensitive(g, rules):
    """返回: sensitive {node_id: (rule_id, category)}, 命中规则集合."""
    aliases = g.get('aliases', {}) or {}
    call_rules = [(r['id'], re.compile(r['regex']), r['category'])
                  for r in rules if r['node_type'] == 'CALL']
    arg_rules = [(r['id'], re.compile(r['regex']), r['category'])
                 for r in rules if r['node_type'] == 'ARGUMENT']
    sensitive = {}
    hit_rules = set()
    for n in g['nodes']:
        if n['type'] == 'CALL':
            file_key = None
            # 节点 id 不含文件名 (CALL@n), 用 has_arg/label 无法定位文件;
            # require 别名按文件组织, 这里用图上 contains 边反查 —— 简化: 合并全部文件的别名
            merged = {}
            for fm in aliases.values():
                merged.update(fm)
            for cand in _resolve_call_name(n['label'], merged):
                for rid, rx, cat in call_rules:
                    if rx.search(cand):
                        sensitive[n['id']] = (rid, cat)
                        hit_rules.add(rid)
                        break
                if n['id'] in sensitive:
                    break
        elif n['type'] == 'ARGUMENT':
            for rid, rx, cat in arg_rules:
                if rx.search(n['label']):
                    sensitive[n['id']] = (rid, cat)
                    hit_rules.add(rid)
                    break
    return sensitive, hit_rules


def _safe_betweenness(G, nodes, sample=30):
    """betweenness 采样计算; 大图 (>20000 节点) 直接返回空 (性能护栏)."""
    n = G.number_of_nodes()
    if n == 0:
        return {}
    if n > 20000:
        return {}
    k = min(sample, n)
    return nx.betweenness_centrality(G, k=k, normalized=True)


def graph_structure_features(g, sensitive):
    """论文 Table 4 的 27 维图结构特征."""
    import networkx as nx
    G = nx.DiGraph()
    for n in g['nodes']:
        G.add_node(n['id'])
    for e in g['edges']:
        if e['src'] in G and e['dst'] in G:
            G.add_edge(e['src'], e['dst'])
    Vs = [i for i in sensitive if i in G]
    f = {}
    if not G.number_of_nodes():
        return {k: 0.0 for k in _FEATURE_KEYS}

    deg = nx.degree_centrality(G)
    try:
        pr = nx.pagerank(G, alpha=0.85, max_iter=100)
    except Exception:
        pr = {i: 0.0 for i in G.nodes()}
    btw = _safe_betweenness(G, Vs)

    # 敏感子图
    Gs = G.subgraph(Vs).copy() if Vs else nx.DiGraph()
    deg_s = nx.degree_centrality(Gs) if Gs.number_of_nodes() else {}
    btw_s = _safe_betweenness(Gs, Vs)
    try:
        pr_s = nx.pagerank(Gs, alpha=0.85, max_iter=100) if Gs.number_of_nodes() else {}
    except Exception:
        pr_s = {}

    # Basic (8)
    f['sensitive_node_count'] = len(Vs)
    f['sensitive_ratio'] = len(Vs) / max(1, G.number_of_nodes())
    cats = Counter(cat for _, cat in sensitive.values())
    f['category_diversity'] = len(cats)
    for c in CATEGORIES:
        f[f'{c}_ratio'] = cats.get(c, 0) / max(1, len(Vs))
    # Connectivity (3)
    f['sensitive_internal_edges'] = Gs.number_of_edges()
    f['sensitive_density'] = (Gs.number_of_edges() / max(1, Gs.number_of_nodes() *
                              (Gs.number_of_nodes() - 1))) if Gs.number_of_nodes() > 1 else 0.0
    f['sensitive_components'] = nx.number_weakly_connected_components(Gs) if Gs.number_of_nodes() else 0
    # Centrality (8)
    f['mean_degree_centrality_full'] = float(np.mean([deg[i] for i in Vs])) if Vs else 0.0
    f['max_degree_centrality_full'] = float(np.max([deg[i] for i in Vs])) if Vs else 0.0
    f['mean_degree_centrality_sub'] = float(np.mean(list(deg_s.values()))) if deg_s else 0.0
    f['max_degree_centrality_sub'] = float(np.max(list(deg_s.values()))) if deg_s else 0.0
    f['mean_sensitive_betweenness'] = float(np.mean([btw[i] for i in Vs])) if Vs else 0.0
    f['max_sensitive_betweenness'] = float(np.max([btw[i] for i in Vs])) if Vs else 0.0
    f['mean_betweenness_sub'] = float(np.mean(list(btw_s.values()))) if btw_s else 0.0
    f['max_betweenness_sub'] = float(np.max(list(btw_s.values()))) if btw_s else 0.0
    # PageRank (5)
    f['mean_sensitive_pagerank'] = float(np.mean([pr[i] for i in Vs])) if Vs else 0.0
    f['max_sensitive_pagerank'] = float(np.max([pr[i] for i in Vs])) if Vs else 0.0
    f['sum_sensitive_pagerank'] = float(np.sum([pr[i] for i in Vs])) if Vs else 0.0
    f['mean_pagerank_sub'] = float(np.mean(list(pr_s.values()))) if pr_s else 0.0
    f['max_pagerank_sub'] = float(np.max(list(pr_s.values()))) if pr_s else 0.0
    # Community (3)
    if Vs:
        try:
            comms = list(nx.community.label_propagation_communities(G.to_undirected()))
        except Exception:
            comms = []
        node_comm = {}
        for ci, comm in enumerate(comms):
            for x in comm:
                node_comm[x] = ci
        comm_of = [node_comm.get(i, -1) for i in Vs]
        n_comms = len(set(comm_of))
        f['num_sensitive_communities'] = n_comms
        sizes = Counter(comm_of)
        f['max_community_sensitivity_ratio'] = max(sizes.values()) / max(1, len(Vs))
        dist = np.array([v / len(Vs) for v in sizes.values()])
        f['sensitive_community_entropy'] = float(-np.sum(dist * np.log(dist + 1e-12)))
    else:
        f['num_sensitive_communities'] = 0
        f['max_community_sensitivity_ratio'] = 0.0
        f['sensitive_community_entropy'] = 0.0
    return f


def mark_and_features(g, rules):
    sensitive, hit_rules = mark_sensitive(g, rules)
    feats = {}
    # 规则匹配 (R+1)
    for r in rules:
        feats[f"rule_{r['id']}"] = 1 if r['id'] in hit_rules else 0
    feats['hit_rules_count'] = len(hit_rules)
    # 图结构 27 维
    feats.update(graph_structure_features(g, sensitive))
    return feats, sensitive


from collections import Counter  # noqa: E402  (Counter 用于上述函数)

_FEATURE_KEYS = (
    ['sensitive_node_count', 'sensitive_ratio', 'category_diversity']
    + [f'{c}_ratio' for c in CATEGORIES]
    + ['sensitive_internal_edges', 'sensitive_density', 'sensitive_components']
    + ['mean_degree_centrality_full', 'max_degree_centrality_full',
       'mean_degree_centrality_sub', 'max_degree_centrality_sub',
       'mean_sensitive_betweenness', 'max_sensitive_betweenness',
       'mean_betweenness_sub', 'max_betweenness_sub',
       'mean_sensitive_pagerank', 'max_sensitive_pagerank', 'sum_sensitive_pagerank',
       'mean_pagerank_sub', 'max_pagerank_sub',
       'num_sensitive_communities', 'max_community_sensitivity_ratio',
       'sensitive_community_entropy']
)
