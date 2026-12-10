#!/usr/bin/env python3
import os as _os
_REPO = _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
"""M4 (仅 PDCG 标记特征) 召回 50% 的归因诊断.

假设:
  H1 敏感 API 未提取到: 漏报包图中敏感节点少/命中规则少 (规则覆盖不足/别名解析失败)
  H2 分类不明显:        敏感节点存在但恶意/良性分布重叠 (API 存在性无区分度)
  H3 混淆/动态化:       漏报包源码含混淆痕迹, CALL label 未暴露敏感 API
"""

import json
import os
import re
import sys
import warnings
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split

warnings.filterwarnings('ignore')

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
sys.path.insert(0, _REPO + '/src/secg')
from experiments_pdcg_marked import load_142, clean_df
from pathlib import Path as _P
PDCG_DIR = _P(_REPO + '/data/lpeg_pilot/pdcg_graphs_full_v2')  # noqa: E402
from mark_features import mark_and_features  # noqa: E402

RULES = json.load(open(_REPO + '/src/secg/rules.json'))['rules']
OUT = SCRIPT_DIR / 'results' / 'guo_eval' / 'm4_diagnosis'
OUT.mkdir(parents=True, exist_ok=True)
FULL = _REPO + '/data/lpeg_pilot/full_packages'
RANDOM_STATE = 42


def main():
    pkg_names = sorted(os.listdir(FULL))
    print(f'难例包: {len(pkg_names)}', flush=True)
    X142, y = load_142(pkg_names)

    feats, have = [], []
    sens_info = {}
    for n in pkg_names:
        p = PDCG_DIR / f'{n}.pdcg.json'
        if not p.exists():
            continue
        try:
            g = json.load(open(p))
            f, sensitive = mark_and_features(g, RULES)
            feats.append(f)
            have.append(n)
            # per-package 敏感画像
            cats = Counter(cat for _, cat in sensitive.values())
            sens_info[n] = {
                'sensitive_nodes': len(sensitive),
                'cats': dict(cats),
                'calls': sum(1 for x in g['nodes'] if x['type'] == 'CALL'),
                'nodes': len(g['nodes']),
            }
        except Exception:
            pass
    XPm = pd.DataFrame(feats)
    keep = [pkg_names.index(n) for n in have]
    X142 = X142.iloc[keep].reset_index(drop=True)
    y = y.iloc[keep].reset_index(drop=True)
    XPm = clean_df(XPm).reset_index(drop=True)
    y = y.reset_index(drop=True)
    have = [have[i] for i in sorted(range(len(have)), key=lambda i: 0)]  # 顺序不变

    mal_idx = [i for i, l in enumerate(y) if l == 'malicious']
    print(f'对齐样本 {len(y)} | 恶意难例 {len(mal_idx)}', flush=True)

    # ---- M4: 训练/测试划分 (70/30, 分层) ----
    tr, te = train_test_split(range(len(y)), test_size=0.3, random_state=RANDOM_STATE,
                              stratify=y)
    clf = RandomForestClassifier(n_estimators=200, class_weight='balanced_subsample',
                                 n_jobs=-1, random_state=RANDOM_STATE)
    clf.fit(XPm.iloc[tr].values, y.iloc[tr].values)
    proba = clf.predict_proba(XPm.iloc[te].values)
    classes = list(clf.classes_)
    im = classes.index('malicious')
    p_mal = proba[:, im]
    pred = np.where(p_mal >= 0.5, 'malicious', 'benign')
    truth = y.iloc[te].values

    mal_pos = [i for i in te if truth[list(te).index(i)] == 'malicious']
    mal_rows = [(i, float(p_mal[list(te).index(i)])) for i in mal_pos]
    missed = sorted([i for i, pm in mal_rows if pm < 0.5])
    caught = sorted([i for i, pm in mal_rows if pm >= 0.5])
    print(f'恶意难例测试集: {len(mal_pos)} | 检出 {len(caught)} | 漏报 {len(missed)} '
          f'(召回 {len(caught)/max(1,len(mal_pos)):.4f})', flush=True)

    # ---- H1: 敏感提取差异 ----
    def sens_stats(idxs):
        sn = [sens_info[have[i]]['sensitive_nodes'] for i in idxs]
        calls = [sens_info[have[i]]['calls'] for i in idxs]
        zero = sum(1 for v in sn if v == 0)
        return {'sensitive_median': float(np.median(sn)) if sn else 0,
                'sensitive_zero_pct': zero / max(1, len(sn)),
                'calls_median': float(np.median(calls)) if calls else 0}

    print('\n[H1] 敏感提取: 漏报 vs 检出', flush=True)
    s_miss, s_catch = sens_stats(missed), sens_stats(caught)
    print(f"  漏报: 敏感节点中位数 {s_miss['sensitive_median']}, "
          f"零敏感占比 {s_miss['sensitive_zero_pct']:.1%}, CALL 中位数 {s_miss['calls_median']}")
    print(f"  检出: 敏感节点中位数 {s_catch['sensitive_median']}, "
          f"零敏感占比 {s_catch['sensitive_zero_pct']:.1%}, CALL 中位数 {s_catch['calls_median']}")

    # 类别分布对比 (检出 vs 漏报)
    cat_miss, cat_catch = Counter(), Counter()
    for i in missed:
        cat_miss.update(sens_info[have[i]]['cats'])
    for i in caught:
        cat_catch.update(sens_info[have[i]]['cats'])
    tot_m, tot_c = max(1, sum(cat_miss.values())), max(1, sum(cat_catch.values()))
    print(f"  类别占比 漏报: {dict((k, round(v/tot_m, 3)) for k, v in cat_miss.items())}")
    print(f"  类别占比 检出: {dict((k, round(v/tot_c, 3)) for k, v in cat_catch.items())}")

    # ---- 漏报包 CALL label / require 模块分布 (规则覆盖分析) ----
    print('\n[H1b] 漏报包 top CALL label (规则覆盖检查)', flush=True)
    call_miss, call_catch = Counter(), Counter()
    req_miss, req_catch = Counter(), Counter()
    for i in missed:
        p = PDCG_DIR / f'{have[i]}.pdcg.json'
        g = json.load(open(p))
        lbl = {n['id']: n['label'] for n in g['nodes']}
        for e in g['edges']:
            if e['type'] == 'calls':
                call_miss[lbl.get(e['dst'], '?')] += 1
        for n in g['nodes']:
            if n['type'] == 'ARGUMENT' and n['label'] in (
                    'os', 'fs', 'child_process', 'http', 'https', 'net',
                    'crypto', 'zlib', 'dns', 'process', 'path', 'stream',
                    'buffer', 'url', 'tls', 'querystring'):
                req_miss[n['label']] += 1
    for i in caught:
        p = PDCG_DIR / f'{have[i]}.pdcg.json'
        g = json.load(open(p))
        for e in g['edges']:
            if e['type'] == 'calls':
                call_catch[e['dst'] if isinstance(e['dst'], str) and '.' in str(e['dst']) else '?'] += 1
        for n in g['nodes']:
            if n['type'] == 'ARGUMENT' and n['label'] in (
                    'os', 'fs', 'child_process', 'http', 'https', 'net',
                    'crypto', 'zlib', 'dns', 'process', 'path', 'stream',
                    'buffer', 'url', 'tls', 'querystring'):
                req_catch[n['label']] += 1

    print('  漏报包 require 模块 Top10:', req_miss.most_common(10))
    print('  检出包 require 模块 Top10:', req_catch.most_common(10))
    print('  漏报包 CALL label Top12:', call_miss.most_common(12))

    # ---- 规则库覆盖检查: 漏报包的 CALL label 有多少能被规则库命中 (仅规则匹配层) ----
    import re as _re
    call_rules = [(r['id'], re.compile(r['regex'])) for r in RULES if r['node_type'] == 'CALL']
    covered, uncovered = Counter(), Counter()
    for lbl, cnt in call_miss.items():
        hit = any(rx.search(lbl) for _, rx in call_rules)
        (covered if hit else uncovered)[lbl] += cnt
    print(f'\n[H1c] 漏报包 CALL 总量中: 规则可命中 {sum(covered.values())}, '
          f'规则未覆盖 {sum(uncovered.values())}')
    print('  未覆盖 Top15:', uncovered.most_common(15))

    # ---- 漏报清单 ----
    missed_list = [{'pkg': have[i], 'p_malicious': round(pm, 4),
                    'sensitive_nodes': sens_info[have[i]]['sensitive_nodes'],
                    'cats': sens_info[have[i]]['cats']} for i, pm in mal_rows if pm < 0.5]
    with open(OUT / 'm4_missed.json', 'w', encoding='utf-8') as f:
        json.dump({'n_test_mal': len(mal_pos), 'n_missed': len(missed),
                   'stats_missed': s_miss, 'stats_caught': s_catch,
                   'require_modules_missed': req_miss.most_common(20),
                   'uncovered_calls_top': uncovered.most_common(30),
                   'missed': missed_list}, f, ensure_ascii=False, indent=1)
    print(f'\n漏报清单: {OUT / "m4_missed.json"}')


if __name__ == '__main__':
    main()
