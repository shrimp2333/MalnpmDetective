#!/usr/bin/env python3
"""外部查询集上的 SECG 证据仲裁 (论文表 11 / RQ3).

输入
  - 外部预测: results/external_script_ablation/predictions_full_{MalTracker,TopDownload-Benign}.json
  - 包源码:   dataset/malnpmdb/{maltracker_malicious,external_top_download_benign}
输出
  - 图:       data/lpeg_pilot/pdcg_graphs_external/<TAG>__<pkg>.secg.json
  - 结果:     results/guo_eval/external_arbitration.json

判定: p_malicious >= 0.5 视为判恶; 锚定 = 图中至少含一个敏感调用 (mark_sensitive 非空).
"""
import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

_REPO = Path(__file__).resolve().parents[2]
BASE = Path(os.environ.get('MALNPMDB_ROOT', _REPO.parent))
PROJ = _REPO
SECG = PROJ / 'src/secg'
BUILDER = SECG / 'secg_builder.js'
GRAPH_DIR = PROJ / 'data/lpeg_pilot/pdcg_graphs_external'
PRED_DIR = PROJ / 'src/classify/results/external_script_ablation'
OUT = PROJ / 'src/classify/results/guo_eval/external_arbitration.json'
ENV = os.environ.copy()
ENV['NODE_PATH'] = str(PROJ / 'src/featureExtract/node_modules')

SETS = {
    'MT': BASE / 'dataset/malnpmdb/maltracker_malicious',
    'TD': BASE / 'dataset/malnpmdb/external_top_download_benign',
}
PRED_FILES = {
    'MT': 'predictions_full_MalTracker.json',
    'TD': 'predictions_full_TopDownload-Benign.json',
}


def build_graph(name, pkg_root, out):
    if out.exists():
        return name, 0
    r = subprocess.run(['node', str(BUILDER), '--package', str(pkg_root),
                        '--output', str(out), '--compact'],
                       capture_output=True, text=True, timeout=300, env=ENV)
    return name, r.returncode


def build_all():
    GRAPH_DIR.mkdir(parents=True, exist_ok=True)
    jobs = []
    for tag, root in SETS.items():
        for d in sorted(root.iterdir()):
            if not d.is_dir():
                continue
            pkg_root = d / 'package' if (d / 'package' / 'package.json').exists() else d
            if not (pkg_root / 'package.json').exists():
                continue
            jobs.append((f'{tag}__{d.name}', pkg_root,
                         GRAPH_DIR / f'{tag}__{d.name}.secg.json'))
    t0 = time.time()
    fail = 0
    with ThreadPoolExecutor(max_workers=8) as ex:
        futs = [ex.submit(build_graph, n, p, o) for n, p, o in jobs]
        for f in as_completed(futs):
            _, rc = f.result()
            fail += 1 if rc != 0 else 0
    print(f'建图 {len(jobs)-fail}/{len(jobs)}，{time.time()-t0:.0f}s')


def main():
    build_all()
    sys.path.insert(0, str(SECG))
    from mark_features import mark_sensitive  # noqa: E402

    rules = json.load(open(SECG / 'rules.json'))['rules']
    sens = {}
    for f in GRAPH_DIR.glob('*.secg.json'):
        g = json.load(open(f))
        s, _ = mark_sensitive(g, rules)
        sens[f.name[:-len('.secg.json')]] = len(s)
    print('图覆盖:', len(sens))

    summary = {}
    combined = {'pred_mal': 0, 'anchor': 0, 'abstain': 0,
                'anchor_mal': 0, 'abstain_mal': 0}
    for tag in SETS:
        rows = json.load(open(PRED_DIR / PRED_FILES[tag]))['predictions']
        mal = [r for r in rows if r['p_malicious'] >= 0.5]
        anchor = [r for r in mal if sens.get(f'{tag}__{r["package_name"]}', 0) >= 1]
        abstain = [r for r in mal if sens.get(f'{tag}__{r["package_name"]}', 0) == 0]
        is_mal = tag == 'MT'   # MT 全恶意, TD 全良性
        rec = {
            'n_total': len(rows),
            'n_pred_mal': len(mal),
            'anchor': len(anchor),
            'abstain': len(abstain),
            'anchor_true_mal': len(anchor) if is_mal else 0,
            'abstain_true_mal': len(abstain) if is_mal else 0,
        }
        summary[tag] = rec
        combined['pred_mal'] += rec['n_pred_mal']
        combined['anchor'] += rec['anchor']
        combined['abstain'] += rec['abstain']
        combined['anchor_mal'] += rec['anchor_true_mal']
        combined['abstain_mal'] += rec['abstain_true_mal']
        print(tag, rec)

    if combined['anchor']:
        combined['anchor_precision'] = round(combined['anchor_mal'] / combined['anchor'], 4)
    if combined['abstain']:
        combined['abstain_precision'] = round(combined['abstain_mal'] / combined['abstain'], 4)
    print('合计', combined)

    OUT.parent.mkdir(parents=True, exist_ok=True)
    json.dump({'per_set': summary, 'combined': combined},
              open(OUT, 'w'), ensure_ascii=False, indent=1)
    print('->', OUT)


if __name__ == '__main__':
    main()
