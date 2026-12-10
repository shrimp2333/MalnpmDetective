#!/usr/bin/env python3
"""为清洗版 MalnpmDB 全部 6501 个包构建 PDCG 调用图（RQ5 同口径重跑, 步骤 1）.

输入: dataset/malnpmdb/unzip_{benign,malicious}/<pkg-dir>/package/
输出: data/lpeg_pilot/pdcg_graphs_malnpmdb/<pkg-dir>.pdcg.json
"""
import os, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

_REPO = Path(__file__).resolve().parents[2]
BASE = Path(os.environ.get('MALNPMDB_ROOT', _REPO.parent))
BUILDER = _REPO / 'src/secg/secg_builder.js'
OUTDIR = _REPO / 'data/lpeg_pilot/pdcg_graphs_malnpmdb'
OUTDIR.mkdir(parents=True, exist_ok=True)
ENV = os.environ.copy()
ENV['NODE_PATH'] = str(_REPO / 'src/featureExtract/node_modules')

jobs = []
for cls in ('benign', 'malicious'):
    root = BASE / f'dataset/malnpmdb/unzip_{cls}'
    for d in sorted(root.iterdir()):
        if not d.is_dir():
            continue
        pkg_root = d / 'package'
        if not (pkg_root / 'package.json').exists():
            # 兼容少数顶层即包根的结构
            if (d / 'package.json').exists():
                pkg_root = d
            else:
                print('SKIP(无 package.json):', d.name)
                continue
        jobs.append((d.name, pkg_root))

todo = [(n, p) for n, p in jobs if not (OUTDIR / f'{n}.pdcg.json').exists()]
print(f'总计 {len(jobs)} 包, 已有 {len(jobs)-len(todo)}, 待建 {len(todo)}')

def build(name, pkg_root):
    out = OUTDIR / f'{name}.pdcg.json'
    r = subprocess.run(['node', str(BUILDER), '--package', str(pkg_root),
                        '--output', str(out), '--compact'],
                       capture_output=True, text=True, timeout=300, env=ENV)
    return name, r.returncode, r.stderr[:200]

t0 = time.time()
fail = []
done = 0
with ThreadPoolExecutor(max_workers=8) as ex:
    futs = [ex.submit(build, n, p) for n, p in todo]
    for f in as_completed(futs):
        name, rc, err = f.result()
        done += 1
        if rc != 0 or not (OUTDIR / f'{name}.pdcg.json').exists():
            fail.append((name, err))
        if done % 500 == 0:
            print(f'{done}/{len(todo)}  {time.time()-t0:.0f}s  失败 {len(fail)}')

print(f'完成 {done - len(fail)}/{len(todo)}, 失败 {len(fail)}, 用时 {time.time()-t0:.0f}s')
for n, e in fail[:10]:
    print('FAIL', n, e)
with open(OUTDIR / '_build_failures.txt', 'w') as fh:
    for n, e in fail:
        fh.write(f'{n}\t{e}\n')
