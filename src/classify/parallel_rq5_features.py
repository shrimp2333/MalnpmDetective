#!/usr/bin/env python3
import os as _os
_REPO = _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
"""并行计算 RQ5 图特征: 8 进程分片, 跳过缓存已有条目, 完成后合并."""
import json, sys, time
from multiprocessing import Process
from pathlib import Path

BASE = Path(_REPO + '')
GRAPH_DIR = BASE / 'data/lpeg_pilot/pdcg_graphs_malnpmdb'
OUTDIR = BASE / 'src/classify/results/guo_eval/rq5_malnpmdb'
CACHE = OUTDIR / 'graph_features_cache.jsonl'
NW = 8

sys.path.insert(0, _REPO + '/src/classify')
sys.path.insert(0, _REPO + '/src/secg')

RULES = json.load(open(_REPO + '/src/secg/rules.json'))['rules']

def worker(shard_id, shard):
    sys.path.insert(0, _REPO + '/src/classify')
    sys.path.insert(0, _REPO + '/src/secg')
    from mark_features import mark_and_features
    from structural_features import v3_features
    out = OUTDIR / f'shard_{shard_id}.jsonl'
    done = set()
    if out.exists():
        for line in open(out):
            try:
                done.add(json.loads(line)['pkg'])
            except Exception:
                pass
    t0 = time.time()
    n = 0
    with open(out, 'a') as fh:
        for gi, gf in enumerate(shard):
            name = gf.name[:-len('.pdcg.json')]
            if name in done:
                continue
            try:
                g = json.load(open(gf))
                marked, sensitive = mark_and_features(g, RULES)
                v3 = v3_features(g, sensitive)
            except Exception as e:
                print(f'[w{shard}] FAIL {name}: {str(e)[:70]}', flush=True)
                continue
            fh.write(json.dumps({'pkg': name,
                                 'marked': {k: float(v) for k, v in marked.items()},
                                 'v3': {k: float(v) for k, v in v3.items()}}) + '\n')
            n += 1
            if n % 200 == 0:
                print(f'[w{shard}] {n}/{len(shard)} {time.time()-t0:.0f}s', flush=True)
    print(f'[w{shard}] done {n}, {time.time()-t0:.0f}s', flush=True)

if __name__ == '__main__':
    OUTDIR.mkdir(parents=True, exist_ok=True)
    have = set()
    if CACHE.exists():
        for line in open(CACHE):
            try:
                have.add(json.loads(line)['pkg'])
            except Exception:
                pass
    graphs = sorted(GRAPH_DIR.glob('*.pdcg.json'))
    todo = [g for g in graphs if g.name[:-len('.pdcg.json')] not in have]
    shards = [todo[i::NW] for i in range(NW)]
    if len(sys.argv) > 1:                 # 单分片模式: parallel_rq5_features.py <shard>
        i = int(sys.argv[1])
        worker(i, shards[i])
    else:                                 # 合并模式: parallel_rq5_features.py merge
        total = 0
        with open(CACHE, 'a') as out:
            for i in range(NW):
                sp = OUTDIR / f'shard_{i}.jsonl'
                if sp.exists():
                    for line in open(sp):
                        out.write(line)
                        total += 1
                    sp.unlink()
        print(f'合并 {total} 条')
    print(f'待算 {len(todo)}')
