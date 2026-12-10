#!/usr/bin/env python3
"""SECG 统一 CLI: 建图 → 标记特征 → 证据仲裁.

子命令:
  build      为包目录/包列表构建 SECG 图 (调用 secg_builder.js)
  features   对已建图提取 440+38 维图特征与敏感标记
  arbitrate  对逐包预测做证据仲裁 (confirm / abstain / benign)

示例:
  # 1) 建图 (单包)
  python cli.py build --package /path/to/unzipped-pkg --output /tmp/pkg.json

  # 1b) 批量建图
  python cli.py build --input /path/to/unzipped_root --outdir /path/to/graphs

  # 2) 图特征 (输入: 建图输出目录; 输出: jsonl, 每行 {pkg, marked, v3, sens_total})
  python cli.py features --graphs /path/to/graphs --output /tmp/feats.jsonl

  # 3) 证据仲裁 (输入: 预测 jsonl, 每行 {pkg, p_malicious}; 可选 --features)
  python cli.py arbitrate --predictions /tmp/preds.jsonl --output /tmp/arb.jsonl
"""

import argparse
import json
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
BUILDER = HERE / 'secg_builder.js'
FEATURE_EXTRACT_NODE_MODULES = HERE.parent / 'featureExtract' / 'node_modules'

sys.path.insert(0, str(HERE))
from mark_features import mark_and_features          # noqa: E402
from structural_features import v3_features          # noqa: E402
from arbitration import arbitrate, summarize, ArbitrationConfig  # noqa: E402


def load_rules():
    return json.load(open(HERE / 'rules.json'))['rules']


def cmd_build(args):
    out_dir = Path(args.outdir) if args.outdir else None
    if out_dir:
        out_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    if FEATURE_EXTRACT_NODE_MODULES.exists():
        env['NODE_PATH'] = str(FEATURE_EXTRACT_NODE_MODULES)
    jobs = []
    if args.package:
        jobs.append((Path(args.package).name, Path(args.package),
                     Path(args.output) if args.output else None))
    elif args.input:
        root = Path(args.input)
        for d in sorted(p for p in root.iterdir() if p.is_dir()):
            pkg_root = d / 'package' if (d / 'package' / 'package.json').exists() else d
            if not (pkg_root / 'package.json').exists():
                print('SKIP(无 package.json):', d.name)
                continue
            jobs.append((d.name, pkg_root, out_dir / f'{d.name}.secg.json'))
    else:
        raise SystemExit('build 需要 --package 或 --input')

    fails = []
    for i, (name, pkg_root, out) in enumerate(jobs, 1):
        r = subprocess.run(['node', str(BUILDER), '--package', str(pkg_root),
                            '--output', str(out), '--compact'],
                           capture_output=True, text=True, timeout=300, env=env)
        status = 'OK' if r.returncode == 0 and out.exists() else 'FAIL'
        if status == 'FAIL':
            fails.append((name, r.stderr[:200]))
        if args.input:
            print(f'[{i}/{len(jobs)}] {status} {name}')
            if r.stderr:
                print('   ', r.stderr.strip()[:160])
    if args.input and fails:
        print(f'失败 {len(fails)} 个')
    return 1 if fails else 0


def cmd_features(args):
    rules = load_rules()
    out = open(args.output, 'w')
    n = 0
    for gf in sorted(Path(args.graphs).glob('*.json')):
        try:
            g = json.load(open(gf))
            marked, sensitive = mark_and_features(g, rules)
            v3 = v3_features(g, sensitive)
        except Exception as e:  # noqa: BLE001
            print('特征失败:', gf.name, str(e)[:100], file=sys.stderr)
            continue
        cats = Counter(cat for _, cat in sensitive.values())
        rec = {'pkg': gf.name.removesuffix('.secg.json').removesuffix('.pdcg.json'),
               'marked': {k: float(v) for k, v in marked.items()},
               'v3': {k: float(v) for k, v in v3.items()},
               'sens_total': len(sensitive),
               'categories': dict(cats)}
        out.write(json.dumps(rec) + '\n')
        n += 1
        if n % 1000 == 0:
            print(f'  {n}', file=sys.stderr)
    out.close()
    print(f'完成 {n} 包 -> {args.output}')


def cmd_arbitrate(args):
    cfg = ArbitrationConfig(threshold=args.threshold)
    preds, sens_totals, cats = {}, {}, {}
    for line in open(args.predictions):
        if not line.strip():
            continue
        d = json.loads(line)
        pkg = d['pkg']
        preds[pkg] = d.get('p_malicious', d.get('prediction', 'malicious'))
    if args.features:
        for line in open(args.features):
            if not line.strip():
                continue
            d = json.loads(line)
            sens_totals[d['pkg']] = d.get('sens_total', 0)
            cats[d['pkg']] = d.get('categories', {})
    results = arbitrate(preds, sens_totals, categories=cats or None, config=cfg)
    with open(args.output, 'w') as fh:
        for r in results:
            fh.write(json.dumps(r, ensure_ascii=False) + '\n')
    print(json.dumps(summarize(results), ensure_ascii=False))


def main():
    ap = argparse.ArgumentParser(description='SECG: 建图 / 图特征 / 证据仲裁')
    sub = ap.add_subparsers(dest='cmd', required=True)

    b = sub.add_parser('build', help='构建 SECG 图')
    b.add_argument('--package', help='单个解压包目录')
    b.add_argument('--output', help='单包输出 json 路径')
    b.add_argument('--input', help='批量: 含多个包目录的根目录')
    b.add_argument('--outdir', help='批量: 图输出目录')
    b.set_defaults(fn=cmd_build)

    f = sub.add_parser('features', help='图特征提取')
    f.add_argument('--graphs', required=True, help='图 json 目录')
    f.add_argument('--output', required=True, help='jsonl 输出路径')
    f.set_defaults(fn=cmd_features)

    a = sub.add_parser('arbitrate', help='证据仲裁')
    a.add_argument('--predictions', required=True, help='预测 jsonl ({pkg, p_malicious})')
    a.add_argument('--features', help='可选: features 子命令输出, 提供敏感证据')
    a.add_argument('--threshold', type=float, default=0.5)
    a.add_argument('--output', required=True)
    a.set_defaults(fn=cmd_arbitrate)

    args = ap.parse_args()
    sys.exit(args.fn(args))


if __name__ == '__main__':
    main()
