#!/usr/bin/env python3
"""
并发版 package.json 批量检测器

- 输出 JSON 格式与 batch_package_json_analyzer._save_single_package_result 完全一致
- 支持断点续跑：输出文件已存在的包自动跳过
- 线程池并发调用 LLM（IO 密集，线程即可）

用法示例:
python concurrent_batch_analyzer.py \
    --input_dir ../../dataset/malnpmdb/guo_unique_malicious \
    --output_dir ../../data/scriptAnalysis/guo_unique_malicious \
    --model deepseek-medium --workers 12
"""

import os
import sys
import json
import time
import argparse
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
_SRC_DIR = os.path.dirname(_SCRIPT_DIR)
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from package_json_detector import DEFAULT_LLM_MODEL, PackageJsonDetector  # noqa: E402

_print_lock = threading.Lock()
_stats = {'done': 0, 'malicious': 0, 'error': 0, 'total': 0, 't0': time.time()}

# 全局请求节流：北邮网关限流 30 req/min per user，留余量取 2.2s/请求 ≈ 27 req/min
MIN_REQUEST_INTERVAL = 2.2
_rate_lock = threading.Lock()
_last_request_ts = [0.0]


def rate_gate():
    """跨线程全局节流：保证任意两次 LLM 请求间隔不小于 MIN_REQUEST_INTERVAL。"""
    with _rate_lock:
        now = time.time()
        wait = _last_request_ts[0] + MIN_REQUEST_INTERVAL - now
        if wait > 0:
            time.sleep(wait)
            now = time.time()
        _last_request_ts[0] = now


def find_packages_with_json(root_dir):
    packages = []
    for item in sorted(os.listdir(root_dir)):
        item_path = os.path.join(root_dir, item)
        if os.path.isdir(item_path):
            nested = os.path.join(item_path, 'package', 'package.json')
            flat = os.path.join(item_path, 'package.json')
            if os.path.exists(nested):
                packages.append((item, nested))
            elif os.path.exists(flat):
                packages.append((item, flat))
    return packages


def save_single(result, output_dir):
    single = {
        'package_name': result['package_name'],
        'package_json_path': result['package_json_path'],
        'malicious': result['malicious'],
        'has_install_script': result.get('has_install_script', False),
        'potential_typosquatting_pac_name': result.get('potential_typosquatting_pac_name', False),
        'malicious_type': result['malicious_type'],
        'risk_score': result['risk_score'],
        'suspicious_fields': result['suspicious_fields'],
        'error': result.get('error'),
        'analysis_time': time.time(),
        'progress': f"{_stats['done']}/{_stats['total']}",
    }
    with open(os.path.join(output_dir, f"{result['package_name']}.json"), 'w', encoding='utf-8') as f:
        json.dump(single, f, ensure_ascii=False, indent=2)


def worker(name, pkg_json_path, output_dir, detector, delay):
    rate_gate()
    result = detector.analyze_package_json(pkg_json_path, name)
    save_single(result, output_dir)
    if delay > 0:
        time.sleep(delay)
    with _print_lock:
        _stats['done'] += 1
        if result.get('error'):
            _stats['error'] += 1
        if result['malicious']:
            _stats['malicious'] += 1
        d = _stats['done']
        if d % 50 == 0 or d == _stats['total']:
            el = time.time() - _stats['t0']
            eta = el / d * (_stats['total'] - d) if d else 0
            print(f"[{d}/{_stats['total']}] malicious={_stats['malicious']} "
                  f"error={_stats['error']} elapsed={el:.0f}s eta={eta:.0f}s", flush=True)


def main():
    ap = argparse.ArgumentParser(description='并发 package.json 批量检测器（断点续跑）')
    ap.add_argument('--input_dir', required=True)
    ap.add_argument('--output_dir', required=True)
    ap.add_argument('--model', default=DEFAULT_LLM_MODEL)
    ap.add_argument('--workers', type=int, default=12)
    ap.add_argument('--max_retries', type=int, default=3)
    ap.add_argument('--retry_delay', type=float, default=2.0)
    ap.add_argument('--limit', type=int, default=None, help='仅处理前 N 个未完成的包（测试用）')
    ap.add_argument('--delay', type=float, default=0.0, help='每线程完成一个包后的休眠秒数（限流节流）')
    args = ap.parse_args()

    os.makedirs(args.output_dir, exist_ok=True)
    packages = find_packages_with_json(args.input_dir)

    def _is_good(path):
        """已完成且无错误的结果才算完成；error 结果重跑覆盖。"""
        try:
            return not json.load(open(path)).get('error')
        except Exception:
            return False

    # 断点续跑：跳过成功输出，error/缺失的重新分析
    todo = [(n, p) for n, p in packages
            if not _is_good(os.path.join(args.output_dir, f'{n}.json'))]
    if args.limit:
        todo = todo[:args.limit]

    print(f'发现 {len(packages)} 个包，已完成 {len(packages) - len(todo)}，待处理 {len(todo)}，'
          f'模型 {args.model}，并发 {args.workers}', flush=True)
    if not todo:
        return

    _stats['total'] = len(todo)
    detector = PackageJsonDetector(model_name=args.model,
                                   max_retries=args.max_retries,
                                   retry_delay=args.retry_delay)

    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futures = [ex.submit(worker, n, p, args.output_dir, detector, args.delay) for n, p in todo]
        for fut in as_completed(futures):
            try:
                fut.result()
            except Exception as e:
                with _print_lock:
                    _stats['error'] += 1
                    print(f'worker 异常: {e}', flush=True)

    el = time.time() - _stats['t0']
    print(f"\n完成! 总数 {_stats['total']} | 恶意 {_stats['malicious']} | "
          f"错误 {_stats['error']} | 用时 {el:.0f}s", flush=True)


if __name__ == '__main__':
    main()
