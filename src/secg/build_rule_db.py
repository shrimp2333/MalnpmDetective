#!/usr/bin/env python3
"""从 MalTracker sensitiveFunc.csv 构建 SECG 规则库 (rules.json) + 补充 ARGUMENT 规则.

规则格式 (论文 4.3): {id, node_type: CALL|ARGUMENT, regex, category: IG|DT|DE|PE|SP}
"""

import csv
import json
import os
import re

_HERE = os.path.dirname(os.path.abspath(__file__))
# MalTracker 的 sensitiveFunc.csv 需自行下载: https://github.com/OWASP/maltracker
CSV_PATH = os.environ.get('MALTRACKER_SENSITIVE_FUNC_CSV', '')
OUT = os.environ.get('SECG_RULES_OUT', os.path.join(_HERE, 'rules.json'))

# 模块 → 行为类别 (论文 Table 3)
MODULE_CATEGORY = {
    'fs': 'IG', 'os': 'IG', 'process': 'IG', 'path': 'IG',
    'net': 'DT', 'http': 'DT', 'https': 'DT', 'tls': 'DT', 'dns': 'DT',
    'url': 'DT', 'querystring': 'DT',
    'crypto': 'DE', 'buffer': 'DE', 'zlib': 'DE',
    'child_process': 'PE',
    'stream': 'SP',
}

# ARGUMENT 补充规则 (通用恶意参数模式, 参考实现)
ARG_RULES = [
    ('ARG_URL', r'^https?://\S+$', 'DT'),
    ('ARG_IP', r'^\d{1,3}(?:\.\d{1,3}){3}$', 'DT'),
    ('ARG_B64', r'^[A-Za-z0-9+/=]{32,}$', 'DE'),
    ('ARG_SENS_PATH', r'(/etc/(?:passwd|shadow)|\.ssh/|\.aws/|\.npmrc|/\.env|id_rsa)', 'IG'),
]

# 动态执行 CALL 规则 (eval 型混淆包的静态可见信号; MalTracker 列表未覆盖)
DYN_CALL_RULES = [
    ('CALL_eval', r'^eval$', 'PE'),
    ('CALL_Function_ctor', r'^Function$', 'PE'),
    ('CALL_vm_run', r'^(vm\.)?runIn(?:This|New|Empty)Context$', 'PE'),
    ('CALL_vm_compileFunction', r'^(vm\.)?compileFunction$', 'PE'),
    ('CALL_execScript', r'^execScript$', 'PE'),
    ('CALL_setImmediate_eval', r'^(node_eval|setImmediate)$', 'SP'),
]


def main():
    if not CSV_PATH or not os.path.isfile(CSV_PATH):
        raise SystemExit(
            '未找到 MalTracker sensitiveFunc.csv。请设置环境变量 '
            'MALTRACKER_SENSITIVE_FUNC_CSV=/path/to/sensitiveFunc.csv 后重试。'
        )
    rules = []
    seen = set()
    with open(CSV_PATH) as f:
        for api in csv.reader(f):
            api = (api[0] if api else '').strip()
            if not api:
                continue
            module = api.split('.')[0]
            cat = MODULE_CATEGORY.get(module)
            if cat is None:
                continue
            rid = f'CALL_{api.replace(".", "_")}'
            if rid in seen:
                continue
            seen.add(rid)
            rules.append({
                'id': rid, 'node_type': 'CALL',
                'regex': '^' + re.escape(api) + '$', 'category': cat,
                'source': 'MalTracker sensitiveFunc.csv',
            })
    n_call = len(rules)
    for rid, pattern, cat in ARG_RULES:
        rules.append({'id': rid, 'node_type': 'ARGUMENT',
                      'regex': pattern, 'category': cat, 'source': 'common-pattern'})
    for rid, pattern, cat in DYN_CALL_RULES:
        rules.append({'id': rid, 'node_type': 'CALL',
                      'regex': pattern, 'category': cat, 'source': 'dynamic-execution'})
    with open(OUT, 'w', encoding='utf-8') as f:
        json.dump({'n_call_rules': n_call + len(DYN_CALL_RULES),
                   'n_arg_rules': len(ARG_RULES), 'rules': rules},
                  f, ensure_ascii=False, indent=1)
    from collections import Counter
    print(f'规则库: CALL {n_call + len(DYN_CALL_RULES)} 条 (含动态执行 {len(DYN_CALL_RULES)})'
          f' + ARGUMENT {len(ARG_RULES)} 条 = {len(rules)}')
    print('CALL 类别分布:', dict(Counter(r["category"] for r in rules if r["node_type"] == "CALL")))


if __name__ == '__main__':
    main()
