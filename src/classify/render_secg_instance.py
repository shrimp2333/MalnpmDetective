#!/usr/bin/env python3
import os as _os
_REPO = _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
"""渲染 SECG 实例图: amex-eapply-dxp-component-button-999.1.2 的完整包级调用图."""
import json, re, collections, subprocess
from pathlib import Path

BASE = Path(_REPO + '')
G = json.load(open(BASE / 'data/lpeg_pilot/pdcg_graphs_malnpmdb/amex-eapply-dxp-component-button-999.1.2.pdcg.json'))
RULES = json.load(open(_REPO + '/src/secg/rules.json'))['rules']
OUT = BASE / 'paper/cso-submission_new_CN/figure/secg_instance.pdf'

cat_rules = collections.defaultdict(list)
for r in RULES:
    if r['node_type'] == 'CALL':
        cat_rules[r['category']].append(re.compile(r['regex']))
CATS = ('IG', 'DT', 'DE', 'PE', 'SP')
CAT_CN = {'IG': '信息收集', 'DT': '数据传输', 'DE': '数据提取', 'PE': '进程执行', 'SP': '流处理'}
CAT_COLOR = {'IG': '#F59E0B', 'DT': '#3B82F6', 'DE': '#DC2626', 'PE': '#7C3AED', 'SP': '#111827'}
FONT = 'Droid Sans Fallback'

nodes = {n['id']: n for n in G['nodes']}
def call_cat(label):
    for c in CATS:
        if any(rx.search(label) for rx in cat_rules[c]):
            return c
    return None

def short_label(nid, n):
    t = n['type']
    if t == 'FILE':
        s = nid[len('FILE:'):]
        if '__lifecycle__' in s:
            return '生命周期: ' + s.split('/')[-1].replace('.js', '')
        return s.replace('package/', '')
    if t == 'CALL':
        return n['label']
    if t == 'ARGUMENT':
        return n['label'][:24]
    if t == 'PARAM':
        return '参数 ' + n['label'][:14]
    if t == 'FUNCTION_DEF':
        return 'fn ' + n['label'][:14]
    if t == 'ANONYMOUS_FUNCTION':
        return '匿名函数'
    return n['label'][:20]

lines = ['digraph SECG {',
         '  rankdir=LR; splines=true; nodesep=0.32; ranksep=0.55;',
         f'  node [fontname="{FONT}" fontsize=11];',
         f'  edge [fontname="{FONT}" fontsize=9 color="#6B7280"];',
         '  bgcolor="white";']
cat_of = {}
for nid, n in nodes.items():
    t = n['type']
    lid = nid.replace('"', "'")
    if t == 'FILE':
        is_lc = '__lifecycle__' in nid
        fill = '#D1FAE5' if is_lc else '#E5E7EB'
        lines.append(f'  "{lid}" [label="{short_label(nid, n)}" shape=box style="rounded,filled" '
                     f'fillcolor="{fill}" color="#9CA3AF"];')
    elif t == 'CALL':
        c = call_cat(n['label'])
        cat_of[nid] = c
        if c:
            fill = CAT_COLOR[c]
            fontc = 'white'
            lines.append(f'  "{lid}" [label="{c}: {n["label"]}" shape=ellipse style=filled '
                         f'fillcolor="{fill}" fontcolor="{fontc}" color="#374151"];')
        else:
            lines.append(f'  "{lid}" [label="{n["label"]}" shape=ellipse style=filled '
                         f'fillcolor="#F3F4F6" color="#D1D5DB" fontsize=10];')
    elif t == 'ARGUMENT':
        if re.search(r'(https?://|\.[a-z]{2,6}/|\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|sh|exe)', n['label'], re.I) \
           or n['label'].startswith("'") or n['label'].startswith('"'):
            lines.append(f'  "{lid}" [label="「{short_label(nid, n)}」" shape=note style=filled '
                         f'fillcolor="#FEF9C3" color="#CA8A04" fontsize=9];')
        else:
            lines.append(f'  "{lid}" [label="{short_label(nid, n)}" shape=plaintext fontsize=9 color="#9CA3AF"];')
    else:  # FUNCTION_DEF / PARAM / ANONYMOUS_FUNCTION
        fill = '#EDE9FE' if t == 'PARAM' else '#F9FAFB'
        lines.append(f'  "{lid}" [label="{short_label(nid, n)}" shape=box style="rounded,filled" '
                     f'fillcolor="{fill}" color="#D1D5DB" fontsize=9];')

STYLE = {'calls': ('', '#6B7280'), 'has_arg': ('dashed', '#9CA3AF'),
         'defines': ('dotted', '#C4C4C4'), 'has_param': ('dotted', '#C4C4C4'),
         'callback': ('solid', '#9CA3AF'), 'resolves_to_def': ('dashed', '#C4C4C4'),
         'chained_call': ('solid', '#6B7280')}
for e in G['edges']:
    st, col = STYLE.get(e['type'], ('solid', '#6B7280'))
    a = nodes[e['src']]['type'] if e['src'] in nodes else '?'
    b = nodes[e['dst']]['type'] if e['dst'] in nodes else '?'
    if a == 'ARGUMENT' or b == 'ARGUMENT':
        st, col = 'dashed', '#CA8A04'
    attr = f'style={st} color="{col}"' if st else f'color="{col}"'
    if st == 'dashed':
        attr = 'style=dashed color="%s"' % col
    lines.append(f'  "{e["src"].replace(chr(34), chr(39))}" -> "{e["dst"].replace(chr(34), chr(39))}" [{attr}];')

# 图例
lines.append('  subgraph cluster_legend {')
lines.append('    label="图例（敏感类别）"; fontname="%s"; fontsize=11; color="#D1D5DB"; style="rounded";' % FONT)
for c in CATS:
    lines.append(f'    legend_{c} [label="{c} {CAT_CN[c]}" shape=ellipse style=filled '
                 f'fillcolor="{CAT_COLOR[c]}" fontcolor="white" fontsize=10];')
lines.append('  }')
lines.append('}')
dot_src = '\n'.join(lines)
Path('/tmp/secg_instance.dot').write_text(dot_src)
r = subprocess.run(['dot', '-Tpdf', '/tmp/secg_instance.dot', '-o', str(OUT)],
                   capture_output=True, text=True)
print(r.returncode, r.stderr[:300])
subprocess.run(['dot', '-Tpng', '-r 150', '/tmp/secg_instance.dot', '-o', '/tmp/secg_instance.png'])
print('输出:', OUT, OUT.stat().st_size if OUT.exists() else 'FAIL')
