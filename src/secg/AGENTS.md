# AGENTS.md — SECG 模块编码规范（供 AI 编码代理与维护者）

## 模块边界

- 本模块只负责**图证据**：建图（`secg_builder.js`）、敏感标记、图特征、证据仲裁。
- **轻量检测不在这里**：142 维特征提取在 `src/featureExtract/`、`src/scriptAnalysis/`，
  LLM package.json 分析在 `src/scriptAnalysis/`，部署入口 `src/deploy_npm_scan.py`。
- 实验脚本在 `models/PDCG/`（存档）。**不要**把一次性实验代码加进本模块。

## 不变量（违反即破坏论文可复现性）

1. **`rules.json` 冻结**：412 条规则（402 CALL-Maltracker + 6 CALL-动态执行 +
   4 ARGUMENT）在论文实验前已冻结。禁止增删改规则内容；重建规则库只能用
   `build_rule_db.py` 且需在结果文档中记录差异。
2. **五类类别体系固定**：`IG/DT/DE/PE/SP` 的含义与论文 2.3.2 节一一对应，
   不得重命名或增删。
3. **特征维度契约**：`mark_and_features` 恒返回 413+27=440 维，
   `v3_features` 恒返回 38 维。改动特征集合 = 改变论文表 7/表 8 的数字，
   必须重跑全部 RQ5 实验并更新论文，否则禁止。
4. **仲裁无副作用**：`arbitration.arbitrate` 只做解释路由，
   **禁止**在其中修改 p_malicious、过滤判定或引入阈值调优（`threshold`
   必须与部署模型判定阈值一致，默认 0.5）。
5. **确定性**：全流程不得依赖随机性；BFS 遍历顺序不得影响输出特征值
   （multi_source_bfs 的距离是唯一的，但新代码加入时注意)。

## 代码约定

- Python：类型注解可选，但公共函数必须有 docstring（含返回结构示例）；
  特征字典的键名一旦进入论文/缓存（`*_cache.jsonl`），视为**公开 API**，
  只增不改不删。
- Node：图 JSON schema 固定为
  `{pkg, files, aliases, notes, nodes:[{id,type,label,file}], edges:[{src,dst,type}]}`；
  节点/边 `type` 取值见表（6 节点类 / 7 边类），新增类型需同步论文表 9。
- 性能护栏不得移除：80 文件/包、500KB/文件（builder）；
  介数中心性 >20000 节点跳过（mark_features）。
- 缓存文件（`graph_features_cache.jsonl` 等）以 `pkg` 为主键，
  命名保留历史口径（`.pdcg.json` 后缀兼容读取，新写用 `.secg.json`）。

## 验证清单（改动后必做）

```bash
cd src/secg
# 1) 建图冒烟
node secg_builder.js --package test_cases/mal_pkg --output /tmp/mal.secg.json
python -c "import json; g=json.load(open('/tmp/mal.secg.json')); \
print(len(g['nodes']),'节点', len(g['edges']),'边')"
# 2) 特征维度
python -c "
import json, sys; sys.path.insert(0, '.')
from mark_features import mark_and_features
from structural_features import v3_features
g = json.load(open('/tmp/mal.secg.json'))
rules = json.load(open('rules.json'))['rules']
f, s = mark_and_features(g, rules); v = v3_features(g, s)
assert len(f) == 440, len(f); assert len(v) == 38, len(v)
print('维度校验通过: 440 + 38')
"
# 3) 引用完整性（仓库内不得残留 models/PDCG 运行时路径）
grep -rn "models/PDCG/pdcg_builder\|pdcg_mark_features\|models/PDCG/rules" \
  ../classify/*.py && echo "发现残留引用!" || echo "引用完整"
```

## 已知边界（勿当成 bug 修）

- CALL 节点 id 不含文件名，require 别名表按包合并使用（`mark_sensitive` 内注释）；
  精确 per-file 别名需改 builder 的节点 id 方案，属论文边界讨论范围。
- 静态图原理性盲区（字符串数组解码器、vendored 库内部调用）是**已记录的局限**
  （论文威胁小节），不是待修缺陷；对应扩展方向见
  `models/PDCG/EXPERIMENTS.md` §六（解码器常量传播、库分区）。
- `models/PDCG/__pycache__` 为历史残留，可安全删除。
