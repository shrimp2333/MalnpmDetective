# SECG — Sensitive Evidence Call Graph（敏感证据调用图）

MalnpmDetective 的**阶段 3（图建模）与阶段 4（证据仲裁）**运行时模块。
基本表示沿用参数化数据流调用图（PDCG-RuleDetector, JKSU-CIS 2026,
DOI: 10.1007/s44443-026-01121-7），在其上新增生命周期脚本桥接、模块别名解析、
TypeScript 规范化、412 条敏感规则标记、78 维图特征与证据仲裁层。

> 论文定位：**图的价值在于证据定位而非检测增益**——包级图特征与手工特征
> 信息冗余（RQ5 消融），但图证据可将 99.2% 的恶意判定锚定到具体调用点。

## 模块构成

| 文件 | 职责 |
|---|---|
| `secg_builder.js` | 图构建器（Node/Babel）：包目录 → 6 类节点 / 7 类边的包级调用图；生命周期脚本 → `__lifecycle__/<hook>.js` 虚拟文件；require 别名与 TS `__importDefault` 规范化 |
| `rules.json` | 敏感规则库：**412 条**（402 Maltracker CALL + 6 动态执行 CALL + 4 ARGUMENT 模式），五类 IG/DT/DE/PE/SP |
| `mark_features.py` | 敏感标记 + 规则匹配特征（413）+ 敏感子图统计（27）= **440 维** |
| `structural_features.py` | 结构模式特征 **38 维**：类别对可达性 / 骨架可达性 / 参数外传比 / 跨文件共现 |
| `arbitration.py` | 证据仲裁层：confirm / abstain / benign 三态解释路由（不改判定分数） |
| `cli.py` | 统一 CLI：`build` / `features` / `arbitrate` |
| `build_rule_db.py` | 从 MalTracker sensitiveFunc.csv 重建规则库 |
| `test_cases/` | 最小测试包（benign_pkg / mal_pkg）与期望图输出 |

## 使用方式一：轻量检测（LLM + AST，不经本模块）

批量筛查的默认路径，**毫秒级/包，无需建图**：

```bash
# 下载 → package.json LLM 语义分析 → AST/API 行为/混淆/结构特征 → 142 维 → TabPFN
python src/deploy_npm_scan.py --packages <pkg-name-list> --out results/
```

特征提取器在 `src/featureExtract/` 与 `src/scriptAnalysis/`，LLM 配置见
`src/cli.py`（`DEFAULT_LLM_MODEL`）。142 维向量即可完成检测；
此路径的判定若缺乏代码证据，由使用方式二补充解释。

## 使用方式二：图仲裁（SECG 全流程）

对被判恶意的包（或全部包）建图、提特征、做证据仲裁：

```bash
# 1) 建图（单包 / 批量）
python src/secg/cli.py build --package /path/to/unzipped-pkg --output /tmp/pkg.secg.json
python src/secg/cli.py build --input /path/to/unzipped_root --outdir /path/to/graphs

# 2) 图特征（440 + 38 维）+ 敏感证据（sens_total / categories）
python src/secg/cli.py features --graphs /path/to/graphs --output /tmp/feats.jsonl

# 3) 证据仲裁：判恶且有敏感调用 → confirm（锚定到调用点）；
#    判恶但零敏感调用 → abstain（解释路由到元数据通道）
python src/secg/cli.py arbitrate --predictions /tmp/preds.jsonl \
    --features /tmp/feats.jsonl --output /tmp/arb.jsonl
```

`arbitrate` 的输入是轻量检测（方式一）的逐包预测
（jsonl，每行 `{"pkg": ..., "p_malicious": ...}`）。
仲裁是**无损的解释路由**：不修改任何判定分数，只回答
"这个判定有没有代码证据、证据在哪"。

### Python API

```python
import sys; sys.path.insert(0, 'src/secg')
import json
from mark_features import mark_and_features, mark_sensitive
from structural_features import v3_features
from arbitration import arbitrate, ArbitrationConfig

g = json.load(open('pkg.secg.json'))
rules = json.load(open('src/secg/rules.json'))['rules']

feats, sensitive = mark_and_features(g, rules)   # 440 维图特征 + 标记字典
v3 = v3_features(g, sensitive)                   # 38 维结构模式
results = arbitrate({'pkg': 0.97}, {'pkg': len(sensitive)})   # → channel='confirm'
```

## 特征维度速查

| 设置 | 维数 | 构成 |
|---|---|---|
| 轻量检测（方式一） | 142 | AST/API 行为 + 混淆 + 包结构 + 4 个 LLM 元数据特征 |
| 无 LLM | 138 | 142 − `script_analysis` 组 |
| +标记特征 | 578 | 138 + 440 |
| +结构模式 | 620 | 142 + 440 + 38 |
| 仅图 | 478 | 440 + 38 |

## 性能参考

- 建图：15–33 包/s（8 并发，80 文件/包、500KB/文件护栏）
- 标记 + 特征：约 5–15 包/s（大图介数中心性 >20000 节点自动跳过）
- 仲裁：毫秒级（纯查表）

## 实验存档

论文全部图实验脚本（消融 / GNN 对照 / 诊断）保留在
`models/PDCG/`（历史命名存档，其引用已指向本模块），
结果产物在 `src/classify/results/guo_eval/`，
实验记录见 `models/PDCG/EXPERIMENTS.md` 与 `models/PDCG/FPR_STRUCTURE_FINDINGS.md`。
