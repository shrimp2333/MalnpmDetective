"""SECG (Sensitive Evidence Call Graph) —— MalnpmDetective 阶段 3/4.

模块构成:
  secg_builder.js       图构建器 (Node/Babel): 包 → 6 类节点 / 7 类边的调用图
  rules.json            敏感规则库: 412 条 (402 Maltracker CALL + 6 动态执行 + 4 ARGUMENT)
  mark_features.py      敏感标记 + 规则匹配特征 (413) + 敏感子图统计 (27) = 440 维
  structural_features.py 结构模式特征 (38 维): 类别对可达 / 骨架可达 / 数据流外传
  arbitration.py        证据仲裁层: confirm / abstain / benign 三态解释路由
  cli.py                统一 CLI: build / features / arbitrate
"""

from mark_features import mark_and_features, mark_sensitive  # noqa: F401
from structural_features import v3_features  # noqa: F401
from arbitration import arbitrate, summarize, ArbitrationConfig  # noqa: F401
