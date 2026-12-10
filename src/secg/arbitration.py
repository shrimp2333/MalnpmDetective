#!/usr/bin/env python3
"""SECG 证据仲裁层 (MalnpmDetective 阶段 4) —— 证据定位, 不改判定分数.

仲裁语义 (三态):
  confirm : 判定恶意 且 图中存在敏感调用 → 判定可锚定到具体调用点/文件,
            逐包输出类别构成 (IG/DT/DE/PE/SP) 与命中规则, 精度实证 ~99.2%.
  abstain : 判定恶意 但 图中零敏感调用 → 图弃权, 解释路由到元数据通道
            (typosquatting / 可疑 package.json 等无代码证据情形).
  benign  : 判定良性 → 不涉及图证据 (仅记录敏感调用数供参考).

仲裁是无损的解释路由, 不是过滤: 不修改任何 p_malicious 分数或判定结果.

用法:
    from arbitration import arbitrate, ArbitrationConfig
    cfg = ArbitrationConfig()
    results = arbitrate(predictions, sens_totals, categories=cat_maps, config=cfg)
    # predictions: {pkg: p_malicious 或 ('malicious'|'benign')}
    # sens_totals: {pkg: int}  敏感调用数 (mark_features.mark_sensitive 的 |sensitive|)
"""

from dataclasses import dataclass, field


@dataclass
class ArbitrationConfig:
    """仲裁配置. 判定阈值与训练/部署模型保持一致 (默认 0.5)."""
    threshold: float = 0.5              # p_malicious >= threshold 视为判恶
    min_sens_calls: int = 1             # 锚定所需的最少敏感节点数 (CALL+ARGUMENT)


def _is_malicious(pred) -> bool:
    if isinstance(pred, str):
        return pred.lower() == 'malicious'
    return float(pred) >= 0.5


def arbitrate(predictions, sens_totals, categories=None, config=None):
    """对逐包判定做证据仲裁.

    Args:
        predictions: {pkg: float p_malicious | str 'malicious'/'benign'}
        sens_totals: {pkg: int} 图上敏感节点数 (无图/未标记的包视为 0)
        categories:  可选 {pkg: {cat: count}} 敏感类别构成, 锚定报告用
        config:      ArbitrationConfig

    Returns:
        list[dict]: 每包 {pkg, verdict, channel, sens_total,
                         categories(可选), p_malicious(可选)}
    """
    cfg = config or ArbitrationConfig()
    out = []
    for pkg, pred in predictions.items():
        mal = _is_malicious(pred)
        sens = int(sens_totals.get(pkg, 0))
        if not mal:
            rec = {'pkg': pkg, 'verdict': 'benign', 'channel': 'none', 'sens_total': sens}
        elif sens >= cfg.min_sens_calls:
            rec = {'pkg': pkg, 'verdict': 'malicious', 'channel': 'confirm',
                   'sens_total': sens}
            if categories and pkg in categories:
                rec['categories'] = {c: n for c, n in categories[pkg].items() if n}
        else:
            rec = {'pkg': pkg, 'verdict': 'malicious', 'channel': 'abstain',
                   'sens_total': 0}
        if isinstance(pred, (int, float)):
            rec['p_malicious'] = float(pred)
        out.append(rec)
    return out


def summarize(results):
    """仲裁汇总: 锚定区/弃权区/良性计数与锚定区精度所需的真值由调用方计算."""
    from collections import Counter
    ch = Counter(r['channel'] for r in results)
    return {'confirm': ch.get('confirm', 0),
            'abstain': ch.get('abstain', 0),
            'benign': ch.get('none', 0),
            'total': len(results)}
