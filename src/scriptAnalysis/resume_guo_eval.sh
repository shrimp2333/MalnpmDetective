#!/bin/bash
# 续跑阶段3-6: 训练 -> 双集预测 -> 指标 (阶段1/2 已完成)
set -u
# 需在已安装 src/classify/requirements.txt 依赖的 Python 环境中运行
REPO=$(cd "$(dirname "$0")/../.." && pwd)
SRC="$REPO/src"
PY="${PYTHON:-python3}"
FEAT="$REPO/data/features"
RES="$REPO/src/classify/results/guo_eval"
MODEL="$RES/rf_for_guo_eval.joblib"

echo "[resume] $(date '+%F %T') 阶段3: 旧集训练 RF"
mkdir -p "$RES"
"$PY" "$SRC/classify/train_rf_deploy_model.py" \
  --benign-dir "$FEAT/unzip_benign" \
  --malicious-dir "$FEAT/unzip_malicious" \
  --model-dir "$RES" --model-name rf_for_guo_eval.joblib || { echo "[resume] train 失败"; exit 1; }

echo "[resume] $(date '+%F %T') 阶段4: 预测新恶意集"
"$PY" "$SRC/classify/predict_rf_deploy.py" --model "$MODEL" \
  --unknown-dir "$FEAT/guo_unique_malicious" \
  --output "$RES/predictions_guo_unique_malicious.json" || { echo "[resume] predict 新集失败"; exit 1; }

echo "[resume] $(date '+%F %T') 阶段5: 预测外部良性集(FPR 参照)"
"$PY" "$SRC/classify/predict_rf_deploy.py" --model "$MODEL" \
  --unknown-dir "$FEAT/external_top_download_benign" \
  --output "$RES/predictions_external_benign.json" || { echo "[resume] predict 外部良性失败"; exit 1; }

echo "[resume] $(date '+%F %T') 阶段6: 指标汇总"
"$PY" - "$RES" <<'EOF'
import json, sys
res = sys.argv[1]
pred_new = json.load(open(f'{res}/predictions_guo_unique_malicious.json'))
pred_ben = json.load(open(f'{res}/predictions_external_benign.json'))

def stats(pred):
    items = pred['predictions'] if isinstance(pred, dict) and 'predictions' in pred else pred
    mal = sum(1 for p in items if p['predicted_label'] == 'malicious')
    return len(items), mal

n, mal = stats(pred_new)
recall = mal / n if n else 0
nb, malb = stats(pred_ben)
fpr = malb / nb if nb else 0
print('=' * 60)
print(f'新恶意集 (Guo benchmark 独有包):  样本 {n}, 判为恶意 {mal}, 检出率/召回 = {recall:.4f} ({recall*100:.2f}%)')
print(f'外部良性集 (TopDownload-Benign): 样本 {nb}, 误判恶意 {malb}, 误报率 FPR = {fpr:.4f} ({fpr*100:.2f}%)')
print('=' * 60)
EOF
echo "[resume] $(date '+%F %T') 全部完成"
