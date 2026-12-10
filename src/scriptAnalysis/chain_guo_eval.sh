#!/bin/bash
# 一条龙: LLM 补跑 -> 特征提取 -> 旧集训练 RF -> 新恶意集/外部良性集预测 -> 指标
# 环境变量: DEEPSEEK_API_KEY(必填, 供 LLM 分析使用)、
#           MALNPMDB_MALICIOUS_DIR(必填, 解压后恶意包目录)、PYTHON(可选)、LLM_MODEL(可选)
set -u
REPO=$(cd "$(dirname "$0")/../.." && pwd)
SRC="$REPO/src"
PYC="${PYTHON:-python3}"
IN="${MALNPMDB_MALICIOUS_DIR:?请先 export MALNPMDB_MALICIOUS_DIR=<解压后的恶意包目录>}"
OUTJ="$REPO/data/scriptAnalysis/guo_unique_malicious"
FEAT="$REPO/data/features"
RES="$REPO/src/classify/results/guo_eval"
MODEL="$RES/rf_for_guo_eval.joblib"

echo "[chain] $(date '+%F %T') 阶段1: LLM 批量分析(补跑)"
cd "$SRC/scriptAnalysis"
for R in 1 2 3 4; do
  "$PYC" concurrent_batch_analyzer.py --input_dir "$IN" --output_dir "$OUTJ" \
    --model "${LLM_MODEL:-deepseek-chat}" --workers 8 --delay 0
  read -r BAD TOTAL <<< "$("$PYC" -c "
import json, glob, os
bad = total = 0
for f in glob.glob('$OUTJ/*.json'):
    total += 1
    try:
        if json.load(open(f)).get('error'): bad += 1
    except Exception: bad += 1
print(bad, total)")"
  echo "[chain] 第 $R 轮: JSON=$TOTAL error=$BAD"
  if [ "$BAD" -eq 0 ] && [ "$TOTAL" -ge 5453 ]; then echo "[chain] LLM 分析完成"; break; fi
done

echo "[chain] $(date '+%F %T') 阶段2: 特征提取"
cd "$SRC"
"$PYC" cli.py extract -d guo_unique_malicious --skip-decompress || { echo "[chain] extract 失败"; exit 1; }

echo "[chain] $(date '+%F %T') 阶段3: 旧集训练 RF"
mkdir -p "$RES"
"$PYC" "$SRC/classify/train_rf_deploy_model.py" \
  --benign-dir "$FEAT/unzip_benign" \
  --malicious-dir "$FEAT/unzip_malicious" \
  --model-dir "$RES" --model-name rf_for_guo_eval.joblib || { echo "[chain] train 失败"; exit 1; }

echo "[chain] $(date '+%F %T') 阶段4: 预测新恶意集"
"$PYC" "$SRC/classify/predict_rf_deploy.py" --model "$MODEL" \
  --unknown-dir "$FEAT/guo_unique_malicious" \
  --output "$RES/predictions_guo_unique_malicious.json" || { echo "[chain] predict 新集失败"; exit 1; }

echo "[chain] $(date '+%F %T') 阶段5: 预测外部良性集(FPR 参照)"
"$PYC" "$SRC/classify/predict_rf_deploy.py" --model "$MODEL" \
  --unknown-dir "$FEAT/external_top_download_benign" \
  --output "$RES/predictions_external_benign.json" || { echo "[chain] predict 外部良性失败"; exit 1; }

echo "[chain] $(date '+%F %T') 阶段6: 指标汇总"
"$PYC" - "$RES" <<'EOF'
import json, sys, glob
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
echo "[chain] $(date '+%F %T') 全部完成"
