#!/bin/bash
# 探测 LLM 端点恢复后自动续跑批量分析 + 特征提取
# 恢复条件: 端点能正常返回内容
# 环境变量: DEEPSEEK_API_KEY(必填)、DEEPSEEK_API_URL(可选)、
#           MALNPMDB_MALICIOUS_DIR(必填, 解压后的恶意包目录)、LLM_MODEL(可选)
set -u
REPO=$(cd "$(dirname "$0")/../.." && pwd)
SRC="$REPO/src"
PY="${PYTHON:-python3}"
KEY="${DEEPSEEK_API_KEY:?请先 export DEEPSEEK_API_KEY=<你的密钥>}"
URL="${DEEPSEEK_API_URL:-https://api.deepseek.com/v1/chat/completions}"
IN="${MALNPMDB_MALICIOUS_DIR:?请先 export MALNPMDB_MALICIOUS_DIR=<解压后的恶意包目录>}"
OUT="$REPO/data/scriptAnalysis/guo_unique_malicious"
MODEL="${LLM_MODEL:-deepseek-chat}"

echo "[auto] $(date '+%F %T') 开始探测网关..."
while true; do
  RESP=$(curl -s -m 60 "$URL" -H "Content-Type: application/json" -H "Authorization: Bearer $KEY" \
    -d "{\"model\":\"$MODEL\",\"messages\":[{\"role\":\"user\",\"content\":\"reply OK\"}],\"max_tokens\":10,\"stream\":false}")
  if echo "$RESP" | grep -q '"content"'; then
    echo "[auto] $(date '+%F %T') 网关已恢复, 启动批量分析"
    break
  fi
  echo "[auto] $(date '+%F %T') 未恢复: $(echo "$RESP" | head -c 120)"
  sleep 600
done

cd "$SRC/scriptAnalysis"
# 阶段1: LLM 批量分析 (断点续跑, 重复执行直到无 error 无缺失)
for ROUND in 1 2 3; do
  "$PY" concurrent_batch_analyzer.py --input_dir "$IN" --output_dir "$OUT" \
    --model "$MODEL" --workers 4 --delay 0.5
  BAD=$("$PY" -c "
import json, glob
n=0
for f in glob.glob('$OUT/*.json'):
    try:
        if json.load(open(f)).get('error'): n+=1
    except Exception: n+=1
print(n)")
  TOTAL=$(ls "$OUT" | wc -l)
  echo "[auto] 第 $ROUND 轮完成: JSON=$TOTAL, error=$BAD"
  if [ "$BAD" -eq 0 ] && [ "$TOTAL" -ge 5453 ]; then break; fi
done

# 阶段2: 特征提取
cd "$SRC"
"$PY" cli.py extract -d guo_unique_malicious --skip-decompress
echo "[auto] $(date '+%F %T') 全部完成: 特征输出见 data/features/guo_unique_malicious/"
