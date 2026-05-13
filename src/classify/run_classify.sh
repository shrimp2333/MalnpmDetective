#!/bin/bash
# 便捷运行脚本

# 获取脚本所在目录
SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
# SCRIPT_DIR = .../malnpmCoTresist/src/classify
# PROJECT_ROOT = malnpmCoTresist 项目根（src 的上一级）
PROJECT_ROOT="$( cd "$SCRIPT_DIR/../.." && pwd )"

# 默认路径（特征 CSV 目录；可按需修改或通过环境变量覆盖）
BENIGN_DIR="${BENIGN_DIR_OVERRIDE:-${PROJECT_ROOT}/data/features/unzip_benign}"
MALICIOUS_DIR="${MALICIOUS_DIR_OVERRIDE:-${PROJECT_ROOT}/data/features/unzip_malicious}"
# 分类结果默认写入 ${SCRIPT_DIR}/results/，文件名自动编号：
# classification_results<N>.json , misclassified_samples<N>.json

# 检查目录是否存在
if [ ! -d "$BENIGN_DIR" ]; then
    echo "Error: Benign directory not found: $BENIGN_DIR"
    exit 1
fi

if [ ! -d "$MALICIOUS_DIR" ]; then
    echo "Error: Malicious directory not found: $MALICIOUS_DIR"
    exit 1
fi

# 使用 HF 镜像站（中国大陆网络环境）
export HF_ENDPOINT=https://hf-mirror.com

# 运行分类脚本（TabPFN v2.5 为 gated 模型，需先访问 https://huggingface.co/Prior-Labs/tabpfn_2_5 接受条款，再执行 hf auth login 或设置 HF_TOKEN）
echo "Running classification..."
echo "Benign directory: $BENIGN_DIR"
echo "Malicious directory: $MALICIOUS_DIR"
echo ""

python "${SCRIPT_DIR}/classify.py" \
    --benign-dir "$BENIGN_DIR" \
    --malicious-dir "$MALICIOUS_DIR" \
    --n-splits 10 \
    --device cuda \
    --random-state 42


