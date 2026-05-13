# npm 包分类工具

使用 TabPFN 对 npm 包特征进行分类，预测 benign 或 malicious 标签。

## 功能

- ✅ 从 CSV 特征文件加载数据
- ✅ 自动处理 boolean 和数值特征
- ✅ 使用 TabPFN 进行分类
- ✅ 交叉验证评估模型性能
- ✅ 详细的分类报告和混淆矩阵

## 安装依赖

```bash
pip install -r requirements.txt
```

## 使用方法

### 基本用法

```bash
python classify.py \
    --benign-dir /path/to/features/unzip_benign \
    --malicious-dir /path/to/features/malicious
```

### 完整参数

```bash
python classify.py \
    --benign-dir /path/to/features/unzip_benign \
    --malicious-dir /path/to/features/malicious \
    --n-splits 5 \
    --device cpu \
    --output classification_results.json \
    --random-state 42
```

### 参数说明

- `--benign-dir`: benign 特征文件目录（必需）
- `--malicious-dir`: malicious 特征文件目录（必需）
- `--n-splits`: 交叉验证折数（默认：5）
- `--device`: 设备类型，'cpu' 或 'cuda'（默认：cpu）
- `--output`: 结果输出文件（默认：classification_results.json）
- `--random-state`: 随机种子（默认：42）

## 输出

脚本会输出：

1. **控制台输出**：
   - 数据加载信息
   - 交叉验证准确率
   - 每折的准确率
   - 详细的分类报告
   - 混淆矩阵

2. **JSON 文件**：
   - 交叉验证准确率（均值和标准差）
   - 每折的准确率分数
   - 整体准确率
   - 分类报告（precision, recall, F1-score）
   - 混淆矩阵

## 示例

### 方法 1：使用便捷脚本（推荐）

```bash
# 在 classify 目录下运行
./run_classify.sh
```

### 方法 2：直接使用 Python 脚本

```bash
# 使用默认参数（在 malnpmCoTresist 仓库内）
cd /path/to/malnpmCoTresist/src/classify
python classify.py \
    --benign-dir ../../data/features/unzip_benign \
    --malicious-dir ../../data/features/malicious

# 使用 GPU 和 10 折交叉验证
python classify.py \
    --benign-dir ../../data/features/unzip_benign \
    --malicious-dir ../../data/features/malicious \
    --n-splits 10 \
    --device cuda

# 指定输出文件
python classify.py \
    --benign-dir ../../data/features/unzip_benign \
    --malicious-dir ../../data/features/malicious \
    --output my_results.json
```

## 数据格式

CSV 文件格式应为：
```
feature_name,value
hasInstallScript,false
includeIP,false
useBase64Conversion,true
...
```

脚本会自动处理：
- `true` → 1
- `false` → 0
- 数值 → float

## 注意事项

- TabPFN 在处理小型数据集（样本量不超过 10,000）时表现优异
- 如果使用 GPU，确保已安装 CUDA 版本的 PyTorch
- 交叉验证使用分层 K 折，保持类别比例
- 确保 CSV 文件格式正确：每行一个特征，格式为 `特征名,值`
- 脚本会自动处理 boolean 值（true/false）和数值

## 输出示例

运行后会看到类似以下输出：

```
============================================================
Loading benign samples...
Loading 4289 CSV files from ...
Loaded 4289 samples with 23 features
============================================================
Loading malicious samples...
...
============================================================
CROSS-VALIDATION RESULTS
============================================================
Number of folds: 5
Number of samples: 4289
Number of features: 23

Cross-validation Accuracy: 0.9234 ± 0.0123

Per-fold Accuracy Scores:
  Fold 1: 0.9156
  Fold 2: 0.9289
  ...

Overall Accuracy: 0.9234

Classification Report:
              precision    recall  f1-score   support

benign           0.9234    0.9156    0.9195      2144
malicious         0.9234    0.9312    0.9273      2145

...
```

结果会保存到 JSON 文件中，包含详细的评估指标。

