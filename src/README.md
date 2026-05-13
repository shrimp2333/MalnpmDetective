# npm 包特征提取工具

这是一个简化的 npm 包特征提取工具，只包含包解压和特征提取功能。

## 功能

- ✅ 包解压：支持 `.tar.gz` 和 `.tgz` 格式
- ✅ 特征提取：从 npm 包中提取恶意性检测特征
- ❌ 模型训练（已移除）
- ❌ 预测功能（已移除）

## 目录结构

```
src/
├── cli.py                    # 主命令行工具
├── configure.py              # 配置工具（可选）
├── conf/
│   └── settings.json        # 配置文件
└── featureExtract/          # 特征提取模块（Node.js）
    ├── package.json
    ├── tsconfig.json
    └── src/
        └── ...
```

## 配置

编辑 `conf/settings.json` 设置路径：

```json
{
    "path": {
        "datasets": "/path/to/datasets",        # 数据集目录
        "features": "features",                  # 特征输出目录（相对路径）
        "feature-positions": "feature-positions" # 特征位置输出目录（相对路径）
    }
}
```

## 使用方法

### 1. 准备数据集

将 npm 包（`.tar.gz` 或 `.tgz` 格式）放在数据集目录下：

```
datasets/
├── dataset1/
│   ├── package1.tar.gz
│   ├── package2.tgz
│   └── ...
└── dataset2/
    └── ...
```

### 2. 运行特征提取

```bash
# 提取单个数据集的特征（默认会解压 .tar.gz/.tgz 文件）
python cli.py extract -d dataset1

# 提取多个数据集的特征
python cli.py extract -d dataset1 dataset2

# 使用缓存（如果已解压过）
python cli.py extract -d dataset1 -c

# 跳过解压缩，直接处理已解压的包目录
python cli.py extract -d dataset1 --skip-decompress
```

**注意**：使用 `--skip-decompress` 选项时，数据集目录应该包含已解压的包目录，每个包目录应该包含 `package.json` 文件。目录结构示例：

```
datasets/
└── dataset1/
    ├── package1/
    │   └── package.json
    ├── package2/
    │   └── package.json
    └── ...
```

### 3. 输出结果

特征文件会保存在：
- `features/{dataset_name}/` - CSV 特征文件
- `feature-positions/{dataset_name}/` - JSON 位置信息文件

## 依赖

### Python 依赖

- Python 3.6+
- 标准库（无需额外安装）

### Node.js 依赖

进入 `featureExtract` 目录安装：

```bash
cd featureExtract
npm install
npm run compile  # 编译 TypeScript
```

## 工作流程

### 默认模式（解压缩模式）

1. **解压包**：从数据集目录读取 `.tar.gz`/`.tgz` 文件并解压到临时目录
2. **提取特征**：调用 `featureExtract` 模块分析每个包
3. **保存结果**：将特征保存为 CSV 文件，位置信息保存为 JSON 文件

### 跳过解压缩模式（`--skip-decompress`）

1. **直接处理**：直接使用数据集目录中的已解压包目录
2. **提取特征**：调用 `featureExtract` 模块分析每个包
3. **保存结果**：将特征保存为 CSV 文件，位置信息保存为 JSON 文件

## 注意事项

- 确保 `featureExtract` 目录存在且已安装依赖
- 确保有足够的磁盘空间存储解压后的包
- 特征提取过程可能需要较长时间，取决于包的数量和大小

## 故障排除

### 问题：找不到 featureExtract 目录

**解决**：确保 `featureExtract` 目录在 `src/` 目录下，或修改 `cli.py` 中的路径。

### 问题：npm 命令失败

**解决**：
```bash
cd featureExtract
npm install
npm run compile
```

### 问题：权限错误

**解决**：工具会自动尝试修复权限，如果仍有问题，手动设置：
```bash
chmod -R 755 featureExtract
chmod -R 755 features
chmod -R 755 feature-positions
```

