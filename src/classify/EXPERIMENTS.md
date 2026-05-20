# Classification Experiment Scripts

These scripts add the three paper-facing checks used to strengthen the
evaluation section. They accept the same per-package feature CSV directories as
`classify.py`.

## 1. Package-Name / Version Grouped Split

Keeps all versions of the same package name in the same fold. This reduces
overestimation from near-duplicate package versions.

```bash
python src/classify/package_group_split.py \
  --benign-dir /path/to/data/features/unzip_benign \
  --malicious-dir /path/to/data/features/unzip_malicious \
  --n-splits 10 \
  --device cuda
```

Outputs:

- `package_group_split_results<N>.json`
- `package_group_split_misclassified<N>.json`
- `package_group_split_folds<N>.csv`

## 2. Package.json Semantic Feature Distribution

Summarizes the four package.json semantic features by benign/malicious label:
`hasMaliciousScript`, `hasInstallScript`, `packageJSONRiskScore`, and
`potentialTyposquattingPacName`.

```bash
python src/classify/package_json_feature_stats.py \
  --benign-dir /path/to/data/features/unzip_benign \
  --malicious-dir /path/to/data/features/unzip_malicious
```

Outputs:

- `package_json_feature_stats<N>.json`
- `package_json_feature_distribution<N>.csv`
- `package_json_risk_score_bins<N>.csv`

## 3. Obfuscation Feature Distribution

Summarizes obfuscation features over benign, natural malicious, and optionally
adversarial malicious packages.

```bash
python src/classify/obfuscation_feature_stats.py \
  --benign-dir /path/to/data/features/unzip_benign \
  --malicious-dir /path/to/data/features/unzip_malicious \
  --adversarial-dir /path/to/data/features/adversarial_malicious
```

Outputs:

- `obfuscation_feature_stats<N>.json`
- `obfuscation_feature_aggregate<N>.csv`
- `obfuscation_feature_distribution<N>.csv`
- `obfuscation_top_packages<N>.csv`
