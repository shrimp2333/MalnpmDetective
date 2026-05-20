# Classification Experiment Scripts

These scripts add the three paper-facing checks used to strengthen the
evaluation section. They accept the same per-package feature CSV directories as
`classify.py`.

## 0. Forward Ablation (6 Sets)

This is the main ablation used in the paper. It reports the six-step forward
build-up:

1. `legacy_static_flags`
2. `legacy_static_flags + api_behavior_counts`
3. `+ script_analysis`
4. `+ obfuscation`
5. `+ package_structure`
6. `full`

```bash
python src/classify/feature_ablation.py \
  --benign-dir /path/to/data/features/unzip_benign \
  --malicious-dir /path/to/data/features/unzip_malicious [/path/to/data/features/adv_malicious] \
  --ablation-mode forward
```

Outputs:

- `forward_ablation_results.json`
- `ablation_results.json`
- `spearman_correlation.csv`
- `high_correlation_pairs.csv`
- `correlation_meta.json`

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

## 2.5 RQ2 Script-Analysis Feature Sensitivity

Runs the same TabPFN out-of-fold protocol as the forward ablation, but focuses
on the package.json / LLM-derived script-analysis features. By default it runs
the paper-facing `core` checks:

1. `script_analysis_only`
2. `full`
3. `full_without_script_analysis`
4. `full_without_hasMaliciousScript`
5. `full_without_packageJSONRiskScore`
6. `full_without_hasMaliciousScript_and_packageJSONRiskScore`

```bash
python src/classify/feature_ablation.py \
  --benign-dir /path/to/data/features/unzip_benign \
  --malicious-dir /path/to/data/features/unzip_malicious \
  --ablation-mode rq2-script \
  --skip-corr
```

Add `--rq2-detail extended` to also run single-field diagnostics:
`hasMaliciousScript_only`, `packageJSONRiskScore_only`,
`script_analysis_without_hasMaliciousScript`, and
`script_analysis_without_packageJSONRiskScore`.

Outputs:

- `rq2_script_feature_results.json`
- `ablation_results.json`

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
