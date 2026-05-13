# AGENTS.md

This repository implements a malicious NPM package detection pipeline centered on four cooperating modules:

1. Adversarial sample generation
2. LLM-based `package.json` script analysis
3. AST and package-level feature extraction
4. TabPFN-based classification

The codebase is research-oriented and mixes Python orchestration with a Node.js/TypeScript feature extractor. Keep changes narrow, favor existing command-line entry points, and preserve data format compatibility between stages.

## Repository Map

- `src/cli.py`: main orchestration entry point for extraction, script analysis, adversarial generation, and classification.
- `src/conf/settings.json`: shared path configuration. Relative paths are resolved against the repository root by `src/cli.py`.
- `src/configure.py`: interactive helper for updating the configured dataset and output paths.
- `src/scriptAnalysis/`: LLM-driven `package.json` analysis utilities.
- `src/featureExtract/`: Node.js and TypeScript AST feature extraction engine.
- `src/generate_adversarial_sample/`: adversarial JavaScript transformation pipeline.
- `src/classify/`: TabPFN training, cross-validation, prediction, and result export.
- `paper/`: manuscript and paper assets, not required for the runtime pipeline.

## Primary Workflows

### 1. Feature extraction

Use `src/cli.py extract` to process one or more datasets. The extractor can either:

- decompress `.tar.gz` or `.tgz` packages into `.decompressed-packages/`, or
- consume already-unpacked package directories with `--skip-decompress`.

Output contracts:

- feature CSVs: `path.features/<dataset_name>/`
- feature position JSONs: `path.feature-positions/<dataset_name>/`

### 2. LLM `package.json` analysis

Use `src/cli.py script-analysis` for either:

- batch analysis of a configured dataset, or
- single-package analysis via `--package` and `--output-json`.

Batch outputs are written under `path.scriptAnalysis/<dataset_name>/`.

### 3. Adversarial sample generation

Use `src/cli.py adv-generate` to transform JavaScript-bearing package trees and create `adv_<dataset_name>` siblings under the configured dataset root.

### 4. Classification

Use `src/cli.py classify` to:

- run cross-validation over benign and one or more malicious feature sets, or
- fit on labeled data and predict an unknown feature set with `--predict`.

Classification artifacts default to `src/classify/results/` unless overridden.

## Conventions For Future Changes

- Prefer extending `src/cli.py` over creating parallel ad hoc entry scripts.
- Preserve the current file-level interfaces between modules:
  - feature extractor consumes package directories and optionally script-analysis JSON directories
  - classifier consumes per-package CSV feature files
  - adversarial generation emits package directories that can re-enter the extraction pipeline
- Keep path handling relative to `src/conf/settings.json` unless there is a strong reason to change the contract.
- Avoid silently changing CSV or JSON output schemas; downstream code assumes stable field names.
- Keep research outputs in `src/classify/results/` and derived data directories out of source modules when possible.

## Local Setup Expectations

- Python is required for orchestration, adversarial generation, script analysis, and classification.
- Node.js is required for `src/featureExtract/` and the JS transforms under `src/generate_adversarial_sample/js/`.
- The feature extractor should be compiled before running extraction workflows.

## Documentation Expectations

- Update the root `README.md` when changing pipeline stages, setup steps, or CLI usage.
- Update module-local READMEs when behavior changes inside `src/classify/` or `src/featureExtract/`.
- Prefer documenting the end-to-end pipeline from the root README, and reserve subdirectory READMEs for module-specific detail.
