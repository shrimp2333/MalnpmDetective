# MalnpmDetective

MalnpmDetective is a research-oriented pipeline for malicious NPM package detection. It combines LLM-based `package.json` inspection, AST and package-level feature extraction, adversarial sample generation, and TabPFN classification into one workflow.

## What The Project Contains

The repository is organized around five main modules:

1. `src/generate_adversarial_sample/`
   Generates transformed package variants for robustness and adversarial evaluation.
2. `src/scriptAnalysis/`
   Uses an LLM to inspect `package.json` for suspicious install scripts, typosquatting signals, risky dependencies, and other supply-chain indicators.
3. `src/featureExtract/`
   Extracts static features from package contents with a Node.js and TypeScript AST pipeline, and can incorporate script-analysis outputs.
4. `src/classify/`
   Trains and evaluates a TabPFN classifier on extracted CSV features, and supports unknown-set prediction.
5. `src/secg/`
   Builds package-level call graphs (SECG/PDCG), marks sensitive calls, computes graph statistics, and arbitrates evidence for each malicious verdict.

Python orchestration for these modules lives in [src/cli.py](src/cli.py) and shared paths live in [src/conf/settings.json](src/conf/settings.json).

The repository tracks the source code plus one trained deployment model under `models/`. Datasets (`data/`), experiment outputs (`results/`, `src/classify/results/`), build products (`dist/`, `out/`, `node_modules/`), and manuscript sources (`paper/`) stay local and are excluded via `.gitignore`.

## Repository Layout

```text
MalnpmDetective/
├── AGENTS.md
├── README.md
├── .env.example
├── .gitignore
├── models/
│   ├── malnpmdetective_rf_malnpmdb.joblib
│   └── malnpmdetective_rf_malnpmdb.metadata.json
└── src/
    ├── cli.py
    ├── configure.py
    ├── README.md
    ├── conf/
    │   └── settings.json
    ├── scriptAnalysis/
    │   └── lpeg/
    ├── featureExtract/
    ├── generate_adversarial_sample/
    │   └── js/
    ├── classify/
    └── secg/
```

## End-To-End Pipeline

The intended workflow is:

1. Prepare benign and malicious package datasets.
2. Optionally generate adversarial variants from an existing malicious dataset.
3. Run LLM-based `package.json` analysis for a dataset or a single package.
4. Extract structural and AST-derived features from package directories.
5. Train or evaluate the TabPFN classifier on the resulting feature CSV files.
6. Optionally build package-level call graphs and run evidence arbitration on the verdicts (`src/secg/`).

In practice, the modules are loosely coupled, so you can run them independently if you already have intermediate artifacts.

## Configuration

Edit [src/conf/settings.json](src/conf/settings.json) or run [src/configure.py](src/configure.py).

Current path fields:

- `path.datasets`: dataset root
- `path.features`: extracted feature output root
- `path.feature-positions`: feature position JSON output root
- `path.scriptAnalysis`: LLM script analysis output root

Relative paths in `settings.json` are resolved against the repository root by `src/cli.py`. The committed default points at `../dataset/malnpmdb`, i.e. a dataset directory next to this repository. Datasets are not distributed with the code, so point `path.datasets` at your own copy before running the pipeline.

## Installation

### Python

The repository uses Python for orchestration and model-side tasks. Install module-specific dependencies as needed:

```bash
pip install -r src/classify/requirements.txt
pip install -r src/generate_adversarial_sample/requirements.txt
```

The script-analysis module additionally needs `requests` (it is not part of the classifier requirements file):

```bash
pip install requests
```

### Node.js

Install dependencies for the feature extractor:

```bash
cd src/featureExtract
npm install
npm run compile
```

Install dependencies for adversarial JavaScript transforms:

```bash
cd src/generate_adversarial_sample/js
npm install
```

The call-graph builders in `src/secg/` and `src/scriptAnalysis/lpeg/` do not have their own `package.json`: they resolve `@babel/parser` and `@babel/traverse` from `src/featureExtract/node_modules`, so install the extractor dependencies first (as above). `src/secg/cli.py` sets `NODE_PATH` accordingly.

## Environment Variables

Credentials are never stored in the repository. Copy `.env.example` to `.env`, fill in your key, then load it:

```bash
cp .env.example .env
set -a; source .env; set +a
```

| Variable | Required | Meaning |
|---|---|---|
| `DEEPSEEK_API_KEY` | yes, for `script-analysis` | LLM credential; the detector fails fast when it is missing |
| `DEEPSEEK_API_URL` | no | OpenAI-compatible endpoint, defaults to the official DeepSeek API |
| `LLM_MODEL` | no | Model name used by the `src/scriptAnalysis/*.sh` drivers; `cli.py` defaults to `DEFAULT_LLM_MODEL` |
| `MALNPMDB_ROOT` | no | Dataset root used by the graph-building and arbitration scripts; defaults to the parent directory of this repository |
| `MALNPMDB_MALICIOUS_DIR` | per script | Decompressed malicious package directory for the `src/scriptAnalysis/*.sh` drivers |
| `MALTRACKER_SENSITIVE_FUNC_CSV` | for `src/secg/build_rule_db.py` | Path to MalTracker `sensitiveFunc.csv` |
| `PYTHON` | no | Interpreter used by shell drivers; defaults to `python3` |

`settings.json` is still the single source of truth for the `cli.py` pipeline; `MALNPMDB_ROOT` only affects the standalone experiment scripts under `src/classify/`.

## Pre-trained Model

`models/malmnpmdetective_rf_malnpmdb.joblib` (7.9 MB, trained 2026-05-27) is a RandomForestClassifier deployment artifact trained on 6501 MalnpmDB packages (3243 benign / 3258 malicious) using the 142-feature schema; its `.metadata.json` records the exact `feature_columns`, class order, and training counts.

```bash
# predict an extracted feature directory (CSV files) with the shipped RF model
python src/classify/predict_rf_deploy.py \
  --model models/malmnpmdetective_rf_malnpmdb.joblib \
  --unknown-dir data/features/unzip_malicious \
  --output /tmp/predictions.json

# or use it inside the end-to-end scan
python src/deploy_npm_scan.py --packages lodash \
  --rf-model models/malmnpmdetective_rf_malnpmdb.joblib
```

To retrain, use `src/classify/train_rf_deploy_model.py`; its default output directory is `data/models` (gitignored), so retraining does not overwrite the tracked model unless `--model-dir models` is passed.

## Data Expectations

The extractor supports two dataset layouts.

### Compressed packages

The default `extract` flow expects dataset directories containing `.tar.gz` or `.tgz` files:

```text
<path.datasets>/        (default: ../dataset/malnpmdb)
└── unzip_malicious/
    ├── pkg-a.tgz
    ├── pkg-b.tar.gz
    └── ...
```

### Already decompressed packages

When using `--skip-decompress`, each dataset directory should contain package folders with either:

- `package/package.json`, or
- `package.json` at the package root

Example:

```text
<path.datasets>/        (default: ../dataset/malnpmdb)
└── unzip_malicious/
    ├── package-a/
    │   └── package/
    │       └── package.json
    ├── package-b/
    │   └── package.json
    └── ...
```

## Common Commands

The `cli.py` examples below assume the current directory is `src/`. Commands that spell out `src/secg/cli.py` or `src/deploy_npm_scan.py` are meant to be run from the repository root.

### 1. Extract features

```bash
python cli.py extract -d unzip_malicious
python cli.py extract -d unzip_benign unzip_malicious
python cli.py extract -d unzip_malicious --skip-decompress
python cli.py extract -d unzip_malicious -c
```

Outputs:

- `data/features/<dataset_name>/`: per-package CSV feature files
- `data/featurePositions/<dataset_name>/`: per-package JSON position metadata

### 2. Run LLM `package.json` analysis

Batch mode:

```bash
python cli.py script-analysis -d unzip_malicious
python cli.py script-analysis -d unzip_malicious --model deepseek-v4-flash
```

Single-package mode:

```bash
python cli.py script-analysis \
  --package /path/to/package-root \
  --output-json /path/to/result.json
```

This stage is intended to detect suspicious install hooks, typosquatting-like naming, risky dependency declarations, hidden entry points, and suspicious binary or configuration fields.

### 3. Generate adversarial samples

```bash
python cli.py adv-generate -d unzip_malicious
python cli.py adv-generate -d unzip_malicious -t encoding api_obfuscation
```

This creates sibling datasets named `adv_<dataset_name>` under the configured dataset root.

### 4. Run classification

Cross-validation:

```bash
python cli.py classify \
  --benign-dataset unzip_benign \
  --malicious-dataset unzip_malicious
```

Multiple malicious feature sets:

```bash
python cli.py classify \
  --benign-dataset unzip_benign \
  --malicious-dataset unzip_malicious adv_unzip_malicious
```

Predict an unknown feature set:

```bash
python cli.py classify \
  --predict \
  --benign-dataset unzip_benign \
  --malicious-dataset unzip_malicious \
  --unknown-dataset adv_unzip_malicious
```

By default, classification outputs are written into `src/classify/results/` (gitignored). Use `--results-dir` to redirect, `--device cpu` when no GPU is available, and `--n-splits` to change the fold count.

### 5. Build call graphs and arbitrate verdicts

```bash
# single package
python src/secg/cli.py build --package /path/to/unzipped-pkg --output /tmp/pkg.secg.json

# a directory of packages
python src/secg/cli.py build --input /path/to/unzipped_root --outdir /path/to/graphs

# graph features (440 + 38 dims) and sensitive evidence
python src/secg/cli.py features --graphs /path/to/graphs --output /tmp/feats.jsonl

# evidence arbitration over per-package predictions
python src/secg/cli.py arbitrate --predictions /tmp/preds.jsonl \
  --features /tmp/feats.jsonl --output /tmp/arb.jsonl
```

See [src/secg/README.md](src/secg/README.md) for the graph schema, rule categories, and the confirm / abstain routing semantics.

### 6. End-to-end deployment scan

[src/deploy_npm_scan.py](src/deploy_npm_scan.py) chains download, LLM analysis, feature extraction, and prediction for named packages or a streaming view of the npm registry:

```bash
python src/deploy_npm_scan.py --packages lodash @scope/pkg@1.0.0 --work-dir /tmp/scan
python src/deploy_npm_scan.py --watch --watch-seconds 3600 --work-dir /tmp/scan
```

It needs `DEEPSEEK_API_KEY` for the LLM stage and a labeled feature set for training (`--benign-features` / `--malicious-features`, defaulting to `data/features/unzip_benign` and `data/features/unzip_malicious`). Pass `--rf-model` to predict with a saved RF model, otherwise it fits TabPFN on the fly. Use the `--skip-*` flags to resume from an intermediate stage.

## Module Notes

### Adversarial sample generation

The generator copies package trees, skips bulky or irrelevant directories such as `node_modules`, and applies JavaScript or TypeScript source transformations through the Node-based transform runner in `src/generate_adversarial_sample/js/`.

### LLM-based `package.json` analysis

The script-analysis module is focused on metadata and lifecycle-script signals rather than full-source semantics. It is best used as an early detection stage or as auxiliary context for feature extraction.

### AST feature extraction

The feature extractor is the main structural analysis stage. It processes package trees, emits per-package CSV features, and can consume script-analysis output directories when they exist.

### TabPFN classifier

The classifier expects per-package CSV feature files and supports both evaluation and unknown-set inference. It also writes misclassified sample inventories for downstream error analysis.

### Package-level call graph and evidence arbitration

`src/secg/` builds `package.json`-rooted call graphs with `secg_builder.js`, marks sensitive API usage with the rule base in `src/secg/rules.json`, and derives structural features through `structural_features.py`. `arbitration.py` turns a verdict plus its graph evidence into a three-way explanation (confirm / abstain / benign), which is how the pipeline separates "is this package malicious" from "can we point at the offending code".

```bash
python src/secg/cli.py build --help
python src/secg/cli.py features --help
python src/secg/cli.py arbitrate --help
```

Calling the builder directly requires the extractor's node modules on `NODE_PATH`:

```bash
NODE_PATH=src/featureExtract/node_modules node src/secg/secg_builder.js \
  --package /path/to/unzipped-pkg --output /tmp/pkg.secg.json
```

Rebuilding `rules.json` requires MalTracker's `sensitiveFunc.csv`:

```bash
MALTRACKER_SENSITIVE_FUNC_CSV=/path/to/sensitiveFunc.csv python src/secg/build_rule_db.py
```

## Existing Documentation

- [AGENTS.md](AGENTS.md): module map, data-format contracts, and conventions for contributors
- [src/README.md](src/README.md): older extractor-focused notes
- [src/classify/README.md](src/classify/README.md): classifier-specific notes
- [src/classify/EXPERIMENTS.md](src/classify/EXPERIMENTS.md): ablation and grouped-split experiments for RQ1–RQ3; the newer `experiments_gnn_*`, `experiments_lpeg_*`, and `rq5_*` scripts describe their setup in the module docstring
- [src/secg/README.md](src/secg/README.md): graph schema, 412-rule base, and arbitration semantics

Those files are still useful for module-local detail, but this README is the primary project-level entry point.
