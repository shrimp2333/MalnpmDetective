# MalnpmDetective

MalnpmDetective is a research-oriented pipeline for malicious NPM package detection. It combines LLM-based `package.json` inspection, AST and package-level feature extraction, adversarial sample generation, and TabPFN classification into one workflow.

## What The Project Contains

The repository is organized around four main modules:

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

The repository tracks runnable code only: datasets (`data/`), experiment outputs (`results/`, `src/classify/results/`), build products (`dist/`, `out/`, `node_modules/`), and manuscript sources (`paper/`) are kept local and excluded via `.gitignore`.

## Repository Layout

```text
MalnpmDetective/
├── AGENTS.md
├── README.md
├── .env.example
└── src/
    ├── cli.py
    ├── configure.py
    ├── conf/
    │   └── settings.json
    ├── scriptAnalysis/
    ├── featureExtract/
    ├── generate_adversarial_sample/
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

In practice, the modules are loosely coupled, so you can run them independently if you already have intermediate artifacts.

## Configuration

Edit [src/conf/settings.json](src/conf/settings.json) or run [src/configure.py](src/configure.py).

Current path fields:

- `path.datasets`: dataset root
- `path.features`: extracted feature output root
- `path.feature-positions`: feature position JSON output root
- `path.scriptAnalysis`: LLM script analysis output root

Relative paths in `settings.json` are resolved against the repository root by `src/cli.py`.

## Installation

### Python

The repository uses Python for orchestration and model-side tasks. Install module-specific dependencies as needed:

```bash
pip install -r src/classify/requirements.txt
pip install -r src/generate_adversarial_sample/requirements.txt
```

The script-analysis module also depends on Python packages such as `requests`.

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
| `LLM_MODEL` | no | Model name used by the batch scripts; defaults to `DEFAULT_LLM_MODEL` in `src/cli.py` |
| `MALNPMDB_ROOT` | no | Dataset root; defaults to the parent directory of this repository |
| `MALNPMDB_MALICIOUS_DIR` | per script | Decompressed malicious package directory for the `src/scriptAnalysis/*.sh` drivers |
| `MALTRACKER_SENSITIVE_FUNC_CSV` | for `src/secg/build_rule_db.py` | Path to MalTracker `sensitiveFunc.csv` |
| `PYTHON` | no | Interpreter used by shell drivers; defaults to `python3` |

## Data Expectations

The extractor supports two dataset layouts.

### Compressed packages

The default `extract` flow expects dataset directories containing `.tar.gz` or `.tgz` files:

```text
datasets/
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
datasets/
└── unzip_malicious/
    ├── package-a/
    │   └── package/
    │       └── package.json
    ├── package-b/
    │   └── package.json
    └── ...
```

## Common Commands

Run commands from `src/` unless you provide full paths.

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

By default, classification outputs are written into `src/classify/results/`.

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

`src/secg/` builds `package.json`-rooted call graphs with `secg_builder.js`, marks sensitive API usage with the rule base in `src/secg/rules.json`, and derives structural features through `structural_features.py`. `arbitration.py` turns a verdict plus its graph evidence into anchored / unanchored outcomes, which is how the pipeline separates "is this package malicious" from "can we point at the offending code".

```bash
python src/secg/cli.py --help
node src/secg/secg_builder.js --help
```

Rebuilding `rules.json` requires MalTracker's `sensitiveFunc.csv`:

```bash
MALTRACKER_SENSITIVE_FUNC_CSV=/path/to/sensitiveFunc.csv python src/secg/build_rule_db.py
```

## Existing Documentation

- [src/README.md](src/README.md): older extractor-focused notes
- [src/classify/README.md](src/classify/README.md): classifier-specific notes

Those files are still useful for module-local detail, but this README is the primary project-level entry point.
