import os
import shutil
import argparse
import traceback
import json
import tarfile
import time
import sys

# 默认 LLM 模型名（script-analysis → package.json 分析等）。**只需在此修改一处**。
DEFAULT_LLM_MODEL = 'deepseek-v4-flash'


def _project_root() -> str:
    """malnpmCoTresist 项目根目录（与 src 同级）。"""
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_settings():
    """Load settings.

    Returns:
        Settings. path.* 若为相对路径，则相对于项目根目录解析为绝对路径。
    """
    settings_file_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'conf/settings.json')
    try:
        with open(settings_file_path, 'r') as f:
            current_settings = json.load(f)
    except FileNotFoundError:
        print(f'Error: {settings_file_path} not found!')
        exit(1)
    except json.decoder.JSONDecodeError:
        print(f'Error: {settings_file_path} is not a valid json file!')
        exit(1)

    root = _project_root()
    path_cfg = current_settings.get('path', {})
    for key, val in list(path_cfg.items()):
        if not val or not isinstance(val, str):
            continue
        if not os.path.isabs(val):
            path_cfg[key] = os.path.normpath(os.path.join(root, val))
    return current_settings

def add_mode(dir: str):
    """
    Check if the folder has read, write and execute permissions, if not, add them.
    Check if the file has read and write permissions, if not, add them.

    Args:
        dir: Folder path.
    """
    if not os.path.exists(dir):
        return
    for dirpath, dirnames, filenames in os.walk(dir):
        for dirname in dirnames:
            dir_path = os.path.join(dirpath, dirname)
            if not os.access(dir_path, os.R_OK | os.W_OK | os.X_OK):
                os.chmod(dir_path, 0o777)
        for filename in filenames:
            file_path = os.path.join(dirpath, filename)
            if not os.access(file_path, os.R_OK | os.W_OK):
                os.chmod(file_path, 0o666)

def decompress_packages(dataset_path: str, use_cache: bool = False) -> str:
    """Decompress packages.
    
    Args:
        dataset_path: Path of dataset.
        use_cache: Use cache or not.

    Returns:
        Path of decompressed dataset.
    """
    temp_base_path = os.path.abspath(f'.decompressed-packages')
    temp_dataset_path = os.path.abspath(os.path.join(temp_base_path, os.path.basename(dataset_path)))

    if use_cache and os.path.exists(temp_dataset_path):
        return temp_dataset_path
    if os.path.exists(temp_dataset_path):
        try:
            shutil.rmtree(temp_dataset_path)
        except PermissionError:
            print(f'Error: Delete temp dataset folder {temp_dataset_path} failed.')
            traceback.print_exc()
            add_mode(temp_dataset_path)
            shutil.rmtree(temp_dataset_path)
    os.makedirs(temp_dataset_path)
    dataset_names = os.listdir(dataset_path)
    for counter, file_name in enumerate(dataset_names):
        print(f'{counter + 1}/{len(dataset_names)}: Decompressing {file_name}...')
        file_path = os.path.join(dataset_path, file_name)
        try:
            # decompress .tar.gz file
            if file_name.endswith('.tar.gz'):
                tar = tarfile.open(file_path)
                temp_package_path = f'{temp_dataset_path}/{file_name[:-7]}'
                os.makedirs(temp_package_path, exist_ok=True)
                tar.extractall(path=temp_package_path)
                tar.close()
            # decompress .tgz file
            elif file_name.endswith('.tgz'):
                tar = tarfile.open(file_path)
                temp_package_path = f'{temp_dataset_path}/{file_name[:-4]}'
                os.makedirs(temp_package_path, exist_ok=True)
                tar.extractall(path=temp_package_path)
                tar.close()
        except Exception:
            print(f'Error: Decompress the package {file_name} failed.')
            traceback.print_exc()
    add_mode(temp_dataset_path)
    return temp_dataset_path

def extract_cli(args, settings):
    """Extract features from given dataset."""
    dataset_names = args.dataset
    use_cache = args.cache
    skip_decompress = getattr(args, 'skip_decompress', False)
    for dataset_name in dataset_names:
        dataset_path = os.path.join(settings['path']['datasets'], dataset_name)
        if skip_decompress:
            # 如果跳过解压缩，直接使用原始路径（假设已经是解压后的目录）
            dataset_path = os.path.abspath(dataset_path)
        else:
            # 默认行为：解压缩包
            dataset_path = os.path.abspath(decompress_packages(dataset_path, use_cache))
        if not os.path.exists(dataset_path):
            print(f'Error: Dataset path {dataset_path} not found!')
            exit(1)
        feature_path = os.path.abspath(os.path.join(settings['path']['features'], dataset_name))
        feature_position_path = os.path.abspath(os.path.join(settings['path']['feature-positions'], dataset_name))

        if os.path.exists(feature_path):
            try:
                shutil.rmtree(feature_path)
            except PermissionError:
                print(f'Error: Delete feature folder {feature_path} failed.')
                traceback.print_exc()
        os.makedirs(feature_path)

        if os.path.exists(feature_position_path):
            try:
                shutil.rmtree(feature_position_path)
            except PermissionError:
                print(f'Error: Delete feature position folder {feature_path} failed.')
                traceback.print_exc()
        os.makedirs(feature_position_path)

        try:
            cwd = os.getcwd()
            # 构建 scriptAnalysis 目录路径（在切换目录之前）
            # 获取项目根目录（malnpmCoT 目录）
            # 从当前文件路径向上找到 malnpmCoT 目录
            # src/cli.py -> 项目根 malnpmCoTresist
            project_root = _project_root()
            script_analysis_base_dir = os.path.join(project_root, 'data', 'scriptAnalysis')
            # 根据 dataset_name 构建完整的 scriptAnalysis 目录路径
            # 例如：unzip_malicious -> scriptAnalysis/unzip_malicious
            script_analysis_dir = os.path.join(script_analysis_base_dir, dataset_name)
            print(f'Dataset path: {dataset_path}')
            print(f'Feature path: {feature_path}')
            print(f'Feature position path: {feature_position_path}')
            print(f'Script analysis base dir: {script_analysis_base_dir}')
            print(f'Script analysis dir: {script_analysis_dir}')
            # 检查 scriptAnalysis 目录是否存在
            if os.path.exists(script_analysis_dir):
                print(f'Using scriptAnalysis directory: {script_analysis_dir}')
                cmd = f'npm run start -- -d {dataset_path} {feature_path} {feature_position_path} {script_analysis_dir}'
            else:
                print(f'Warning: ScriptAnalysis directory not found at {script_analysis_dir}, proceeding without it.')
                cmd = f'npm run start -- -d {dataset_path} {feature_path} {feature_position_path}'
            print(f'Executing: {cmd}')
            feature_extract_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'featureExtract')
            os.chdir(feature_extract_dir)
            exit_code = os.system(cmd)
            os.chdir(cwd)
            if exit_code != 0:
                print(f'Error: Feature extraction failed with exit code {exit_code}')
                exit(1)
        except Exception:
            print(f'Error: Extract feature of dataset {dataset_name} failed.')
            traceback.print_exc()
            exit(1)


def _resolve_package_json_for_script_analysis(package_root: str) -> tuple:
    """
    解析单包分析时的 package.json 路径与包名（与 batch 目录约定一致）。

    支持：
    - 包根目录/package/package.json（malnpmdb 解压结构）
    - 包根目录/package.json
    - 路径为 .../xxx/package 时，包名为上一级目录名
    """
    root = os.path.normpath(os.path.abspath(package_root))
    cand_nested = os.path.join(root, 'package', 'package.json')
    cand_flat = os.path.join(root, 'package.json')
    if os.path.isfile(cand_nested):
        return os.path.basename(root), cand_nested
    if os.path.isfile(cand_flat):
        base = os.path.basename(root)
        if base == 'package':
            return os.path.basename(os.path.dirname(root)), cand_flat
        return base, cand_flat
    raise FileNotFoundError(
        f'未在 {root} 下找到 package.json（已尝试 {cand_nested} 与 {cand_flat}）'
    )


def script_analysis_single_cli(args, _settings):
    """对单个解压包目录执行 package.json LLM 分析，结果写入指定 JSON 文件。"""
    package_root = os.path.abspath(os.path.expanduser(args.package))
    output_json = os.path.abspath(os.path.expanduser(args.output_json))
    if not os.path.isdir(package_root):
        print(f'Error: 包路径不是目录: {package_root}')
        exit(1)

    try:
        package_name, package_json_path = _resolve_package_json_for_script_analysis(package_root)
    except FileNotFoundError as e:
        print(f'Error: {e}')
        exit(1)

    script_analysis_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'scriptAnalysis')
    if script_analysis_dir not in sys.path:
        sys.path.insert(0, script_analysis_dir)

    from package_json_detector import PackageJsonDetector

    print(f'单包 script-analysis: {package_name}')
    print(f'package.json: {package_json_path}')
    print(f'输出 JSON: {output_json}')
    print(f'模型: {args.model}')

    detector = PackageJsonDetector(
        model_name=args.model,
        max_retries=args.max_retries,
        retry_delay=args.retry_delay,
    )
    result = detector.analyze_package_json(package_json_path, package_name)

    single_result = {
        'package_name': result['package_name'],
        'package_json_path': result['package_json_path'],
        'malicious': result['malicious'],
        'has_install_script': result.get('has_install_script', False),
        'potential_typosquatting_pac_name': result.get('potential_typosquatting_pac_name', False),
        'malicious_type': result['malicious_type'],
        'risk_score': result['risk_score'],
        'suspicious_fields': result['suspicious_fields'],
        'error': result.get('error'),
        'analysis_time': time.time(),
        'progress': '1/1',
    }

    out_dir = os.path.dirname(output_json)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(output_json, 'w', encoding='utf-8') as f:
        json.dump(single_result, f, ensure_ascii=False, indent=2)

    print(f'已写入: {output_json}')
    if result.get('error'):
        print(f'注意: 分析过程含错误信息: {result["error"]}')


def script_analysis_cli(args, settings):
    """Run package.json script analysis on given dataset (batch) or single package."""
    if args.package or args.output_json:
        if not args.package or not args.output_json:
            print('Error: 单包模式必须同时指定 --package 与 --output-json')
            exit(1)
        if args.dataset:
            print('Error: 单包模式请勿与 -d/--dataset 同时使用')
            exit(1)
        script_analysis_single_cli(args, settings)
        return

    if not args.dataset:
        print('Error: 请使用 -d/--dataset 批量分析，或使用 --package 与 --output-json 单包分析')
        exit(1)

    import subprocess

    for dataset_name in args.dataset:
        # 构建输入目录路径（解压后的包目录）
        dataset_path = os.path.join(settings['path']['datasets'], dataset_name)
        if not os.path.exists(dataset_path):
            print(f'Error: Dataset path {dataset_path} not found!')
            exit(1)

        # 构建输出目录路径
        output_dir = os.path.join(settings['path']['scriptAnalysis'], dataset_name)
        os.makedirs(output_dir, exist_ok=True)

        # 构建分析器脚本路径
        analyzer_script = os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            'scriptAnalysis',
            'batch_package_json_analyzer.py'
        )

        print(f'Running script analysis for dataset: {dataset_name}')
        print(f'Input directory: {dataset_path}')
        print(f'Output directory: {output_dir}')

        try:
            # 构建命令
            cmd = [
                sys.executable,
                analyzer_script,
                '--input_dir', dataset_path,
                '--output_dir', output_dir,
                '--model', args.model,
                '--delay', str(args.delay),
                '--max_retries', str(args.max_retries),
                '--retry_delay', str(args.retry_delay),
            ]
            if args.max_packages:
                cmd.extend(['--max_packages', str(args.max_packages)])

            print(f'Executing: {" ".join(cmd)}')
            result = subprocess.run(cmd, check=True)

            if result.returncode != 0:
                print(f'Error: Script analysis failed with exit code {result.returncode}')
                exit(1)

        except subprocess.CalledProcessError as e:
            print(f'Error: Script analysis failed: {e}')
            traceback.print_exc()
            exit(1)
        except Exception as e:
            print(f'Error: Script analysis failed: {e}')
            traceback.print_exc()
            exit(1)


def adv_generate_cli(args, settings):
    """Generate adversarial samples from given dataset."""
    import subprocess
    import sys
    
    # 构建对抗样本生成器脚本路径
    generator_script = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        'generate_adversarial_sample',
        'run.py'
    )
    
    for dataset_name in args.dataset:
        # 构建输入目录路径
        input_dir = os.path.join(settings['path']['datasets'], dataset_name)
        if not os.path.exists(input_dir):
            print(f'Error: Dataset path {input_dir} not found!')
            exit(1)
        
        # 构建输出目录路径
        output_dir = os.path.join(settings['path']['datasets'], f'adv_{dataset_name}')
        os.makedirs(output_dir, exist_ok=True)
        
        print(f'Generating adversarial samples for dataset: {dataset_name}')
        print(f'Input directory: {input_dir}')
        print(f'Output directory: {output_dir}')
        
        try:
            # 构建命令
            cmd = [
                sys.executable,
                generator_script,
                '--batch',
                '-i', input_dir,
                '-o', output_dir
            ]
            
            # 添加变换类型参数
            if args.transforms:
                cmd.extend(['-t'] + args.transforms)
            
            print(f'Executing: {" ".join(cmd)}')
            result = subprocess.run(cmd, check=True)
            
            if result.returncode != 0:
                print(f'Error: Adversarial generation failed with exit code {result.returncode}')
                exit(1)
                
            print(f'Successfully generated adversarial samples in: {output_dir}')
                
        except subprocess.CalledProcessError as e:
            print(f'Error: Adversarial generation failed: {e}')
            traceback.print_exc()
            exit(1)
        except Exception as e:
            print(f'Error: Adversarial generation failed: {e}')
            traceback.print_exc()
            exit(1)


def classify_cli(args, settings):
    """Run classification on benign and malicious feature datasets."""
    import subprocess
    import sys
    
    # 构建分类器脚本路径
    classifier_script = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        'classify',
        'classify.py'
    )
    
    # 构建特征目录路径
    if args.benign_dataset:
        benign_dir = os.path.join(settings['path']['features'], args.benign_dataset)
    else:
        benign_dir = args.benign_dir
    
    if args.malicious_dataset:
        malicious_dirs = [
            os.path.join(settings['path']['features'], d) for d in args.malicious_dataset
        ]
    else:
        malicious_dirs = list(args.malicious_dir)

    unknown_dir = None
    if getattr(args, 'predict', False):
        if args.unknown_dataset:
            unknown_dir = os.path.join(settings['path']['features'], args.unknown_dataset)
        else:
            unknown_dir = args.unknown_dir
    
    # 检查目录是否存在
    if not os.path.exists(benign_dir):
        print(f'Error: Benign directory not found: {benign_dir}')
        exit(1)
    
    for md in malicious_dirs:
        if not os.path.exists(md):
            print(f'Error: Malicious directory not found: {md}')
            exit(1)

    if getattr(args, 'predict', False):
        if not unknown_dir or not os.path.exists(unknown_dir):
            print(f'Error: Unknown directory not found: {unknown_dir}')
            exit(1)
    
    print('Running classification:')
    print(f'Benign directory: {benign_dir}')
    print(f'Malicious directories ({len(malicious_dirs)}):')
    for md in malicious_dirs:
        print(f'  - {md}')
    if getattr(args, 'predict', False):
        print(f'Unknown (query) directory: {unknown_dir}')
        print('Mode: predict (fit on labeled, infer unknown)')
    if args.results_dir:
        print(f'Results directory: {args.results_dir}')
    if args.run_id is not None:
        print(f'Run id: {args.run_id}')
    if args.output:
        print(f'Classification output (override): {args.output}')
    elif not getattr(args, 'predict', False):
        print('Classification output: auto (classify/results/classification_results<N>.json)')

    try:
        # 构建命令（默认不写 --output，由 classify.py 在 results/ 下自动编号）
        cmd = [
            sys.executable,
            classifier_script,
            '--benign-dir', benign_dir,
            '--device', args.device,
            '--random-state', str(args.random_state),
        ]
        cmd.extend(['--malicious-dir'] + malicious_dirs)
        if getattr(args, 'predict', False):
            cmd.append('--predict')
            cmd.extend(['--unknown-dir', unknown_dir])
            po = getattr(args, 'predict_output', None)
            if po:
                cmd.extend(['--predict-output', po])
        else:
            cmd.extend(['--n-splits', str(args.n_splits)])
        if args.results_dir:
            cmd.extend(['--results-dir', args.results_dir])
        if args.run_id is not None:
            cmd.extend(['--run-id', str(args.run_id)])
        if args.output:
            cmd.extend(['--output', args.output])
        
        print(f'Executing: {" ".join(cmd)}')
        result = subprocess.run(cmd, check=True)
        
        if result.returncode != 0:
            print(f'Error: Classification failed with exit code {result.returncode}')
            exit(1)
            
    except subprocess.CalledProcessError as e:
        print(f'Error: Classification failed: {e}')
        traceback.print_exc()
        exit(1)
    except Exception as e:
        print(f'Error: Classification failed: {e}')
        traceback.print_exc()
        exit(1)


if __name__ == '__main__':
    settings = load_settings()
    
    # 获取数据集列表（如果目录存在）
    datasets_dir = settings['path']['datasets']
    if os.path.exists(datasets_dir):
        DATASET_NAMES = [f for f in os.listdir(datasets_dir) 
                        if os.path.isdir(os.path.join(datasets_dir, f))]
    else:
        DATASET_NAMES = []
        print(f'Warning: Datasets directory {datasets_dir} does not exist.')
    
    # 获取特征列表（如果目录存在）
    features_dir = settings['path']['features']
    if os.path.exists(features_dir):
        FEATURE_NAMES = [f for f in os.listdir(features_dir) 
                        if os.path.isdir(os.path.join(features_dir, f))]
    else:
        FEATURE_NAMES = []

    parser = argparse.ArgumentParser(
        description='Malicious NPM Package Detection System - CLI',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  # Extract features from dataset
  python cli.py extract -d unzip_malicious

  # 单包：完整 package.json 分析，结果写入指定 JSON
  python cli.py script-analysis --package /path/to/pkg-root --output-json /path/to/out.json

  # 批量：与 settings 中数据集名一致
  python cli.py script-analysis -d unzip_malicious

  # Generate adversarial samples
  python cli.py adv-generate -d unzip_malicious -t encoding api_obfuscation

  # Run classification (cross-validation)
  python cli.py classify --benign-dataset unzip_benign --malicious-dataset unzip_malicious

  # Multiple malicious feature sets (names under path.features)
  python cli.py classify --benign-dataset unzip_benign --malicious-dataset unzip_malicious adversarial_malicious

  # Predict unknown: fit on benign+malicious CSV dirs, infer labels for a third feature dir
  python cli.py classify --predict --benign-dataset unzip_benign --malicious-dataset unzip_malicious --unknown-dataset adversarial_malicious
'''
    )
    subparsers = parser.add_subparsers(help='sub-command help', dest='subparser_name')

    # ============ extract CLI parameters ============
    parser_extract = subparsers.add_parser(
        'extract', 
        help='extract features from npm packages',
        description='Extract features from given dataset.'
    )
    parser_extract.add_argument(
        '-d', '--dataset', 
        type=str, 
        required=True, 
        help='dataset name', 
        choices=DATASET_NAMES if DATASET_NAMES else None,
        nargs='+'
    )
    parser_extract.add_argument(
        '-c', '--cache', 
        action='store_true',
        help='use cache or not', 
        default=False
    )
    parser_extract.add_argument(
        '--skip-decompress',
        action='store_true',
        help='skip decompression and directly process already decompressed package directories',
        default=False
    )

    # ============ script-analysis CLI parameters ============
    parser_script = subparsers.add_parser(
        'script-analysis',
        help='analyze package.json for malicious scripts',
        description='Analyze package.json files for malicious scripts and configurations.'
    )
    parser_script.add_argument(
        '-d', '--dataset',
        type=str,
        required=False,
        help='dataset name to analyze (batch mode; from settings path.datasets)',
        choices=DATASET_NAMES if DATASET_NAMES else None,
        nargs='+',
        default=None
    )
    parser_script.add_argument(
        '--package',
        type=str,
        default=None,
        help='single-package mode: path to extracted package root (contains package/package.json or package.json)',
    )
    parser_script.add_argument(
        '--output-json',
        type=str,
        default=None,
        help='single-package mode: path to write analysis result JSON file',
    )
    parser_script.add_argument(
        '--model',
        type=str,
        default=DEFAULT_LLM_MODEL,
        help=(
            'LLM model name for analysis (default: %(default)s; edit DEFAULT_LLM_MODEL in cli.py). '
            'Examples: deepseek-v4-flash, deepseek-v4-pro, deepseek-chat'
        ),
    )
    parser_script.add_argument(
        '--max-packages',
        type=int,
        help='maximum number of packages to analyze'
    )
    parser_script.add_argument(
        '--delay',
        type=float,
        default=1.0,
        help='delay between packages in seconds (batch mode only; default: 1.0)'
    )
    parser_script.add_argument(
        '--max-retries',
        type=int,
        default=3,
        help='LLM API max retries (default: 3; applies to batch and single)',
    )
    parser_script.add_argument(
        '--retry-delay',
        type=float,
        default=2.0,
        help='delay in seconds between retries (default: 2.0)',
    )

    # ============ adv-generate CLI parameters ============
    parser_adv = subparsers.add_parser(
        'adv-generate',
        help='generate adversarial samples',
        description='Generate adversarial samples by applying transformations to JavaScript files.'
    )
    parser_adv.add_argument(
        '-d', '--dataset',
        type=str,
        required=True,
        help='dataset name to generate adversarial samples from',
        choices=DATASET_NAMES if DATASET_NAMES else None,
        nargs='+'
    )
    parser_adv.add_argument(
        '-t', '--transforms',
        type=str,
        nargs='+',
        default=['all'],
        help='transformations to apply: encoding | binary_array | reorder | api_obfuscation | junk_injection | identifier_rename (default: all)'
    )

    # ============ classify CLI parameters ============
    parser_classify = subparsers.add_parser(
        'classify',
        help='classify packages using TabPFN',
        description='Classify npm packages as benign or malicious using TabPFN classifier.'
    )
    parser_classify.add_argument(
        '--predict',
        action='store_true',
        help='fit TabPFN on benign+malicious, then predict samples in --unknown-dataset / --unknown-dir (no cross-validation)',
    )
    parser_classify.add_argument(
        '--unknown-dataset',
        type=str,
        default=None,
        help='query feature set name under settings path.features (use with --predict)',
        choices=FEATURE_NAMES if FEATURE_NAMES else None,
    )
    parser_classify.add_argument(
        '--unknown-dir',
        type=str,
        default=None,
        help='absolute path to query feature CSV directory (alternative to --unknown-dataset; use with --predict)',
    )
    parser_classify.add_argument(
        '--predict-output',
        type=str,
        default=None,
        help='with --predict: JSON output path (default: results-dir/predictions_unknown<N>.json)',
    )
    parser_classify.add_argument(
        '--benign-dataset',
        type=str,
        help='benign dataset name (from features directory)',
        choices=FEATURE_NAMES if FEATURE_NAMES else None
    )
    parser_classify.add_argument(
        '--malicious-dataset',
        type=str,
        nargs='+',
        help='one or more malicious dataset names (under features directory)',
        choices=FEATURE_NAMES if FEATURE_NAMES else None
    )
    parser_classify.add_argument(
        '--benign-dir',
        type=str,
        help='direct path to benign feature CSV directory (alternative to --benign-dataset)'
    )
    parser_classify.add_argument(
        '--malicious-dir',
        type=str,
        nargs='+',
        help='one or more paths to malicious feature CSV directories (alternative to --malicious-dataset)',
    )
    parser_classify.add_argument(
        '--n-splits',
        type=int,
        default=10,
        help='number of folds for cross-validation (default: 10)'
    )
    parser_classify.add_argument(
        '--device',
        type=str,
        default='cuda',
        help=(
            'TabPFN 设备: cpu | cuda | cuda:N（默认 cuda；若 GPU0 显存已满可改用 cuda:1 或 '
            'CUDA_VISIBLE_DEVICES=1 python ... --device cuda）'
        ),
    )
    parser_classify.add_argument(
        '--results-dir',
        type=str,
        default=None,
        help='directory for classification_results<N>.json and misclassified_samples<N>.json (default: src/classify/results)'
    )
    parser_classify.add_argument(
        '--run-id',
        type=int,
        default=None,
        help='fixed run number N; if omitted, auto-increment from existing files in results-dir'
    )
    parser_classify.add_argument(
        '-o', '--output',
        type=str,
        default=None,
        help='optional: explicit path for classification JSON (misclassified still uses results-dir + run id)'
    )
    parser_classify.add_argument(
        '--random-state',
        type=int,
        default=42,
        help='random state for reproducibility (default: 42)'
    )

    args = parser.parse_args()

    subparser_name = args.subparser_name
    if subparser_name == 'extract':
        extract_cli(args, settings)
    elif subparser_name == 'script-analysis':
        script_analysis_cli(args, settings)
    elif subparser_name == 'adv-generate':
        adv_generate_cli(args, settings)
    elif subparser_name == 'classify':
        # 验证 classify 参数
        if not args.benign_dataset and not args.benign_dir:
            parser_classify.error('Either --benign-dataset or --benign-dir must be specified')
        if not args.malicious_dataset and not args.malicious_dir:
            parser_classify.error('Either --malicious-dataset or --malicious-dir must be specified')
        if getattr(args, 'predict', False):
            if not args.unknown_dataset and not args.unknown_dir:
                parser_classify.error('--predict requires either --unknown-dataset or --unknown-dir')
        classify_cli(args, settings)
    else:
        parser.print_help()
        exit(1)