#!/usr/bin/env python3
"""
Package.json 批量检测器

简化的批量检测脚本，专门用于检测package.json文件
"""

import os
import json
import time
from typing import List, Dict, Any
from package_json_detector import DEFAULT_LLM_MODEL, PackageJsonDetector

class BatchPackageJsonAnalyzer:
    def __init__(self, model_name: str = DEFAULT_LLM_MODEL, max_retries: int = 3, retry_delay: float = 2.0):
        self.detector = PackageJsonDetector(model_name, max_retries, retry_delay)
        self.model_name = model_name
        self.max_retries = max_retries
        self.retry_delay = retry_delay

    def find_packages_with_json(self, root_dir: str) -> List[tuple]:
        """
        查找所有包含package.json的包目录
        """
        packages = []
        for item in os.listdir(root_dir):
            item_path = os.path.join(root_dir, item)
            if os.path.isdir(item_path):
                # 查找package.json文件
                package_json_path = os.path.join(item_path, 'package', 'package.json')
                if os.path.exists(package_json_path):
                    packages.append((item, package_json_path))
                else:
                    # 也检查根目录下的package.json
                    root_json_path = os.path.join(item_path, 'package.json')
                    if os.path.exists(root_json_path):
                        packages.append((item, root_json_path))
        return packages

    def analyze_batch(self, root_dir: str, output_dir: str, max_packages: int = None, 
                     delay_between_packages: float = 1.0) -> Dict[str, Any]:
        """
        批量分析package.json文件 - 每分析完一个包就保存一次
        
        Args:
            root_dir: 恶意包根目录
            output_dir: 输出目录
            max_packages: 最大处理包数量，None表示处理所有
            delay_between_packages: 包之间的延迟时间（秒）
        """
        # 创建输出目录
        os.makedirs(output_dir, exist_ok=True)
        
        # 查找所有包
        packages = self.find_packages_with_json(root_dir)
        if max_packages:
            packages = packages[:max_packages]
        
        print(f"发现 {len(packages)} 个包含package.json的包")
        print(f"使用模型: {self.model_name}")
        print(f"重试配置: 最大重试次数={self.max_retries}, 重试延迟={self.retry_delay}秒")
        
        # 统计信息
        malicious_count = 0
        start_time = time.time()
        
        # 分析每个包
        for i, (package_name, package_json_path) in enumerate(packages, 1):
            print(f"\n分析包 {i}/{len(packages)}: {package_name}")
            
            try:
                result = self.detector.analyze_package_json(package_json_path, package_name)
                
                if result['malicious']:
                    malicious_count += 1
                    print(f"  ✓ 检测到恶意包: {result['malicious_type']}")
                    print(f"  ✓ 风险评分: {result['risk_score']}/10")
                    if result['suspicious_fields']:
                        print(f"  ✓ 可疑字段: {len(result['suspicious_fields'])}个")
                else:
                    print(f"  - 正常包")
                
                # 立即保存单个包的结果
                self._save_single_package_result(result, output_dir, i, len(packages))
                
                print(f"  ✓ 结果已保存 (进度: {i}/{len(packages)})")
                
                # 添加延迟避免API限制
                time.sleep(delay_between_packages)
                
            except Exception as e:
                print(f"  ✗ 分析失败: {e}")
                error_result = {
                    'package_name': package_name,
                    'package_json_path': package_json_path,
                    'malicious': False,
                    'has_install_script': False,
                    'potential_typosquatting_pac_name': False,
                    'malicious_type': f'分析失败: {e}',
                    'suspicious_fields': [],
                    'risk_score': 0,
                    'error': str(e)
                }
                
                # 保存错误结果
                self._save_single_package_result(error_result, output_dir, i, len(packages))
        
        analysis_time = time.time() - start_time
        
        print(f"\n分析完成!")
        print(f"总包数: {len(packages)}")
        print(f"恶意包数: {malicious_count}")
        print(f"分析时间: {analysis_time:.2f}秒")
        
        return {
            'total_packages': len(packages),
            'malicious_packages': malicious_count,
            'analysis_time': analysis_time
        }
    
    def _save_single_package_result(self, result: Dict[str, Any], output_dir: str, 
                                   current_index: int, total_count: int):
        """
        保存单个包的分析结果 - 使用统一的命名格式
        """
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
            'progress': f"{current_index}/{total_count}"
        }
        
        # 使用包名作为文件名（与数据集中的名称相同）
        package_name = result['package_name']
        single_file = os.path.join(output_dir, f'{package_name}.json')
        with open(single_file, 'w', encoding='utf-8') as f:
            json.dump(single_result, f, ensure_ascii=False, indent=2)


def main():
    """
    主函数
    """
    import argparse
    
    parser = argparse.ArgumentParser(description='Package.json 批量检测器')
    parser.add_argument('--input_dir', required=True, help='输入目录（包含恶意包的目录）')
    parser.add_argument('--output_dir', required=True, help='输出目录')
    parser.add_argument(
        '--model',
        default=DEFAULT_LLM_MODEL,
        help='LLM模型名称（默认来自 cli.DEFAULT_LLM_MODEL，改一处：src/cli.py 顶部）',
    )
    parser.add_argument('--max_packages', type=int, help='最大处理包数量')
    parser.add_argument('--delay', type=float, default=1.0, help='包之间的延迟时间（秒）')
    parser.add_argument('--max_retries', type=int, default=3, help='最大重试次数')
    parser.add_argument('--retry_delay', type=float, default=2.0, help='重试延迟时间')
    
    args = parser.parse_args()
    
    # 创建分析器
    analyzer = BatchPackageJsonAnalyzer(
        model_name=args.model,
        max_retries=args.max_retries,
        retry_delay=args.retry_delay
    )
    
    # 执行批量分析
    analyzer.analyze_batch(
        root_dir=args.input_dir,
        output_dir=args.output_dir,
        max_packages=args.max_packages,
        delay_between_packages=args.delay
    )

if __name__ == '__main__':
    main()

