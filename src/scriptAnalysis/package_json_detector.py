#!/usr/bin/env python3
"""
Package.json 恶意检测器

专门检测 package.json 文件中的恶意配置
- 检测 scripts 字段中的恶意命令
- 检测 dependencies 字段中的可疑依赖
- 检测 main 字段中的可疑入口文件
"""

import json
import os
import re
import sys
import threading
import time
from typing import Dict, Any
import requests

# 默认模型与 cli.DEFAULT_LLM_MODEL 同源（单一修改处：malnpmCoTresist/src/cli.py 顶部）
_SRC_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)
from cli import DEFAULT_LLM_MODEL

# 2026-09-21: 已切回官方 API（限流宽松）。保留全局节流框架防失控，间隔放宽至 0.5s。
# 撞 429 时设置全局冷却屏障：所有线程统一等待，避免重试风暴自我锁死。
_MIN_REQUEST_INTERVAL = 0.5
_RATE_LOCK = threading.Lock()
_LAST_REQUEST_TS = [0.0]
_COOLDOWN_UNTIL = [0.0]


def _rate_gate():
    with _RATE_LOCK:
        now = time.time()
        wait = _LAST_REQUEST_TS[0] + _MIN_REQUEST_INTERVAL - now
        cooldown = _COOLDOWN_UNTIL[0] - now
        if cooldown > wait:
            wait = cooldown
        if wait > 0:
            time.sleep(wait)
            now = time.time()
        _LAST_REQUEST_TS[0] = now


def _sanitize_llm_text(text: str) -> str:
    """
    移除/替换可能触发 LLM API 或传输层问题的字符：NUL、C0/C1 控制符（保留 \\t \\n \\r）、孤代理项。
    不要求缩短长度，只做非法/危险字符清理。
    """
    if not text:
        return text
    out = []
    for ch in text:
        o = ord(ch)
        if ch in '\t\n\r':
            out.append(ch)
        elif o == 0 or (0x01 <= o <= 0x08) or o in (0x0B, 0x0C) or (0x0E <= o <= 0x1F) or o == 0x7F:
            continue
        elif 0x80 <= o <= 0x9F:
            continue
        elif 0xD800 <= o <= 0xDFFF:
            out.append('\ufffd')
        else:
            out.append(ch)
    return ''.join(out)


class PackageJsonDetector:
    def __init__(self, model_name: str = DEFAULT_LLM_MODEL, max_retries: int = 3, retry_delay: float = 2.0):
        # API 凭据从环境变量读取，不入库：
        #   DEEPSEEK_API_KEY  必填
        #   DEEPSEEK_API_URL  可选，默认官方端点（兼容 OpenAI 协议的网关也可填入）
        self.deepseek_api_key = os.environ.get('DEEPSEEK_API_KEY', '').strip()
        self.deepseek_api_url = os.environ.get(
            'DEEPSEEK_API_URL', 'https://api.deepseek.com/v1/chat/completions'
        ).strip()
        if not self.deepseek_api_key:
            raise RuntimeError(
                '未设置 DEEPSEEK_API_KEY 环境变量。请先执行 export DEEPSEEK_API_KEY=sk-xxx '
                '（或在项目根目录 .env 中配置后 source .env）。'
            )
        self.deepseek_model = model_name
        self.max_retries = max_retries
        self.retry_delay = retry_delay

    def _make_api_request_with_retry(self, data: Dict[str, Any], timeout_duration: int) -> Dict[str, Any]:
        """
        带重试机制的API请求
        """
        headers = {
            'Authorization': f'Bearer {self.deepseek_api_key}',
            'Content-Type': 'application/json'
        }
        
        last_error = None
        attempt = 0
        consecutive_429 = 0
        # 2026-09-21: 北邮网关限流 30 req/min per user。429 时尊重 retry-after 头等待，
        # 且不消耗普通重试次数（连续 429 超过 12 次才放弃，约 12 分钟）。
        while attempt < self.max_retries:
            try:
                print(f"API请求尝试 {attempt + 1}/{self.max_retries}")
                _rate_gate()
                resp = requests.post(self.deepseek_api_url, headers=headers, json=data, timeout=timeout_duration)
                if resp.status_code == 429:
                    consecutive_429 += 1
                    if consecutive_429 > 30:
                        return {'success': False, 'result_json': None,
                                'error': '连续 429 限流超过 30 次，放弃本包（稍后断点重跑会自动重做）'}
                    try:
                        wait = int(float(resp.headers.get('retry-after', '60'))) + 2
                    except (TypeError, ValueError):
                        wait = 62
                    # 设置全局冷却：所有线程经 _rate_gate 统一等待，避免重试风暴
                    with _RATE_LOCK:
                        new_cd = time.time() + wait
                        if new_cd > _COOLDOWN_UNTIL[0]:
                            _COOLDOWN_UNTIL[0] = new_cd
                    print(f"触发限流(429)，全进程冷却 {wait}s（{consecutive_429}/30）")
                    continue
                consecutive_429 = 0
                if not resp.ok:
                    detail = (resp.text or "").strip()[:4000]
                    if detail:
                        print(f"API 响应 {resp.status_code}: {detail}")
                resp.raise_for_status()
                content = resp.json()['choices'][0]['message']['content']
                
                # 尝试提取JSON
                match = re.search(r'\{.*\}', content, re.DOTALL)
                if match:
                    result_json = json.loads(match.group(0))
                    return {
                        'success': True,
                        'result_json': result_json,
                        'error': None
                    }
                else:
                    return {
                        'success': False,
                        'result_json': None,
                        'error': f'LLM未返回结构化JSON，原始输出：{content}'
                    }
                    
            except requests.exceptions.Timeout as e:
                last_error = f"请求超时: {e}"
                print(f"请求超时，尝试 {attempt + 1}/{self.max_retries}")
                attempt += 1
                if attempt < self.max_retries:
                    time.sleep(self.retry_delay)

            except requests.exceptions.RequestException as e:
                extra = ""
                if isinstance(e, requests.exceptions.HTTPError) and e.response is not None:
                    extra = (e.response.text or "").strip()[:4000]
                    if extra:
                        extra = f" | {extra}"
                last_error = f"请求错误: {e}{extra}"
                print(f"请求错误: {e}{extra}")
                attempt += 1
                if attempt < self.max_retries:
                    time.sleep(self.retry_delay)
                    
            except json.JSONDecodeError as e:
                last_error = f"JSON解析错误: {e}"
                print(f"JSON解析错误: {e}")
                break
                
            except Exception as e:
                last_error = f"未知错误: {e}"
                print(f"未知错误: {e}")
                break
        
        return {
            'success': False,
            'result_json': None,
            'error': last_error
        }

    def analyze_package_json(self, package_json_path: str, package_name: str) -> Dict[str, Any]:
        """
        分析package.json文件 - 泛用性方案
        """
        try:
            with open(package_json_path, 'r', encoding='utf-8', errors='replace') as f:
                package_data = json.load(f)
            
            # 构建分析内容 - 传递完整 package.json 数据
            analysis_content = self._build_analysis_content(package_data)
            
            # 调用LLM分析
            result = self._analyze_with_llm(analysis_content, package_name)
            
            return {
                'package_name': package_name,
                'package_json_path': package_json_path,
                'malicious': result.get('malicious', False),
                'has_install_script': result.get('has_install_script', False),
                'potential_typosquatting_pac_name': result.get('potential_typosquatting_pac_name', False),
                'malicious_type': result.get('malicious_type', ''),
                'suspicious_fields': result.get('suspicious_fields', []),
                'risk_score': result.get('risk_score', 0),
                'error': result.get('error')
            }
            
        except Exception as e:
            return {
                'package_name': package_name,
                'package_json_path': package_json_path,
                'malicious': False,
                'has_install_script': False,
                'potential_typosquatting_pac_name': False,
                'malicious_type': f'分析package.json失败: {e}',
                'suspicious_fields': [],
                'risk_score': 0,
                'error': str(e)
            }

    def _build_analysis_content(self, package_data: dict) -> str:
        """
        构建分析内容：将完整 package.json 以 JSON 形式提供给模型（不删减字段）。
        对无法直接 JSON 序列化的值使用 str() 表示，以保留整体结构。
        对序列化结果做 prompt 侧非法字符清理（不改变 JSON 语义外的长度策略）。
        """
        raw = json.dumps(package_data, ensure_ascii=False, indent=2, default=str)
        return _sanitize_llm_text(raw)

    def _analyze_with_llm(self, analysis_content: str, package_name: str) -> Dict[str, Any]:
        """
        使用LLM分析package.json内容
        """
        if not self.deepseek_api_key:
            return {
                'malicious': False,
                'has_install_script': False,
                'potential_typosquatting_pac_name': False,
                'malicious_type': '未配置API KEY',
                'suspicious_fields': [],
                'risk_score': 0,
                'error': 'API KEY未配置'
            }

        prompt = f"""
你是一个专业的NPM包安全分析专家。请分析以下 NPM 包 **完整 package.json**（见下方 JSON）的恶意性与供应链风险。

```json
{analysis_content}
```

## 分析要求

### 1. 重点关注字段
关注以下常含恶意或高危配置的字段（若存在）：

**scripts字段**：
- 检查install、preinstall、postinstall等安装脚本
- 识别可疑的系统命令、网络请求、文件操作

**dependencies相关字段**：
- 检查dependencies/devDependencies/peerDependencies/optionalDependencies中的可疑依赖
- 检查bundledDependencies中的预打包依赖

**main/bin/exports字段**：
- 检查入口文件是否包含恶意指令
- 检查exports字段是否隐藏可疑入口

**name/version字段**：
- 检查包名是否可能存在Typosquatting
- 检查版本号是否异常

**Binary/Gypfile字段**：
- 检查binary.host是否为可疑地址（IP地址、HTTP协议、非官方托管）
- 检查gypfile是否触发原生代码编译
- 识别从外部下载预编译二进制的行为

**Config/Overrides字段**：
- 检查config字段是否包含恶意配置
- 检查overrides字段是否覆盖安全依赖版本

**Unpkg/Jsdelivr字段**：
- 检查是否有可疑的CDN分发配置

**其它未列出的字段**

### 2. 恶意行为类型（泛用性分类）
**代码执行类**：
- **Malicious Install Script**: 安装时执行恶意命令
- **System Command Execution**: 执行危险的系统命令
- **Native Code Compilation**: 可疑的原生代码编译配置

**网络操作类**：
- **Suspicious Binary Download**: 从可疑服务器下载二进制
- **Insecure Download Source**: 使用HTTP或IP地址下载
- **Data Exfiltration**: 数据窃取行为

**入口隐藏类**：
- **Hidden Entry Point**: 隐藏的恶意入口文件
- **Command Injection**: 命令注入风险

**依赖混淆类**：
- **Typosquatting**: 拼写混淆攻击
- **Dependency Confusion**: 依赖混淆攻击

### 3. 风险评分（泛用性标准）
根据发现的问题严重程度，给出0-10的风险评分：
- 0-2: 低风险，正常包
- 3-5: 中等风险，需要关注
- 6-8: 高风险，很可能恶意
- 9-10: 极高风险，确定恶意

### 4. 输出格式
请以JSON格式返回分析结果：
{{
  "malicious": true/false,
  "has_install_script": true/false,
  "potential_typosquatting_pac_name": true/false,
  "malicious_type": "具体的恶意类型和判断依据",
  "risk_score": 0-10的整数,
  "suspicious_fields": [
    {{
      "field": "字段名（如scripts/binary/dependencies等）",
      "content": "具体的可疑内容",
      "type": "恶意类型",
      "description": "详细描述可疑之处，30词以内",
      "severity": "low/medium/high"
    }}
  ]
}}

**注意**：
- 只报告真正可疑的字段，不要误报正常的包配置
- 描述要具体明确，说明为什么可疑
- 如果所有字段都正常，suspicious_fields为空数组
- 恶意判断要基于实际的安全风险
- 如果存在install/preinstall/postinstall脚本，则has_install_script为true
- **potential_typosquatting_pac_name**：当存在 Typosquatting 或依赖混淆等「模仿知名包名/版本」的实质风险时为 true，否则 false
"""

        data = {
            "model": self.deepseek_model,
            "messages": [
                {"role": "user", "content": prompt}
            ],
            # 2026-09-21: 已切回官方 API，恢复 thinking 参数（v4 默认开启思考链，本任务只需最终 JSON，显式关闭）
            # 2026-09-17: 北邮网关(myai.bupt.edu.cn, litellm 代理)不支持该参数，传参会 400，已弃用该网关
            "thinking": {"type": "disabled"},
            "temperature": 0.1,
            "max_tokens": 2000,
            "stream": False
        }

        # 2026-09-21: v4-flash 默认开启 thinking 推理，60s 常不够，提到 180s
        timeout_duration = 180
        api_result = self._make_api_request_with_retry(data, timeout_duration)
        
        if api_result['success']:
            result_json = api_result['result_json']
            typo_flag = bool(
                result_json.get('potential_typosquatting_pac_name', result_json.get('has_typosquatting', False))
            )
            raw_fields = result_json.get('suspicious_fields')
            if not isinstance(raw_fields, list):
                raw_fields = []
            raw_score = result_json.get('risk_score', 0)
            try:
                risk_score_int = int(float(raw_score))
            except (TypeError, ValueError):
                risk_score_int = 0
            risk_score_int = max(0, min(10, risk_score_int))
            return {
                'malicious': bool(result_json.get('malicious', False)),
                'has_install_script': bool(result_json.get('has_install_script', False)),
                'potential_typosquatting_pac_name': typo_flag,
                'malicious_type': str(result_json.get('malicious_type', '') or ''),
                'risk_score': risk_score_int,
                'suspicious_fields': raw_fields,
                'error': None
            }
        else:
            return {
                'malicious': False,
                'has_install_script': False,
                'potential_typosquatting_pac_name': False,
                'malicious_type': api_result['error'],
                'risk_score': 0,
                'suspicious_fields': [],
                'error': api_result['error']
            }

    def batch_analyze_packages(self, root_dir: str, output_file: str, max_packages: int = None) -> Dict[str, Any]:
        """
        批量分析package.json文件
        """
        results = {
            'model_name': self.deepseek_model,
            'total_packages': 0,
            'malicious_packages': 0,
            'analysis_time': 0,
            'packages': []
        }
        
        start_time = time.time()
        
        # 查找所有包目录
        packages = []
        for item in os.listdir(root_dir):
            item_path = os.path.join(root_dir, item)
            if os.path.isdir(item_path):
                package_json_path = os.path.join(item_path, 'package', 'package.json')
                if os.path.exists(package_json_path):
                    packages.append((item, package_json_path))
        
        if max_packages:
            packages = packages[:max_packages]
        
        results['total_packages'] = len(packages)
        print(f"发现 {len(packages)} 个包含package.json的包")
        
        # 分析每个包
        for i, (package_name, package_json_path) in enumerate(packages, 1):
            print(f"\n分析包 {i}/{len(packages)}: {package_name}")
            
            try:
                result = self.analyze_package_json(package_json_path, package_name)
                results['packages'].append(result)
                
                if result['malicious']:
                    results['malicious_packages'] += 1
                    print(f"  ✓ 检测到恶意包: {result['malicious_type']}")
                    print(f"  ✓ 风险评分: {result['risk_score']}/10")
                else:
                    print(f"  - 正常包")
                
                # 添加延迟避免API限制
                time.sleep(1)
                
            except Exception as e:
                print(f"  ✗ 分析失败: {e}")
                results['packages'].append({
                    'package_name': package_name,
                    'package_json_path': package_json_path,
                    'malicious': False,
                    'has_install_script': False,
                    'potential_typosquatting_pac_name': False,
                    'malicious_type': f'分析失败: {e}',
                    'suspicious_fields': [],
                    'risk_score': 0,
                    'error': str(e)
                })
        
        results['analysis_time'] = time.time() - start_time
        
        # 保存结果
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(results, f, ensure_ascii=False, indent=2)
        
        print(f"\n分析完成!")
        print(f"总包数: {results['total_packages']}")
        print(f"恶意包数: {results['malicious_packages']}")
        print(f"分析时间: {results['analysis_time']:.2f}秒")
        print(f"结果已保存到: {output_file}")
        
        return results

def main():
    """
    主函数
    """
    import argparse
    
    parser = argparse.ArgumentParser(description='Package.json 恶意检测器')
    parser.add_argument('--input_dir', required=True, help='输入目录（包含恶意包的目录）')
    parser.add_argument('--output_file', required=True, help='输出文件路径')
    parser.add_argument(
        '--model',
        default=DEFAULT_LLM_MODEL,
        help=(
            'LLM模型名称（默认与 cli.py 中 DEFAULT_LLM_MODEL 一致；直接运行本脚本时请改 cli 或传本参数）'
        ),
    )
    parser.add_argument('--max_packages', type=int, help='最大处理包数量')
    parser.add_argument('--max_retries', type=int, default=3, help='最大重试次数')
    parser.add_argument('--retry_delay', type=float, default=2.0, help='重试延迟时间')
    
    args = parser.parse_args()
    
    # 创建检测器
    detector = PackageJsonDetector(
        model_name=args.model,
        max_retries=args.max_retries,
        retry_delay=args.retry_delay
    )
    
    # 执行批量分析
    detector.batch_analyze_packages(
        root_dir=args.input_dir,
        output_file=args.output_file,
        max_packages=args.max_packages
    )

if __name__ == '__main__':
    main()

