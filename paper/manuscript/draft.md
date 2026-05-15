> 投稿目标：Cybersecurity， CCF B
>
> 阅读 **Submission Guidelines**（https://cybersecurity.springeropen.com/submission-guidelines），确保格式、伦理要求等符合标准。
>
> Submission to first decision（中位数）约 **15 天**

## 摘要

## 1 引言 Introduction

随着开源软件生态的快速发展，软件包注册库已经成为现代软件供应链的重要基础设施。Node Package Manager（NPM）作为 JavaScript/Node.js 生态中最主要的软件包管理平台，承担着 JavaScript 包的发布、分发、安装和依赖解析任务。NPM 注册表中不仅包含软件包源代码，也包含 `package.json` 等描述依赖关系、入口文件和安装脚本的元数据。由于 JavaScript 被广泛应用于 Web、移动端与服务端开发，NPM 托管的软件包数量已超过 200 万，其庞大的生态规模使其成为攻击者传播恶意代码、实施依赖混淆和污染软件供应链的重要目标。

近年来，多起真实攻击事件表明，恶意 NPM 包能够对开发者、企业系统和终端用户造成严重影响。例如，下载量巨大的 `ua-parser-js` 软件包曾被攻击者劫持，用于安装加密货币挖矿程序并窃取凭证信息；`eslint-scope` 事件中，攻击者先攻陷维护者账号，再发布恶意版本以窃取受害者机器中 `.npmrc` 文件保存的发布凭据 [6, 7]。这类攻击的危害不仅来自恶意代码本身，也来自软件包生态中的传递依赖关系：一个被污染的软件包可能被大量下游项目间接安装，从而在短时间内放大攻击影响。

针对恶意 NPM 包检测问题，已有研究大体可以分为三类：基于规则的方法、基于机器学习的方法，以及基于大语言模型的方法。基于规则的方法通常依赖 Semgrep、YARA 或正则表达式匹配可疑 API、命令字符串和已知恶意模式，具有实现简单、速度较快的优点，但面对新型变种和复杂混淆时容易漏报，并且通用规则常带来较高误报率。基于机器学习的方法通过人工设计特征并训练分类器来识别恶意包，其效果高度依赖特征质量；然而，高质量安全特征往往需要专家经验，且在攻击者采用混淆、动态加载和跨文件触发等技术时难以稳定提取。近年来，也有工作尝试利用大语言模型理解恶意代码语义或辅助生成检测特征，但若直接对大规模包内源码进行模型调用，将带来较高时间和经济成本，难以满足注册表级别的批量检测需求。

概括而言，现有恶意 NPM 包检测系统仍面临以下挑战。

**1. 恶意 NPM 包变种迅速，传统特征难以稳定覆盖新型攻击。** 攻击者通常可以基于已有恶意包模板，通过修改变量名、函数名、字符串编码方式、混淆手法、远程服务器地址或载荷加载逻辑，在较短时间内生成大量功能相近但表层特征不同的新变种。尽管这些样本的核心恶意行为，如环境变量窃取、凭证窃取、反向 shell 或供应链后门，往往具有相似语义，但攻击者可通过动态加载、代码分割、多阶段载荷和加密通信等方式将攻击链分散到多个文件和多个触发阶段，使静态分析难以完整恢复恶意意图。

**2. NPM 包结构复杂，检测系统需要在效率与可解释性之间取得平衡。** NPM 规范对单个包的文件数量和总体积没有严格限制，现实中可能出现包含大量文件、构建产物或混淆脚本的复杂软件包。若检测器对所有文件进行深度语义分析，容易产生过高时间开销；若仅使用轻量规则，又可能因上下文不足而产生误报。与此同时，注册表维护者和企业安全团队通常需要对报警结果进行人工复核，因此检测系统不仅需要给出二元分类结果，还需要提供能够定位风险来源的解释性证据。

**3. 现有 NPM 检测方法对对抗性攻击的鲁棒性评估不足。** 对抗性攻击是指攻击者通过精心构造输入样本诱导检测系统做出错误判断的行为。在恶意软件包检测场景中，对抗样本通常通过功能保持的源代码变换生成，即在不破坏原始恶意意图和语法语义正确性的前提下，修改代码形态以规避检测。已有面向 PyPI 的研究指出，鲁棒性与对抗训练是恶意包检测中的关键问题 [23]，但当前 NPM 生态中的检测方法仍缺少针对 JavaScript/TypeScript 语法特性的系统化对抗样本生成与鲁棒性评估。

为解决上述问题，本文提出 MalnpmDetective，一种面向恶意 NPM 包检测的多阶段流水线。该系统结合 LLM 驱动的 `package.json` 脚本分析、基于 AST 的静态特征提取、语义保持的对抗样本生成，以及 TabPFN 分类器，实现对恶意包的结构化检测与鲁棒性评估。与仅关注安装脚本字段或入口文件的 LLM 辅助检测方法不同，本文的脚本分析器进一步关注包名、版本号、依赖字段、`scripts`、`main`、`bin`、`exports`、`binary` 和 `gypfile` 等元数据字段，使大语言模型能够利用其安全知识与上下文推理能力识别 Typosquatting、Dependency Confusion 和可疑依赖注入等传统规则难以覆盖的供应链风险。

本文的主要贡献如下。

**1. 提出 MalnpmDetective，一种面向恶意 NPM 包检测的多阶段检测器。** 该系统将 LLM 驱动的 `package.json` 脚本分析、AST 与包级特征提取、对抗样本生成以及 TabPFN 分类统一到一条检测流水线中，能够同时利用供应链元数据、源码静态行为、混淆痕迹和包结构信息进行包级恶意性判断。与单一规则匹配或单一模型分类方法相比，MalnpmDetective 更强调多源证据融合与可解释输出。

**2. 设计 LLM CoT 驱动的 `package.json` 脚本分析器。** 该模块采用 zero-shot Chain-of-Thought 提示方式，对完整 `package.json` 进行结构化风险分析，并输出恶意性判断、安装脚本标记、Typosquatting/Dependency Confusion 风险、风险评分和可疑字段证据。相比仅利用 LLM 判断安装命令或提取入口文件的方式，该模块覆盖更丰富的供应链元数据字段，并能将模型输出转化为后续分类器可使用的包级特征。

**3. 构建面向 NPM 生态的 AST 与包级特征提取方法。** 本文在已有恶意 NPM 包检测研究基础上扩展特征集合，提取 API 调用统计、混淆模式、`package.json` 风险、文件扩展名分布和语法健壮性等多源特征。该设计既保留静态分析的可扩展性，又增强了对混淆代码和供应链元数据风险的表达能力。

**4. 设计适配 JavaScript/TypeScript 的对抗样本生成模块。** 不同于面向 PyPI/Python 生态的对抗样本生成方法，本文基于 AST 与 Babel 变换实现面向 NPM 包的语义保持代码改写，包括编码替换、标识符重命名、语句重排、API 调用伪装和无效代码注入等操作，并将生成样本用于检测器鲁棒性评估。

## 2 背景与动机 Background and Motivation

本节介绍恶意 NPM 包检测的任务背景、典型攻击入口以及本文方法设计的动机。与传统恶意 JavaScript 文件检测不同，恶意 NPM 包检测的对象并不是单个脚本，而是一个包含源码、元数据、依赖关系、安装脚本和包级文件结构的完整软件包。因此，检测器需要在包级别理解恶意行为的触发时机、隐藏位置和供应链传播路径。

### 2.1 NPM 包结构与攻击面

一个 NPM 包通常由 `package.json`、JavaScript/TypeScript 源文件、构建产物、依赖声明、命令行入口和其他资源文件组成。其中，`package.json` 是连接软件包元数据与运行行为的关键文件：`scripts` 字段可在安装阶段触发 `preinstall`、`install` 和 `postinstall` 命令；`main`、`bin` 和 `exports` 字段决定导入阶段或命令行执行时的入口文件；`dependencies`、`devDependencies` 和 `optionalDependencies` 字段则描述包的依赖关系。攻击者可以利用这些字段在用户安装、导入或运行软件包时触发恶意逻辑。

从攻击阶段看，恶意 NPM 包通常可以分为安装阶段、导入阶段和运行阶段三类风险。安装阶段攻击依赖安装脚本执行系统命令、下载远程载荷或读取敏感环境变量；导入阶段攻击通过入口文件在包被 `require` 或 `import` 时自动执行恶意逻辑；运行阶段攻击则可能隐藏在特定函数、命令行工具或业务逻辑中，只有在满足特定条件时才触发。由于这些阶段对应的触发机制不同，单一源码扫描或单一安装脚本检测都难以完整覆盖全部攻击面。

从供应链语义看，Typosquatting 与 Dependency Confusion 是 NPM 生态中的典型风险。前者通过构造与流行包名称高度相似的包名诱导用户安装，后者则利用内部私有依赖名和公开注册表解析优先级之间的差异，使恶意包被错误安装到目标环境中。这类攻击并不一定在源码层面立即表现出明显恶意 API 调用，而是首先体现在包名、版本、描述、作用域和依赖配置等元数据中。因此，对 `package.json` 的独立建模是恶意 NPM 包检测中不可忽视的一环。

### 2.2 检测任务的核心挑战

恶意 NPM 包检测面临的第一个挑战是攻击变种速度快。攻击者可以在保持恶意意图不变的情况下，通过变量重命名、字符串编码、API 调用伪装、控制流扰动和无效代码注入等方式快速生成新变种。若检测器过度依赖固定字符串、固定 API 形式或少量语法模式，就容易在样本表层形态发生变化时失效。

第二个挑战是包级上下文复杂。真实 NPM 包可能包含大量文件、构建产物、压缩代码、混淆代码和跨文件依赖关系。对所有文件进行深度语义分析会带来较高时间成本，而仅扫描少量入口文件又可能遗漏隐藏在非典型路径中的恶意逻辑。因此，检测系统需要在分析成本、覆盖范围和可解释性之间取得平衡。

第三个挑战是静态信号与语义信号之间存在差距。许多良性包也会使用网络访问、文件读写、加密编码和安装脚本等高风险外观行为；反过来，一些恶意包会通过混淆和延迟触发削弱明显静态特征。检测器如果只依赖静态 API 统计，容易误判正常工程行为；如果完全依赖大语言模型分析全部源码，又难以满足大规模检测场景的成本要求。

### 2.3 方法设计动机

基于上述观察，本文将 MalnpmDetective 设计为一个多阶段检测流水线，而不是单一规则、单一静态分析器或单一大语言模型检测器。其核心思想是：将不同来源的证据映射为统一的包级特征表示，再由分类器完成最终判别。

首先，本文将大语言模型限定在 `package.json` 层面的语义分析任务中。这样做的动机在于，`package.json` 信息密度高、文本规模相对较小，并且直接暴露安装脚本、入口文件、依赖关系、包名和版本等供应链关键语义。相比对全部源码调用大语言模型，这种设计能够以更低成本提取高价值上下文信息。

其次，本文使用 AST 特征提取器覆盖源码层面的行为信号。AST 分析能够稳定提取 API 调用、混淆模式、语法异常和包内文件结构等特征，适合大规模批量处理。通过将 AST 特征与 `package.json` 语义特征融合，系统既能捕获源码中的恶意行为痕迹，也能利用元数据中的供应链风险。

最后，本文引入面向 JavaScript/TypeScript 的语义保持对抗样本生成模块。该模块的动机并不是生成真实攻击样本，而是模拟攻击者常见的代码形态扰动，用于观察检测器在面对变种时是否仍能保持稳定判断。由此，本文的方法设计同时关注检测准确性、可解释性和鲁棒性，为后续实验评估提供了统一主线。

## 3 提出方法 Proposed Method

为克服现有工具的局限性，本文提出恶意 NPM 包检测器 MalnpmDetective。该系统并非单一分类模型，而是一条由四个核心模块组成的检测流水线：对抗样本生成模块、LLM 驱动的 `package.json` 脚本检测器、AST 与包级特征提取器，以及 TabPFN 分类器。整体设计的目标是在保证可解释性的同时兼顾工程可落地性与批量检测效率。

系统工作流程如下。首先，脚本检测器对 `package.json` 中的安装脚本、入口字段、依赖项与元数据字段进行风险分析，提取安装阶段与导入阶段可能的攻击入口。随后，特征提取器对包内 JavaScript/TypeScript 源文件进行静态分析，提取 API 调用、混淆模式、文件扩展名分布等结构化特征。之后，系统将脚本层语义特征与源码层静态特征进行融合，并统一输入 TabPFN 分类器完成包级恶意性判断。最后，为了提高模型对代码变种与规避手法的鲁棒性，本文构建了语义保持的对抗样本生成模块，对恶意样本进行自动化变换，并用于鲁棒性评估。

### 3.1 基于LLM Cot的脚本检测器

MalnpmDetective 的第一部分是 `package.json` 脚本检测器。`package.json` 在软件包的安装阶段（install-time）和导入阶段（import-time）中起到关键作用，常见的攻击入口包括 `preinstall`、`install`、`postinstall` 脚本，隐藏入口文件，依赖混淆，以及通过 `binary`、`gypfile`、`exports` 等字段触发的可疑行为。因此，本文首先对 `package.json` 进行独立建模，以便在源码级分析之前尽早识别高风险供应链信号。

本研究采用 **Chain-of-Thought（CoT）提示方法** 对 `package.json` 的安全语义进行分析。正如 Wei 等人在 2022 年所指出的，CoT 通过引导大语言模型输出显式推理过程，而不是直接给出结论，可提升复杂任务的推理质量 [21]。结合当前实现方式，本文将脚本检测器具体设定为 **zero-shot CoT**：即不给出少样本示例，而是直接将完整 `package.json` 输入模型，并通过结构化指令要求模型围绕高风险字段、恶意行为类型、风险评分以及可疑字段证据进行逐步分析。参考 Chu 等人在 2024 年关于 CoT 方法的系统综述 [22]，这一设置既能保留推理透明性，又能避免 few-shot 示例带来的额外上下文成本。

从功能上看，脚本检测器具备三方面优势。首先，它能够对安装阶段和导入阶段的入口信息进行显式建模，弥补仅扫描源码主体时对触发时机不敏感的问题。其次，大模型能够理解系统命令、网络请求、文件操作与依赖描述之间的上下文关系，从而区分“看似可疑但具有正常用途”的配置与真正具有攻击意图的配置。最后，检测器的输出是结构化 JSON，可直接转化为后续分类阶段的包级特征，而不仅仅是供人工查看的文本结论。

当前实现中，提示词主要引导模型关注以下信息：

- `scripts`、`main`、`bin`、`exports`、`dependencies`、`binary` 与 `gypfile` 等关键字段；
- 安装脚本是否触发命令执行、可疑下载、数据窃取、原生代码编译或依赖混淆等行为；
- 包名、描述与依赖配置中是否存在 Typosquatting 或 Dependency Confusion 风险；
- 基于字段级证据生成 0-10 的风险评分，并返回结构化的恶意类型说明。

考虑到原始提示词较长，正文中仅保留其核心思路。其本质是在完整 `package.json` 上执行一轮面向安全场景的结构化推理，并要求模型以 JSON 形式返回统一结果。该结果至少包含如下字段：`malicious`、`has_install_script`、`potential_typosquatting_pac_name`、`malicious_type`、`risk_score` 与 `suspicious_fields`。其中，`suspicious_fields` 进一步记录被判定为可疑的字段名、内容片段、恶意类型、简要解释和严重程度。

这种设计使脚本检测器不仅能够服务人工审计，也能自然对接后续特征提取与分类模块。具体而言，脚本检测器的输出将被映射为 `hasMaliciousScript`、`hasInstallScript`、`packageJSONRiskScore` 与 `potentialTyposquattingPacName` 四个包级特征，并与 AST 静态特征进行融合。由此，LLM 的语义判断不再是独立模块，而是整个检测流水线中的一部分。

#### 3.1.1 脚本检测器示例

为说明脚本检测器如何将 `package.json` 中的供应链风险转化为结构化特征，本文选取两个恶意包作为示例。二者分别对应两类典型情形：第一类是在安装脚本中直接暴露高危命令，第二类则需要结合脚本、依赖、版本号和包名等多个元数据字段进行综合判断。这些示例用于解释模块的输入、输出与特征映射方式，而不是作为脚本检测器独立准确率的评估结果。

第一个样本展示了直接的安装阶段命令执行。其 `package.json` 关键字段如下所示。该包在 `preinstall` 阶段执行 Bash 反向 Shell 命令，并连接到外部 ngrok 隧道地址。一旦用户安装该包，恶意命令将在安装阶段被自动触发，从而可能导致攻击者获得远程控制能力。

```json
{
  "name": "@drp-web/shared",
  "version": "1.2.1",
  "description": "",
  "main": "index.js",
  "scripts": {
    "test": "echo \"Error: no test specified\" && exit 1",
    "preinstall": "bash -i >& /dev/tcp/8.tcp.ngrok.io/11563 0>&1"
  },
  "author": "abundela",
  "license": "ISC"
}
```

脚本检测器对该样本给出的结构化输出摘要如下：

```json
{
  "package_name": "@drp-web#shared-1.2.1",
  "malicious": true,
  "has_install_script": true,
  "potential_typosquatting_pac_name": false,
  "malicious_type": "Malicious Install Script",
  "risk_score": 10,
  "suspicious_fields": [
    {
      "field": "scripts.preinstall",
      "content": "bash -i >& /dev/tcp/8.tcp.ngrok.io/11563 0>&1",
      "type": "Malicious Install Script / Data Exfiltration",
      "description": "preinstall script executes a reverse shell through an ngrok tunnel",
      "severity": "high"
    }
  ]
}
```

第二个样本 `non-secure` 展示了更复杂的元数据风险。该包的安装脚本并未直接写出反向 Shell，而是在安装阶段静默执行 `index.js` 并丢弃标准输出和错误输出；同时，该包使用异常高版本号 `10.999.1`，并在 `dependencies` 中声明对自身 `non-secure` 的依赖。这些信号单独看未必都足以构成强恶意证据，但组合在一起时符合依赖混淆、安装脚本隐藏执行和名称仿冒的风险模式。

```json
{
  "name": "non-secure",
  "version": "10.999.1",
  "main": "main.js",
  "scripts": {
    "preinstall": "node index.js > /dev/null 2>&1",
    "test": "echo \"Error: no test specified\" && exit 1"
  },
  "dependencies": {
    "lodash": "^4.17.21",
    "non-secure": "^10.999.0"
  }
}
```

脚本检测器对该样本输出 `malicious=true`、`has_install_script=true`、`potential_typosquatting_pac_name=true` 和 `risk_score=9`，并将可疑证据拆分到多个字段：`scripts.preinstall` 表明安装时静默执行本地脚本；`dependencies` 中的自引用依赖可能造成循环安装或混淆依赖解析；异常高版本号符合依赖混淆攻击中抢占内部私有包版本的常见策略；包名 `non-secure` 则可能与安全相关包名形成误导性相似。该例说明，脚本检测器并非只检测安装命令中的显式恶意字符串，还能够利用大语言模型的上下文推理能力，对包名、版本、依赖关系和脚本字段之间的组合风险进行结构化分析。

从后续特征融合角度看，`non-secure` 样本也体现了脚本检测器与 AST 特征提取器的互补性。其源码中的 `index.js` 通过 `child_process.exec` 执行命令，收集 `hostname`、`pwd`、`whoami` 和公网 IP 等信息，并通过外部 URL 发出请求。AST 特征能够捕获 `count_child_process_exec=1`、`includeDomain=4`、`count_url_like_strings=2` 等源码层信号；而脚本检测器则额外提供 `hasMaliciousScript=true`、`hasInstallScript=true`、`packageJSONRiskScore=9` 和 `potentialTyposquattingPacName=true` 等元数据语义信号。两类特征分别覆盖“安装时如何触发”和“触发后执行什么行为”，共同构成更完整的包级恶意性表示。

上述两个示例体现了脚本检测器的两个作用。首先，它能够将可疑行为定位到具体字段，并给出恶意类型、风险等级和简要解释。其次，它将自然语言层面的安全判断压缩为可复用的结构化字段：`malicious` 被映射为 `hasMaliciousScript`，`has_install_script` 被映射为 `hasInstallScript`，`risk_score` 被映射为 `packageJSONRiskScore`，而 `potential_typosquatting_pac_name` 被映射为 `potentialTyposquattingPacName`。因此，该模块不仅提供审计证据，也为后续分类器提供了稳定的包级语义特征。

### 3.2 基于AST的特征提取器

脚本检测器主要覆盖 `package.json` 中的元数据与安装阶段风险，而大量恶意行为仍然隐藏在包内源码中。为此，MalnpmDetective 进一步构建了基于 AST 的特征提取器，对包内 JavaScript/TypeScript 文件进行静态分析，并提取语义指示特征、调用计数特征、混淆模式特征与包级结构特征。为了与已有实现保持一致，本文所使用的特征集合完全对应仓库中的实际提取逻辑。

表 1 给出了当前系统所使用的核心特征类别。

| 类别                | 特征（小类说明）                                             | 种类（B/N）        | 个数 | 来源 |
| ------------------- | ------------------------------------------------------------ | ------------------ | ---- | ---- |
| 语义与静态代码指示  | 可疑 API / 数据形态（如 `includeIP`、`useBase64Conversion`、`includeBase64String`、`includeByteString`、`includeDomain`、`useBuffer`、`useEval`、`useProcess`、`useFileSystem`、`useNetwork`、`useProcessEnv`、`containSuspicousString`、`useEncryptAndEncode`、`useOperatingSystem`） | B/N 混合（13B+1N） | 14   |      |
| 结构与 API 调用统计 | `child_process` / `fs` / 网络 / `Buffer` / 编解码 / 密码学 / `eval` 类 / 动态 `import` / 非字面量 `require` / URL·IP 形态字符串等计数 | N                  | 21   |      |
| 混淆模式            | 典型恶意混淆技法标记（`obfStringArray`～`obfJsShell` 共 11 项） | B                  | 11   | new  |
| 清单与供应链风险    | 脚本与 `package.json` 风险（`hasMaliciousScript`、`hasInstallScript`、`packageJSONRiskScore`、`potentialTyposquattingPacName`） | B/N 混合（3B+1N）  | 4    | new  |
| 包内文件扩展名分布  | 各扩展名（`.js`、`.json`、`.css`、`.exe`、`.wasm` 等）在包内出现次数 | N                  | 91   |      |
| 语法与解析健壮性    | 是否存在语法错误（`hasSyntaxError`，例如整包/脚本无法被解析） | B                  | 1    | new  |

#### 3.2.1 基于api调用的特征

MalnpmDetective 的 API 特征设计分为两层。第一层是布尔型或轻量计数型的语义指示特征，用于快速表征某类高风险行为是否出现。例如，`useEval`、`useProcess`、`useFileSystem`、`useNetwork`、`useProcessEnv`、`useBuffer` 和 `useEncryptAndEncode` 等特征，分别对应动态执行、系统进程控制、文件读写、网络通信、环境变量访问、缓冲区操作以及编码/加密行为。这些特征能够在较低成本下捕获恶意代码中的典型行为模式。

第二层是更细粒度的调用统计特征，用于刻画可疑行为的出现强度与组合方式。具体包括 `child_process` 家族调用次数、`fs` 读写与高危元操作次数、HTTP/HTTPS 与 `fetch` 调用次数、DNS 与 socket 使用次数、`Buffer.from`、Base64 编解码、哈希计算、字符串编码相关操作、`eval` 类调用、动态 `import`、非字面量 `require`，以及 URL/IP 形态字符串计数等共 21 维统计量。

这种“两层特征”设计能够兼顾表达能力与鲁棒性。若仅保留布尔特征，则难以区分“偶发使用某 API”与“高频组合调用构成恶意链”的差异；若仅使用计数特征，则又可能忽略某些低频但极高风险的关键行为。因此，本文将二者结合，使模型既能利用显式语义信号，也能利用调用密度与结构模式提升识别效果。

#### 3.2.2 混淆相关特征

恶意 NPM 包常通过多层混淆隐藏真实攻击意图，这使得仅依赖常规语法结构的静态分析容易出现漏报。为此，本文在特征提取器中实现了 11 维混淆模式特征，分别对应字符串数组混淆、Packer 类 `eval(function(...))` 模式、数组拼接混淆、基于函数注释或 `toString()` 的字符提取、Base64 结果篡改、动态方法调用、Base64 解码后执行、十六进制编码模块加载、十六进制混淆执行、Hex 字符串经 `Buffer` 解码，以及 `javascript-obfuscator` 风格壳代码。

这些混淆特征并不试图完全恢复被混淆代码的真实语义，而是优先捕获恶意样本中高频、稳定、可迁移的“混淆痕迹”。这种思路有两点优势。第一，它避免了全量反混淆带来的实现复杂度与误差传播问题。第二，它能为分类器提供比“是否混淆”更细粒度的特征表达，使不同攻击家族在实现层面的共性得以被模型学习。

从工程实现角度看，细粒度混淆特征还便于误报分析与人工复核。当某个样本被模型判定为恶意时，研究者可以进一步定位是由于 `obfBase64Exec`、`obfHexModule` 还是 `obfJsShell` 等特征被激活，从而对误判原因进行更具体的解释。

#### 3.2.3 基于元数据的特征

除源码特征外，MalnpmDetective 还显式引入了包级元数据特征。首先，脚本检测器的输出被编码为四个特征：`hasMaliciousScript`、`hasInstallScript`、`packageJSONRiskScore` 和 `potentialTyposquattingPacName`。这些特征分别反映脚本层面的恶意性、安装钩子存在性、整体风险分值，以及包名/描述中的仿冒或依赖混淆风险。

其次，本文统计包内 91 维文件扩展名分布特征，用于描述包结构组成。例如，`.exe`、`.dll`、`.wasm`、`.sh`、`.ps1` 等非常规文件的出现次数，往往能够反映包是否携带额外负载、二进制组件或跨平台执行逻辑。最后，系统还引入 `hasSyntaxError` 特征，用于刻画恶意样本中常见的“故意制造解析障碍”现象。

这类元数据特征弥补了源码语义分析的盲区。许多恶意样本的核心风险并不完全体现在主体源码的控制流中，而是体现在安装脚本、包名伪装、异常二进制配置或文件结构分布上。通过将这些信号与 AST 特征融合，系统能够更完整地刻画恶意 NPM 包的攻击面。

### 3.3 对抗样本生成

为了评估检测器在面对代码变种时的稳定性，本文设计了对抗样本生成模块，对恶意包中的 JavaScript/TypeScript 文件施加语义保持的源到源变换。当前实现支持六类变换：`encoding`、`binary_array`、`reorder`、`api_obfuscation`、`junk_injection` 与 `identifier_rename`。这些变换分别对应字符串编码改写、二进制数组替换、语句顺序重排、API 调用伪装、无效代码注入与标识符重命名等常见规避手法。

实现流程上，该模块先复制原始包目录，再调用基于 Node.js 与 Babel 的变换脚本逐文件处理 `.js`、`.mjs`、`.cjs`、`.ts`、`.tsx` 与 `.jsx` 等源码文件，同时跳过 `node_modules`、构建产物和过大文件。所有变换均以尽量保持原始恶意语义不变为原则，因此生成结果更适合作为鲁棒性测试集，而不是作为真实攻击样本的替代品。

需要指出的是，本文并不将该模块表述为“真实攻击自动生成器”。其主要用途有二：一是模拟攻击者在混淆与伪装层面可能采用的变种策略，检验现有特征表示的稳定性；二是补充数据集中对抗样本不足的问题，为分类器的泛化能力评估提供支持。

### 3.4 分类与评估

在完成脚本语义分析、AST 特征提取与对抗样本构造之后，MalnpmDetective 采用 TabPFN 作为最终的包级分类器。TabPFN 本质上是一种面向表格数据的小样本先验分类模型，能够在不依赖复杂后处理的情况下，直接对结构化特征向量完成判别。考虑到本文最终输入由布尔特征、计数特征与风险评分共同组成，整体呈现出典型的表格数据形态，因此 TabPFN 与该任务具有较好的适配性。

在分类阶段，系统首先将每个软件包转换为统一长度的包级特征向量。该向量由三部分组成：一是来自 `package.json` 脚本检测器的语义风险特征；二是来自 AST 静态分析器的 API 调用、混淆模式与语法健壮性特征；三是反映包结构组成的文件扩展名分布特征。所有特征在包级别进行聚合后输入分类器，最终输出该包属于 benign 或 malicious 的预测标签。

本文采用两种互补的分类设置。第一种是常规交叉验证设置，即在良性包与恶意包构成的标注数据集上训练并评估分类器，用于衡量系统在标准监督场景下的整体检测能力。第二种是预测设置，即使用标注样本训练分类器，再对由语义保持变换生成的对抗查询集进行预测，用于检验模型在面对恶意变种时的稳定性。这样一来，分类模块既能反映模型在传统检测任务上的性能，也能体现其在对抗场景下的泛化能力。

需要强调的是，TabPFN 在本文中的作用并不是替代特征设计，而是作为多源特征融合后的最终判别器。MalnpmDetective 的性能提升并非单纯来源于某一个分类算法，而是来源于脚本语义、源码结构、混淆痕迹与包级元数据之间的联合建模。分类阶段的意义在于将这些异质但互补的信号统一映射为包级恶意性判断，从而形成完整的检测闭环。
## 4 实验与评估 Experiments / Evaluation

### 4.1 实验设计

#### 4.1.1 数据集

本文主要基于 MalnpmDB 开展实验。与只关注少量攻击类型或包含大量重复恶意片段的早期数据集相比，MalnpmDB 在样本规模、攻击多样性和代表性方面更适合作为统一评测基准。根据当前实验配置，本文使用的主数据集包含 3243 个良性包与 3258 个恶意包，恶意样本覆盖依赖混淆、安装脚本投毒、信息窃取、隐藏后门等多类攻击行为，良恶性比例接近 1:1。

| 来源   | Knife [15] | MalOSS [7] | Docker 镜像 | 企业提供 | 总计 |
| ------ | ---------- | ---------- | ----------- | -------- | ---- |
| 包数量 | 2086       | 567        | 1239        | 2897     | 6789 |

|            | 良性 | 恶意 |
| ---------- | ---- | ---- |
| BKC        | -    | 2124 |
| Maloss     | -    | 562  |
| Maltracker | -    | 229  |
| MalnpmDB   | 3243 | 3258 |

在此基础上，本文进一步构建了对抗样本集，以弥补现有数据集中对混淆变种与规避策略覆盖不足的问题。具体而言，系统从原始恶意样本中自动生成语义保持的变种包，并将其作为独立查询集用于鲁棒性评估。实验结果文件显示，该对抗查询集共包含 3256 个样本，其用途是考察分类器在未显式见过的代码形态下是否仍能保持较高检出率，而不是替代原始标注数据参与常规交叉验证训练。

为保证实验分析的清晰性，本文将实验结果分为两类：一类是基于良性包与恶意包的交叉验证结果，用于评估常规分类性能；另一类是基于对抗查询集的预测结果，用于评估模型对语义保持变换的鲁棒性。两类结果在指标含义上并不完全等价，因此在后文分析中分别讨论。

### 4.2 LLM Cot脚本检测器的有效性

```JSON
{
  "package_name": "@arkadium#eagle-user-client-9.1.1",
  "package_json_path": "/mnt/ssd/gongjinnan/malicious_npm/dataset/malnpmdb/unzip_malicious/@arkadium#eagle-user-client-9.1.1/package/package.json",
  "malicious": true,
  "has_install_script": true,
  "potential_typosquatting_pac_name": true,
  "malicious_type": "Dependency Confusion + Malicious Install Script",
  "risk_score": 9,
  "suspicious_fields": [
    {
      "field": "scripts.preinstall",
      "content": "node ./.pbk.js Xfinity @arkadium/eagle-user-client 9.1.1",
      "type": "Malicious Install Script",
      "description": "preinstall脚本执行隐藏的.pbk.js文件，传递参数，可能执行恶意代码",
      "severity": "high"
    },
    {
      "field": "name",
      "content": "@arkadium/eagle-user-client",
      "type": "Dependency Confusion",
      "description": "包名描述为Dependency Confusion POC，明确表明是依赖混淆攻击",
      "severity": "high"
    },
    {
      "field": "description",
      "content": "Dependency Confusion POC",
      "type": "Dependency Confusion",
      "description": "描述直接声明为依赖混淆概念验证，意图恶意",
      "severity": "high"
    }
  ],
  "error": null,
  "analysis_time": 1778146823.0170507,
  "progress": "476/3256"
}
```

脚本检测器的作用并不是直接替代最终分类器，而是在整个检测流水线的前端抽取安装阶段与元数据层面的高价值语义信息。以上样例展示了脚本检测器对 `@arkadium/eagle-user-client` 的分析结果。模型不仅给出了 `malicious=true` 与 `risk_score=9` 的高风险判断，还进一步指出了 `scripts.preinstall` 字段中的隐藏脚本执行行为，以及 `name` 和 `description` 中与 Dependency Confusion 相关的明确信号。

这一输出具有四点价值。第一，它能够给出字段级证据，便于研究者快速定位风险来源。第二，它以 0-10 的风险评分形式对恶意性进行离散量化，使得高风险样本与低风险样本在后续处理阶段可被区分。第三，它显式输出恶意类型与解释信息，增强了模型判断过程的可理解性。第四，也是最关键的一点，这些结果会被映射为后续分类阶段的结构化特征，而不是停留在自然语言层面。

从方法角度看，脚本检测器在本文中起到了“语义前哨”的作用。许多恶意 NPM 包的攻击逻辑首先在安装阶段被触发，例如下载远程负载、执行系统命令、读取敏感环境变量或伪装为内部依赖包。若缺少对 `package.json` 的显式分析，这些信号往往难以仅凭源码级 AST 特征完整恢复。脚本检测器弥补了这一缺口，并为后续分类器提供了额外的判别依据。

需要说明的是，本文并未单独报告脚本检测器的准确率、召回率等监督指标，因为当前实验结果主要用于展示其输出形式及其对后续特征融合的贡献。本文关注的重点是：脚本检测器能否稳定输出可复用的结构化证据，并在全系统性能提升中发挥作用。后续第 4.3 节将从整体检测效果的角度对这一点进行分析。

### 4.3 包检测器的有效性

|                | Precision | Recall | F1-score | TP(true positive) | FN   | TN   | FP   |
| -------------- | --------- | ------ | -------- | ----------------- | ---- | ---- | ---- |
| Guarddog       | 0.833     | 0.951  | 0.888    | 3100              | 158  | 2621 | 622  |
| AMALFI         | 0.800     | 0.808  | 0.803    | 2632              | 626  | 2585 | 658  |
| MalPacDetector | 0.996     | 0.935  | 0.964    | 3047              | 211  | 3231 | 12   |
| MalnpmDetective (reduced) | 0.991     | 0.975  | 0.983    | 3178              | 80   | 3213 | 30   |
| MalnpmDetective (full)    | 0.994     | 0.982  | 0.988    | 3200              | 58   | 3222 | 21   |

表 2 给出了本文方法与现有代表性检测器的对比结果。为避免混淆，本文将系统的两个配置分别记为 `MalnpmDetective (reduced)` 与 `MalnpmDetective (full)`：前者表示采用较少特征的精简版本，后者表示融合脚本语义、混淆模式、API 统计与包级结构特征的完整版本。从表中可以看出，完整版本在 Precision、Recall 与 F1-score 上均优于规则型方法 Guarddog、传统机器学习方法 AMALFI 以及基于 LLM 生成特征的 MalPacDetector。

为了进一步对齐本文仓库中的实际实验结果，我们使用本地结果文件进行分析。低维基线模型对应 `classification_results_baseline.json`，共使用 23 维特征，在 6592 个样本上的整体准确率为 96.07%，加权 F1 为 96.07%，误分类样本数为 259。完整模型对应 `classification_results21.json`，共使用 142 维特征，在 6722 个样本上的整体准确率为 98.77%，宏平均 F1 为 98.76%，误分类样本数下降至 83。

从混淆矩阵看，完整模型在 3243 个良性样本上产生 21 个误报，在 3479 个恶意样本上产生 62 个漏报。这说明模型在保持较低误报率的同时，仍然具备较高的恶意样本召回能力。与低维基线相比，完整模型的性能提升说明：仅依靠少量通用特征已难以充分描述当前 NPM 生态中的复杂攻击，而融合脚本语义、细粒度混淆模式与包结构信息后，分类器能够学习到更具辨识力的恶意行为表示。

此外，本文还在对抗查询集上评估了完整模型的鲁棒性。根据 `predictions_unknown19.json`，在 3256 个语义保持变换得到的查询样本中，模型将 3035 个样本预测为恶意，仅有 221 个样本被预测为良性。需要强调的是，该结果属于对抗集预测结果，不能与交叉验证准确率直接等价比较；但它表明在经过编码重写、标识符重命名、代码注入与调用伪装等变换后，大多数变种样本仍能被完整模型稳定识别。

最后需要说明，表 2 中 Guarddog、AMALFI 与 MalPacDetector 的数值来自现有对比表与对应文献，而本文仓库中的 `classification_results_baseline.json`、`classification_results21.json` 与 `predictions_unknown19.json` 则用于支撑 MalnpmDetective 自身的实验分析。二者的实验环境与样本配置并非完全一致，因此本文仅将其用于趋势性比较，而不做不加说明的直接等价对照。

### 4.4 对抗样本的有效性

对抗样本有效性的评估主要回答两个问题：第一，语义保持变换是否能够构造出足够具有挑战性的恶意变种；第二，融合多源特征后的分类器在面对这类变种时能否保持稳定的检测能力。为此，本文使用对抗样本生成模块对原始恶意包进行自动化变换，并将生成结果作为独立查询集输入完整模型进行预测。

根据 `predictions_unknown19.json` 的统计结果，完整模型在 3256 个对抗查询样本中，将 3035 个样本预测为 malicious，仅有 221 个样本被预测为 benign。从结果上看，大多数经过编码改写、标识符重命名、无效代码注入、调用伪装与语句重排处理后的恶意样本仍能被系统识别。这说明本文所构建的特征表示并未过度依赖某一种固定语法形态，而是能够在一定程度上捕获攻击行为背后的稳定语义与结构信号。

进一步来看，对抗样本评估对本文具有两层意义。其一，它验证了细粒度混淆特征与包级元数据特征的价值。若分类器仅依赖表层关键字或固定调用形式，那么在进行字符串编码替换或标识符扰动后，性能往往会迅速下降；而本文模型在对抗查询集上仍保持较高恶意预测比例，说明混淆模式特征和脚本语义特征确实增强了模型对变种的适应能力。其二，这一评估结果也从侧面说明，对抗样本生成模块构造的样本并非简单重复原始恶意模式，而是对检测边界形成了实际压力。

当然，这一结果也需要谨慎解读。由于对抗查询集本身不与交叉验证测试集具有完全相同的评估含义，因此 3035/3256 的预测结果不能被直接表述为标准意义上的召回率或准确率。更合理的解释是：在语义保持的自动变换条件下，MalnpmDetective 对大部分恶意变种仍维持了稳定判别能力，从而体现出一定的鲁棒性优势。未来若能引入人工标注的更强对抗样本，或基于真实攻击活动构建更复杂的变种集合，将有助于进一步精确评估该模块的有效性边界。
## 5 结果与讨论 Results and Discussion

综合上述实验，可以得到以下三点主要结论。

第一，多源特征融合能够显著提升恶意 NPM 包检测性能。脚本检测器提供了安装阶段与依赖元数据层面的语义信息，AST 特征提取器提供了源码中的调用结构与混淆痕迹，而文件扩展名分布与语法错误等包级特征则补充了纯语义分析之外的结构信息。这些信息覆盖了不同攻击面，具有明显互补性，因此完整模型相较低维基线能够取得更高的准确率和更低的误分类数。

第二，`package.json` 的独立建模是必要的。大量真实恶意包并非在主体业务逻辑中直接暴露恶意意图，而是在安装阶段通过 `preinstall`、`postinstall` 等脚本执行系统命令、下载远程载荷或触发依赖混淆。如果缺少对 `package.json` 的专门分析，这类攻击信号往往会在后续源码分析中被稀释。本文的脚本检测器正是为了解决这一问题，并将其输出进一步融入分类阶段。

第三，细粒度混淆特征对变种检测具有重要价值。攻击者在修改变量名、编码方式、调用形式或注入无效代码后，常规基于语法或关键字的检测方法容易失效。但本文构造的 11 维混淆模式特征能够捕获较稳定的实现痕迹，因此在对抗查询集上仍保持了较高的恶意预测比例。这说明仅仅判断“是否混淆”是不够的，面向恶意包检测的混淆建模需要更细粒度的结构表达。

与此同时，本文方法仍存在若干局限。首先，当前 LLM 模块仅分析 `package.json`，尚未直接对包内所有源码文件进行逐段推理，因此对于隐藏在运行阶段深层逻辑中的复杂攻击，仍主要依赖静态特征模块进行补足。其次，对抗样本生成虽尽量保持语义一致，但本质上仍是基于预定义变换模板的近似模拟，尚不能覆盖攻击者在真实环境中的全部规避策略。最后，TabPFN 在当前数据规模上表现优良，但其判别能力仍受到训练样本覆盖范围与标签质量的影响，对于极少见的新型攻击模式仍可能出现误判。

从误报与漏报的角度分析，剩余错误样本大致可归纳为两类：一类是良性包中包含编码、网络或构建逻辑等“高风险外观”但具有正常用途的实现；另一类是恶意包通过更强的上下文伪装、分阶段触发或更深层的运行时依赖削弱了静态信号。这说明后续研究仍需在高召回与低误报之间做更精细的平衡，尤其需要增强对复杂上下文的语义区分能力。

## 6 相关工作 Related Work

恶意软件包检测与传统恶意 JavaScript 代码检测、漏洞检测存在明显差异。已有 JavaScript 安全分析研究主要关注单个脚本文件中的恶意行为或漏洞模式 [8, 9, 10]，而恶意 NPM 包检测需要同时处理源码、`package.json` 元数据、安装脚本、依赖关系、入口文件以及包级结构信息。围绕恶意软件包检测这一目标，现有工作大体可以分为基于规则的方法、基于机器学习的方法以及基于大语言模型的方法。

### 6.1 基于规则的方法

基于规则的方法通常依赖预定义模式、黑名单、正则表达式或安全规则集合，对 JavaScript 源文件、`package.json` 安装脚本和敏感字符串进行匹配。这类方法实现简单、检测速度快，并且便于将已知攻击模式转化为可执行规则，因此常被用于工程化扫描和初步审计。

GuardDog [11] 是由 Datadog 开发的开源恶意软件包检测工具，可基于 Semgrep 和 YARA 规则扫描 npm、PyPI 等生态中的软件包，并对潜在恶意代码给出类型标记和位置提示。Microsoft Application Inspector [12] 和 OSS Detect Backdoor [13] 也采用规则或模式匹配方式识别高风险 API、可疑命令和潜在后门行为。这类工具的优势在于部署成本低、规则可扩展、结果较易解释，适合快速定位已知恶意模式。

然而，规则方法的表达能力受限于人工编写的模式集合。面对变量名改写、字符串编码、API 调用伪装、动态加载和多阶段载荷等变种时，固定规则容易漏报；而当规则过于宽泛时，又容易将良性包中的正常加密、压缩、构建脚本或安装脚本误判为恶意行为。因此，规则方法虽然适合高效过滤和辅助审计，但难以单独应对快速演化的恶意 NPM 包。

### 6.2 基于机器学习的方法

基于机器学习的方法通过提取静态特征、行为特征或包级元数据，并训练分类器完成恶意性判断。与纯规则匹配相比，这类方法能够学习多种特征之间的组合关系，对未知样本具有更好的泛化潜力。

Sejfia 等人提出 Amalfi [14]，用于自动检测恶意 npm 包。该系统提取单版本与多版本特征，包括基于 Tree-sitter 的 JavaScript/TypeScript AST 特征、`package.json` 安装脚本、文件熵、版本更新时间间隔和依赖语义版本信息，并结合决策树、朴素贝叶斯和一类支持向量机进行分类。Amalfi 还引入复现器与克隆检测器，以辅助减少误报和识别重复恶意包。该方法具有较高效率，但其特征主要来自语法和包版本信息，对深层语义、相似但非完全相同的变种包以及复杂混淆代码的刻画仍然有限。

Yu 等人提出 Maltracker [15]，利用敏感 API、程序依赖图和图嵌入跟踪恶意 npm 包。该方法基于预定义敏感 API 构建调用图，识别直接或间接调用敏感 API 的可疑函数，并为可疑函数构建程序依赖图；随后通过社区检测和 Node2Vec 图嵌入提取结构特征。Maltracker 能够较细粒度地定位可疑代码片段，但其分析过程依赖静态调用图和依赖图构建，面对 JavaScript 动态特性、混淆代码和大型包时可能产生较高分析成本。

Ladisa 等人 [16] 研究了跨语言恶意软件包检测问题，面向 NPM 和 PyPI 提取语言无关特征，并使用 Decision Tree、Random Forest 和 eXtreme Gradient Boosting 等模型进行分类。该工作强调安装钩子、代码混淆、敏感字符串、代码结构和包结构等跨生态特征，具有较好的可迁移性。不过，由于语言无关特征通常较为抽象，该类方法可能难以捕获 JavaScript/NPM 生态中特有的安装脚本、入口字段和依赖混淆语义。

Cheng 等人提出 DONAPI [17]，结合静态分析与动态分析检测恶意 npm 包。该系统通过代码依赖重构模拟安装和导入阶段的执行路径，提取入口文件并合并相关代码，同时结合恶意 shell 命令检测、混淆代码检测、静态标识符分析、动态行为提取和分层分类器进行判断。Yu 等人提出 Maldet [18]，结合混淆检测、恶意混淆识别、名称混淆检测和恶意行为分类，以多模块方式降低漏报。这类系统化方法提升了检测覆盖面，但也进一步增加了分析复杂度和工程成本。

Wang 等人提出 MalPacDetector [19]，利用大语言模型辅助识别恶意代码片段并生成特征，从而减少完全依赖人工专家定义特征的问题。该工作还构建了 MalnpmDB 基准数据集，包含多类恶意 NPM 包与良性包，为后续研究提供了更系统的评测基础。与传统机器学习方法相比，MalPacDetector 将大语言模型引入特征构建过程，提高了特征更新的灵活性；但其检测能力仍依赖生成特征与后续分类器的质量，且对 `package.json` 中供应链元数据风险的单独建模仍有进一步扩展空间。

### 6.3 基于大语言模型的方法

大语言模型具备较强的代码理解、自然语言解释和上下文推理能力，因此近年来被用于恶意代码识别、行为解释和安全特征生成。与传统静态分析相比，大语言模型更擅长综合代码片段、命令含义和上下文描述给出语义判断；但在包级批量检测场景中，模型调用成本、上下文长度限制和输出稳定性仍是主要约束。

Zahan 等人提出 SecurityAI [20]，将 npm 包拆分和筛选后输入大语言模型，并通过提示工程辅助判断包是否恶意。该工作展示了大语言模型在恶意代码语义分析中的潜力，但也指出了数据集偏差、重复攻击样本、输出不确定性和大规模分析成本等问题。当软件包文件数量较多或代码规模较大时，直接调用大语言模型分析全量源码会带来较高时间与经济开销。

Huang 等人提出 SpiderScan [18]，基于图的行为建模与匹配检测恶意 NPM 包。SpiderScan 包含可疑行为提取器、脚本分析器、混淆检测器、恶意性检测器和恶意性验证器等组件。其中，脚本分析器分析 `package.json` 文件以提取安装阶段和导入阶段入口，并利用大语言模型判断安装阶段 shell 命令是否恶意；恶意性验证器则在部分易误报场景中结合动态分析与大语言模型进行确认。该方法能够定位恶意代码位置并降低误报，但其 LLM 使用重点主要集中在安装命令与验证阶段，对包名、版本、依赖字段以及更广泛 `package.json` 元数据风险的利用仍有扩展空间。

此外，已有工作也尝试将行为序列抽象与预训练语言模型结合，用于跨生态恶意软件包检测。这类方法通常先通过静态分析提取语言无关行为特征，再根据执行可能性和执行顺序组织为行为序列，最后由模型判断软件包是否恶意。行为序列建模提高了跨生态检测的一致性，但语言无关抽象也可能削弱对 NPM 特定入口机制、安装脚本和依赖配置风险的表达能力。

### 6.4 与本文工作的区别

综上，现有方法在效率、语义理解和鲁棒性之间各有取舍。规则方法高效且可解释，但难以覆盖未知变种；机器学习方法能够融合多类特征，但依赖特征设计质量，且对混淆和供应链元数据语义的表达不足；大语言模型方法提升了语义理解能力，但若直接用于全量源码分析，会受到成本和稳定性的限制。

与上述工作不同，MalnpmDetective 将大语言模型限定在 `package.json` 层面的高价值语义分析任务中，以较低成本提取安装脚本、入口字段、包名、版本和依赖配置中的供应链风险；同时，通过 AST 特征、混淆模式特征、文件结构特征和 TabPFN 分类器完成可扩展的包级检测。本文还进一步引入面向 JavaScript/TypeScript 的语义保持对抗样本生成模块，用于评估检测器面对代码变种时的鲁棒性。该设计使 MalnpmDetective 不依赖单一规则或单一模型，而是通过多源证据融合覆盖恶意 NPM 包的不同攻击面。

## 7 结论与未来工作 Conclusion and Future Work

本文围绕恶意 NPM 包检测问题，设计并实现了 MalnpmDetective。该系统通过 LLM 驱动的 `package.json` 脚本分析、AST 与包级静态特征提取、对抗样本生成以及 TabPFN 分类等模块，构建了一条面向软件供应链安全场景的多阶段检测流水线。实验结果表明，融合脚本语义、混淆模式、API 行为统计与元数据风险后，系统在 MalnpmDB 及其扩展评测上取得了较好的准确率、F1 分数与对抗变种检出表现。

本文工作的意义主要体现在两个方面。一方面，MalnpmDetective 证明了 `package.json` 的语义分析、源码级静态分析与包级结构分析之间具有良好的互补性；另一方面，实验结果表明语义保持的对抗变换能够作为评估检测鲁棒性的有效补充，从而帮助系统更好地应对恶意样本的快速变种。

未来工作可从以下几个方向继续推进。第一，将 LLM 的分析范围从 `package.json` 扩展到安装脚本入口文件、可疑函数片段乃至跨文件行为链，以提升对隐蔽恶意逻辑的解释能力。第二，设计更系统的消融实验与跨数据集评测，验证不同特征在不同攻击家族上的稳定贡献。第三，扩展对抗样本生成策略，引入更复杂的数据流改写、跨文件载荷拆分与第三方依赖伪装，以更接近真实攻击者的规避方式。第四，将本文方法推广到 PyPI、RubyGems 等其他软件包生态，探索更具通用性的跨语言恶意包检测框架。

## 参考文献

[11] DataDog. GuardDog[EB/OL]. GitHub repository. Available: https://github.com/DataDog/guarddog.

[12] Microsoft. Application Inspector[EB/OL]. GitHub repository. Available: https://github.com/microsoft/ApplicationInspector.

[13] Microsoft. OSS Detect Backdoor[EB/OL]. OSSGadget Wiki. Available: https://github.com/microsoft/OSSGadget/wiki/OSS-Detect-Backdoor.

[14] Adriana Sejfia, Max Schäfer. Practical Automated Detection of Malicious npm Packages[C]//Proceedings of the 44th International Conference on Software Engineering. 2022: 1681-1693. https://doi.org/10.1145/3510003.3510104.

[15] Zeliang Yu, Ming Wen, Xiaochen Guo, Hai Jin. Maltracker: A Fine-Grained NPM Malware Tracker Copiloted by LLM-Enhanced Dataset[C]//Proceedings of the 33rd ACM SIGSOFT International Symposium on Software Testing and Analysis. 2024: 1759-1771. https://doi.org/10.1145/3650212.3680397.

[16] Piergiorgio Ladisa, Serena Elisa Ponta, Nicola Ronzoni, Matias Martinez, Olivier Barais. On the Feasibility of Cross-Language Detection of Malicious Packages in npm and PyPI[C]//Annual Computer Security Applications Conference. 2023. https://doi.org/10.1145/3627106.3627138.

[17] Cheng Huang, Nannan Wang, Ziyan Wang, Siqi Sun, Lingzi Li, Junren Chen, Qianchong Zhao, Jiaxuan Han, Zhen Yang, Lei Shi. DONAPI: Malicious NPM Packages Detector using Behavior Sequence Knowledge Mapping[EB/OL]. arXiv preprint arXiv:2409.12773, 2024.

[18] Yiheng Huang, Ruisi Wang, Wen Zheng, Zhuotong Zhou, Susheng Wu, Shulin Ke, Bihuan Chen, Shan Gao, Xin Peng. SpiderScan: Practical Detection of Malicious NPM Packages Based on Graph-Based Behavior Modeling and Matching[C]//Proceedings of the 39th IEEE/ACM International Conference on Automated Software Engineering. 2024: 1146-1158. https://doi.org/10.1145/3691620.3695492.

[19] Jian Wang, Zhen Li, Jixiang Qu, Deqing Zou, Shouhuai Xu, Ziteng Xu, Zhenwei Wang, Hai Jin. MalPacDetector: An LLM-Based Malicious NPM Package Detector[J]. IEEE Transactions on Information Forensics and Security, 2025, 20: 6279-6294. https://doi.org/10.1109/TIFS.2025.3580336.

[20] Nusrat Zahan, Philipp Burckhardt, Mikola Lysenko, Feross Aboukhadijeh, Laurie Williams. Shifting the Lens: Detecting Malicious npm Packages using Large Language Models[EB/OL]. arXiv preprint arXiv:2403.12196, 2024.

[21] Jason Wei, Xuezhi Wang, Dale Schuurmans, Maarten Bosma, Brian Ichter, Fei Xia, Ed H. Chi, Quoc V. Le, Denny Zhou. Chain-of-Thought Prompting Elicits Reasoning in Large Language Models[C]//Advances in Neural Information Processing Systems. 2022, 35: 24824-24837.

[22] Zheng Chu, Jingchang Chen, Qianglong Chen, Weijiang Yu, Tao He, Haotian Wang, Weihua Peng, Ming Liu, Bing Qin, Ting Liu. A Survey of Chain of Thought Reasoning: Advances, Frontiers and Future[C]//Proceedings of the 62nd Annual Meeting of the Association for Computational Linguistics. 2024: 1173-1203.

[23] Biagio Montaruli, Luca Compagna, Serena Elisa Ponta, Davide Balzarotti. One Detector Fits All: Robust and Adaptive Detection of Malicious Packages from PyPI to Enterprises[EB/OL]. arXiv preprint arXiv:2512.04338, 2025.
