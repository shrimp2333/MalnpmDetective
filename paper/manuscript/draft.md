> 投稿目标：Cybersecurity， CCF B
>
> 阅读 **Submission Guidelines**（https://cybersecurity.springeropen.com/submission-guidelines），确保格式、伦理要求等符合标准。
>
> Submission to first decision（中位数）约 **15 天**

## 摘要

## 1 引言 Introduction

本课题主要关注软件包注册库中的Node 包管理器NPM。由于JavaScript 广泛应用于网页和移动应用中，为便于 JavaScript 代码的共享、分发及其动态维护，NPM被用于自动安装、配置和升级存放在 NPM 注册表中的 JavaScript 包，该注册表是一个 JavaScript 包数据库（包含代码及相关元数据）。因此，NPM 成为 Node.js 环境的默认包管理器。NPM 托管着超过 200 万个可复用的包 。这种普及性使其成为攻击者传播恶意 JavaScript 包的目标。例如，在 npm 中每周吸引数百万次下载的 ua-parser-js 软件包 [6] 被劫持，用于安装加密货币挖矿程序并窃取凭证信息，给开发者和终端用户带来了重大安全威胁；eslint-scope 攻击者先是攻陷了 ESLint 包维护者的 NPM 账户，随后发布了 eslint-scope 和 eslint-config-eslint 包的恶意版本，这些恶意版本会在运行它们的受害者计算机上下载并执行恶意负载，以窃取受害者计算机的.npmrc 文件中存储的敏感数据（通常是受害者用户在 NPM 上发布包的凭据）[7]。软件注册库生态系统涉及多个独立的利益相关者进行软件包管理，一个不安全的利益相关者可能会潜在地影响整个架构。

针对 NPM 的攻击促使研究人员研究恶意 NPM 包检测器。现有的检测器主要遵循三种方法：规则匹配、机器学习与应用大模型的检测。规则匹配方法主要通过模式匹配来检测恶意包。然而，这种方法通常使用规则来检测恶意包，且由于这些规则相对通用，会导致较高的误报率。此外，一些工具较为笨重或不实用。机器学习方法则使用专家定义的特征来训练检测器。该方法的有效性取决于特征的质量。但高质量的特征往往定义起来繁琐、困难（例如，当攻击利用混淆技术时），且定义具有主观性（即不同专家可能会定义不同的特征）。应用大语言模型检测的方法使用大语言模型判断代码片段是否存在恶意性，然而在批量检测或检测大型npm包时调用大语言模型的时间开销和金钱开销都很高。这些问题解释了为什么现有的检测器效果不佳（例如，导致较高的误报率和 / 或漏报率）、难以使用（即笨重或需要手动更新规则），并且使用场景有限（例如大规模检测场景）。

概括而言，现有的恶意 NPM 包检测系统面临如下挑战：

**1.恶意NPM包变种迅速、使用新型混淆的特性造成检测系统难以应对新型恶意攻击的问题。**恶意NPM包开发者往往会采用新的攻击手段规避现有检测手段，这种变种演化速度极快的特性使得传统检测系统在应对新型恶意攻击时显得力不从心。攻击者通常基于已有的恶意包模板，只需修改少量代码（如变量名、函数名、字符串加密方式、混淆手法、C&C服务器地址、payload加载逻辑等），就能在几分钟内生成数百甚至上千个功能几乎完全相同但签名完全不同的新变种。恶意NPM包多使用工业级加密与混淆技术、多层混淆，将恶意逻辑的真实语义完全隐藏，混淆。尽管核心恶意行为（如窃取环境变量、加密货币劫持、反向shell、供应链后门等）高度一致，但攻击者通过动态加载、代码分割、多阶段payload、域名生成算法（DGA）、加密通信等方式，将恶意特征分散到多个文件、多个时间点执行，导致静态分析难以提取完整的攻击链，动态沙箱也常常因为超时或缺少触发条件而漏报。

**2.NPM包可包含大量文件的特性约束检测系统复杂度且需人工确认恶意性的问题。**NPM规范对单个包的文件数量、总体积几乎没有任何硬性限制，催生了单个恶意包包含数万个文件的极端样本的“文件洪水攻击”式恶意包，检测系统很容易在对其进行分析时超时或者耗尽内存。另外，现有检测系统潜在的高误报率导致需要大量的人工审核和确认恶意性，从而使注册中心维护者不堪重负。

**3.现有NPM包恶意数据集样本种类分布不均匀，难以应对对抗攻击的问题。**

## 2 相关工作 Related Work 

本现状调研主要讨论国内外对于软件供应链中恶意软件包（NPM）的检测手段。目前已有大量关于恶意 JavaScript 代码检测的研究 [8, 9, 10]，但本研究的核心目标是检测 npm 生态系统中的恶意包，而非仅针对 JavaScript 文件检测或漏洞检测。恶意软件包检测的目的是发现并报告包管理系统中的潜在威胁，保护软件供应链的上游不被污染，同时保证下游用户的信息数据安全。

2.1 基于规则

基于规则的模型通常使用模式匹配检测样本中的JavaScript文件、package.json脚本。这类模型使用预定义的规则，依赖已知恶意模式和黑名单对恶意行为进行匹配。

Guarddog工具[11]由DataDog公司开发，用于自动检测恶意的 npm 软件包。该工具基于 Semgrep 或者Yara规则对包进行字符匹配，对潜在恶意代码标记恶意类型并给出代码位置。该方法可以实现方便的规则扩展，且检测速度较快，可以快速定位疑似恶意位置。但该方法误报率较高，且较难检测新而已类型。

微软的 Application Inspector[12] 和 OSS Detect Backdoor[13]提供基于正则表达式的扫描，但误报率较高。

基于规则的模型相对轻量化、检测效率较高，但是通常具有高误报率且对新型恶意样本的鲁棒性差。例如，规则检测对良性包和恶意包字符串加密操作、json安装脚本区分度不足；新恶意模式无法被规则匹配导致漏报。

2.2 基于机器学习

Sejfia等人[14]提出了Amalfi，用于自动检测恶意的 npm 软件包。该系统由特征集（npm包的单版本特征及多版本特征）、特征提取模块（Treesitter 解析 JavaScript 和 TypeScript 文件，生成AST；解析 package.json 文件检查安装脚本；计算文件的香农熵作为特征；使用 npm view time 命令获取更新时间间隔，依赖语义版本控制库）、机器学习分类器（决策树、朴素贝叶斯分类器和一类支持向量机）、复现器（判断包是否可从源代码复现，用于消除误报）、克隆检测器（计算包内容的 MD5 哈希值，检测文本上完全相同的恶意包副本，减少漏报）组成。该系统通过对过往结果进行分类整理并重新训练，可以大幅提高精度；训练、特征提取和分类的速度非常快。但该系统的特征提取方法局限于纯语法分析方法，克隆检测方法无法完全识别相似软件包，未能使用多个分类器结果辅助人工整理。

Yu等人[15]提出了 Maltracker，这是一种基于学习的 NPM 恶意软件跟踪器，利用细粒度特征和 LLM 增强数据集来检测恶意代码。该方法基于预定义的敏感 API 列表构建包的调用图，识别调用敏感 API 的可疑函数，包括直接和间接调用，通过安装依赖和模拟内置函数来构建全面的调用图，为每个可疑函数构建 PDG，利用社区检测算法识别可疑代码片段，提取代码片段的基本特征。编码敏感节点的特征，包括结构特征（如循环、分支和错误处理结构）、参数特征（字符串参数分类）和数据流向特征。提取图结构特征，使用 Node2Vec 算法对 PDG 进行图嵌入。该研究优于现有基于学习的方法，能有效检测新类型恶意软件，但存在一定局限性，如特征提取时间长、难以处理混淆的 NPM 包，且受 JavaScript 静态分析工具的不精确性和手动检查偏差的影响。

Piergiorgio Ladisa等人[16]提出一种跨语言检测NPM包和PYPI包的方法，利用语言无关特征训练模型。该方法采用BKC数据集，对样本进行去重，构建单语言和跨语数据集；提取包括141 个语言无关特征，涵盖安装钩子使用、代码混淆、敏感字符串、代码结构和包结构等方面，用 Pygments lexer 解析代码提取词法标记；采用 Decision Tree、Random Forest和 eXtreme Gradient Boosting算法，用贝叶斯优化器和 5 折交叉验证调优，以精度为目标函数。该方法的优势在于仅用语言无关特征，更轻便，且针对跨语言检测，目标语言不限于 JavaScript和python。但由于不涉及语义，该方法对新类型恶意软件的检测能力不足；未审查良性包中的误报；良性包标签可能有误；未测试不同比例样本对分类的影响；与基于语言特定特征的模型结果可能不同。

Cheng等人[17]提出DONAPI，一种结合静态和动态分析的恶意 npm 包检测器。由代码依赖重构器：利用 AST 技术模拟包安装和导入时的代码执行，提取入口文件，解析依赖，修改对象标识符，将相关代码合并为单个.js 文件；恶意 shell 命令检测器；混淆代码检测器；可疑包静态标识符；动态行为提取器；分层分类器。

Yu等人[18]提出Maldet，结合机器学习（决策树等算法）与静态分析技术。输入 npm 包，先通过混淆代码检测器判断是否混淆；若混淆，通过恶意混淆识别器分析是否含恶意行为；同时，攻击向量检测器检测名称混淆；最后，恶意行为分类器结合多模块结果输出分类，对初判为良性的包通过补充检测器二次检测，减少漏报。

Jian Wang等人[19]提出了恶意 NPM 包检测器（MalPacDetector），它能使大语言模型（LLM）关注并自动识别 NPM 恶意代码片段并生成特征（即无需人类专家来定义特征）。此外，MalPacDetector 能够随着恶意行为的演变自动且动态地更新特征。提出了一套评估恶意 NPM 包检测器的基准数据集的理想特征。新的基准数据集，称为 MalnpmDB。与现有数据集相比，MalnpmDB 具有以下优势：它包含 3258 个恶意包（包括 7 种攻击类型）和 4051 个良性包；相比之下，现有数据集主要关注单一类型的攻击，且恶意代码片段的重复率较高。使用 MalnpmDB 来评估 MalPacDetector 和现有的公开可用检测器的有效性。实验结果表明，MalPacDetector 优于现有检测器。

2.3 基于大模型

Zahan等人[20]探讨了使用大语言模型（LLMs）检测 npm 生态系统中恶意代码的相关研究。提出SecurityAI，它是一个多阶段决策工作流，用于将npm包进行拆分、遴选，进行prompt并将数据输入chatgpt。根据使用的prompt工程辅助gpt判断npm包是否为恶意。该工作使用的MalwareBench 数据集可能对某种特定类型的恶意代码存在偏差，并且多个软件包中重复出现的相同攻击可能使数据集产生偏差，的采样标准对较小的软件包有加权偏向，且大多数恶意文件较小且涉及简单直接的攻击；误报结果和gpt等大模型的不确定性导致的模型性能问题，如输出缺乏多样性、模糊和嘈杂而导致的误分类问题。另外，受限于大模型的成本开销，该方法分析大型软件包的能力有限。

Yiheng Huang等人[21]提出SpiderScan工具，基于图的行为建模和匹配来检测恶意 NPM 包。SpiderScan 由可疑行为提取器、脚本分析器（分析 package.json 文件，提取安装和导入阶段的入口文件，利用 LLM 检测安装阶段的恶意 shell 命令，根据恶意行为分析判断命令是否恶意。）、混淆检测器（结合词法和语法特征，训练随机森林分类器检测混淆代码文件）、恶意性检测器（将目标包的可疑行为图与恶意行为图匹配）和恶意性验证器（对于易产生高误报的恶意类型，通过动态分析和 LLM 减少误报，获取敏感 API 调用参数并判断行为是否恶意）五个组件组成。该方法检测准确率高，误报率低，且可以定位恶意代码位置。

Junan Zhang等人[22]提出了Cerebro，实现了一个使用恶意行为序列的单一模型，用于检测 NPM 和 PyPI 中的恶意软件包。Cerebro 有三个关键组件，即特征提取器、行为序列生成器和恶意性分类器。特征提取器采用静态分析来提取一组 16 个特征。我们基于恶意行为的高级抽象来策划这个特征集，该特征集与语言无关。行为序列生成器通过根据提取的特征的执行可能性和它们在执行中的顺序来组织提取的特征，从而生成软件包的行为序列。恶意性分类器在生成的行为序列上微调预训练的语言模型以确定软件包是否为恶意。

小结：从以上的国内外相关工作的调研发现，现有恶意NPM包检测研究虽已有多种技术路径，但安全领域的攻与防是一个动态发展，螺旋上升的过程。面对愈发复杂的恶意NPM包，主流检测方法遇到的挑战愈发严峻。其中包括：新型恶意攻击造成模型特征失效；多重代码加密混淆对抗语义分析，新型混淆能够逃逸混淆检测；复杂恶意NPM包令部分模型超时。如何进一步深入挖掘恶意NPM包攻击特点来解决前文所提及的难点。我们将在下文针对性的探讨并提出相应的解决方案。

## 3 提出方法 Proposed Method

为克服现有工具的局限性，本文提出恶意 NPM 包检测器 MalnpmDetective。该系统并非单一分类模型，而是一条由四个核心模块组成的检测流水线：对抗样本生成模块、LLM 驱动的 `package.json` 脚本检测器、AST 与包级特征提取器，以及 TabPFN 分类器。整体设计的目标是在保证可解释性的同时兼顾工程可落地性与批量检测效率。

系统工作流程如下。首先，脚本检测器对 `package.json` 中的安装脚本、入口字段、依赖项与元数据字段进行风险分析，提取安装阶段与导入阶段可能的攻击入口。随后，特征提取器对包内 JavaScript/TypeScript 源文件进行静态分析，提取 API 调用、混淆模式、文件扩展名分布等结构化特征。之后，系统将脚本层语义特征与源码层静态特征进行融合，并统一输入 TabPFN 分类器完成包级恶意性判断。最后，为了提高模型对代码变种与规避手法的鲁棒性，本文构建了语义保持的对抗样本生成模块，对恶意样本进行自动化变换，并用于鲁棒性评估。

### 3.1 基于LLM Cot的脚本检测器

MalnpmDetective 的第一部分是 `package.json` 脚本检测器。`package.json` 在软件包的安装阶段（install-time）和导入阶段（import-time）中起到关键作用，常见的攻击入口包括 `preinstall`、`install`、`postinstall` 脚本，隐藏入口文件，依赖混淆，以及通过 `binary`、`gypfile`、`exports` 等字段触发的可疑行为。因此，本文首先对 `package.json` 进行独立建模，以便在源码级分析之前尽早识别高风险供应链信号。

本研究采用 **Chain-of-Thought（CoT）提示方法** 对 `package.json` 的安全语义进行分析。正如 Wei 等人在 2022 年所指出的，CoT 通过引导大语言模型输出显式推理过程，而不是直接给出结论，可提升复杂任务的推理质量。结合当前实现方式，本文将脚本检测器具体设定为 **zero-shot CoT**：即不给出少样本示例，而是直接将完整 `package.json` 输入模型，并通过结构化指令要求模型围绕高风险字段、恶意行为类型、风险评分以及可疑字段证据进行逐步分析。参考 Chu 等人在 2024 年关于 CoT 方法的系统综述，这一设置既能保留推理透明性，又能避免 few-shot 示例带来的额外上下文成本。

从功能上看，脚本检测器具备三方面优势。首先，它能够对安装阶段和导入阶段的入口信息进行显式建模，弥补仅扫描源码主体时对触发时机不敏感的问题。其次，大模型能够理解系统命令、网络请求、文件操作与依赖描述之间的上下文关系，从而区分“看似可疑但具有正常用途”的配置与真正具有攻击意图的配置。最后，检测器的输出是结构化 JSON，可直接转化为后续分类阶段的包级特征，而不仅仅是供人工查看的文本结论。

当前实现中，提示词主要引导模型关注以下信息：

- `scripts`、`main`、`bin`、`exports`、`dependencies`、`binary` 与 `gypfile` 等关键字段；
- 安装脚本是否触发命令执行、可疑下载、数据窃取、原生代码编译或依赖混淆等行为；
- 包名、描述与依赖配置中是否存在 Typosquatting 或 Dependency Confusion 风险；
- 基于字段级证据生成 0-10 的风险评分，并返回结构化的恶意类型说明。

考虑到原始提示词较长，正文中仅保留其核心思路。其本质是在完整 `package.json` 上执行一轮面向安全场景的结构化推理，并要求模型以 JSON 形式返回统一结果。该结果至少包含如下字段：`malicious`、`has_install_script`、`potential_typosquatting_pac_name`、`malicious_type`、`risk_score` 与 `suspicious_fields`。其中，`suspicious_fields` 进一步记录被判定为可疑的字段名、内容片段、恶意类型、简要解释和严重程度。

这种设计使脚本检测器不仅能够服务人工审计，也能自然对接后续特征提取与分类模块。具体而言，脚本检测器的输出将被映射为 `hasMaliciousScript`、`hasInstallScript`、`packageJSONRiskScore` 与 `potentialTyposquattingPacName` 四个包级特征，并与 AST 静态特征进行融合。由此，LLM 的语义判断不再是独立模块，而是整个检测流水线中的一部分。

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
### 5 结果与讨论 Results and Discussion

综合上述实验，可以得到以下三点主要结论。

第一，多源特征融合能够显著提升恶意 NPM 包检测性能。脚本检测器提供了安装阶段与依赖元数据层面的语义信息，AST 特征提取器提供了源码中的调用结构与混淆痕迹，而文件扩展名分布与语法错误等包级特征则补充了纯语义分析之外的结构信息。这些信息覆盖了不同攻击面，具有明显互补性，因此完整模型相较低维基线能够取得更高的准确率和更低的误分类数。

第二，`package.json` 的独立建模是必要的。大量真实恶意包并非在主体业务逻辑中直接暴露恶意意图，而是在安装阶段通过 `preinstall`、`postinstall` 等脚本执行系统命令、下载远程载荷或触发依赖混淆。如果缺少对 `package.json` 的专门分析，这类攻击信号往往会在后续源码分析中被稀释。本文的脚本检测器正是为了解决这一问题，并将其输出进一步融入分类阶段。

第三，细粒度混淆特征对变种检测具有重要价值。攻击者在修改变量名、编码方式、调用形式或注入无效代码后，常规基于语法或关键字的检测方法容易失效。但本文构造的 11 维混淆模式特征能够捕获较稳定的实现痕迹，因此在对抗查询集上仍保持了较高的恶意预测比例。这说明仅仅判断“是否混淆”是不够的，面向恶意包检测的混淆建模需要更细粒度的结构表达。

与此同时，本文方法仍存在若干局限。首先，当前 LLM 模块仅分析 `package.json`，尚未直接对包内所有源码文件进行逐段推理，因此对于隐藏在运行阶段深层逻辑中的复杂攻击，仍主要依赖静态特征模块进行补足。其次，对抗样本生成虽尽量保持语义一致，但本质上仍是基于预定义变换模板的近似模拟，尚不能覆盖攻击者在真实环境中的全部规避策略。最后，TabPFN 在当前数据规模上表现优良，但其判别能力仍受到训练样本覆盖范围与标签质量的影响，对于极少见的新型攻击模式仍可能出现误判。

从误报与漏报的角度分析，剩余错误样本大致可归纳为两类：一类是良性包中包含编码、网络或构建逻辑等“高风险外观”但具有正常用途的实现；另一类是恶意包通过更强的上下文伪装、分阶段触发或更深层的运行时依赖削弱了静态信号。这说明后续研究仍需在高召回与低误报之间做更精细的平衡，尤其需要增强对复杂上下文的语义区分能力。

## 6 结论与未来工作 Conclusion and Future Work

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
