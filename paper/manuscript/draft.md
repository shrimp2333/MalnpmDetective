# MalpacDetector: Malicious NPM Package Detection and Robustness Evaluation via Semantic Analysis and Feature Extraction

## 摘要

NPM 生态已成为现代 JavaScript 软件供应链的重要基础设施，也成为攻击者传播恶意包、实施依赖混淆和隐藏恶意载荷的高价值目标。现有恶意 NPM 包检测方法通常依赖人工定义的敏感 API、规则匹配或单一代码视角，难以同时利用 package.json 元数据、源码静态行为、混淆模式和包级结构信息。本文提出 MalnpmDetective，一种面向恶意 NPM 包检测的多源证据融合框架。该框架首先利用 zero-shot Chain-of-Thought 提示的大语言模型对 package.json 进行元数据风险分析，提取安装脚本、入口字段、包名、版本号和依赖声明中的供应链风险信号；随后通过离线 coding-agent 辅助审计归纳恶意包中的可迁移行为共性，并将其固化为确定性的 AST/API、混淆模式和包结构特征提取器；最后使用 TabPFN 对包级特征向量进行分类。基于 MalnpmDB 及其对抗变换扩展数据集的实验结果表明，MalnpmDetective 在完整特征设置下取得 0.994 的 Precision、0.982 的 Recall 和 0.988 的 F1-score；在 3256 个语义保持对抗查询样本中，完整模型将 3035 个样本判定为恶意。消融实验进一步显示，package.json 脚本语义特征、包结构特征和混淆模式特征均对检测性能具有贡献。本文结果表明，将元数据语义分析、包级静态特征和对抗样本评估结合起来，有助于提升恶意 NPM 包检测的有效性与对代码变换的适应能力；同时，当前评估仍主要基于样本级交叉验证和恶意样本变换，对跨家族泛化与良性混淆场景的验证仍有待进一步扩展。

**关键词：** 恶意 NPM 包检测；软件供应链安全；大语言模型；静态分析；对抗样本；特征融合

## 1 引言 Introduction

随着开源软件生态的快速发展，软件包注册库已经成为现代软件供应链的重要基础设施。Node Package Manager（NPM）作为 JavaScript/Node.js 生态中最主要的软件包管理平台，承担着 JavaScript 包的发布、分发、安装和依赖解析任务。NPM 包中不仅包含源代码，也包含 package.json 等描述依赖关系、入口文件和安装脚本的元数据。由于 JavaScript 被广泛应用于 Web、移动端与服务端开发，NPM 托管的软件包数量已超过 200 万[1]，其庞大的生态规模使其成为攻击者传播恶意代码、实施依赖混淆和污染软件供应链的重要目标。
近年来，NPM 供应链攻击的频率与复杂性显著上升，真实事件充分表明恶意包能够对开发者、企业系统及终端用户造成严重、多层次影响。例如，2025 年 8 月的 Nx “s1ngularity”攻击中，攻击者利用 CI/CD 配置缺陷窃取发布令牌，并向 Nx 相关 npm 包注入凭证窃取载荷，导致大量开发者密钥和私有仓库暴露[2]。2026 年 3 月的 Axios 妥协则进一步证明了高流行基础库的脆弱性：维护者账号被劫持后，攻击者发布恶意版本并引入隐藏依赖，在安装阶段部署跨平台远程访问木马，可能造成持久化后门和数据泄露[3]。这些案例共同说明，NPM 恶意包不仅影响单个开发者，还可通过依赖链快速波及企业生产系统和最终用户，凸显了加强供应链安全治理的紧迫性。
现有针对恶意 NPM 包的检测研究大致可以分为三类：基于规则的方法、基于机器学习的方法，以及基于大语言模型的方法。基于规则的方法通常依赖 Semgrep、YARA 或正则表达式匹配可疑 API、命令字符串和已知恶意模式，具有实现简单、速度较快的优点，但会对规则外的恶意行为产生漏报，并且通常有较高误报率。基于机器学习的方法通过提取特征、代码片段、控制流、数据流、行为图或行为序列来建模恶意行为，并使用分类器或聚类方法识别恶意包，其效果高度依赖特征质量；当攻击者采用混淆、动态加载和跨文件触发等技术时，这些建模方案往往会出现性能下降。近年来，也有工作尝试利用大语言模型和思维链等提示技术检测恶意性[20]，但由于 NPM 包没有严格大小限制，直接对完整包或大量源码片段调用大语言模型会带来较高时间与算力成本，难以满足大规模批量检测需求。
概括而言，现有恶意 NPM 包检测工具面临以下局限性。

1. 现有工具未能将 NPM 包的代码特征和元数据特征结合进行有效建模。一方面，现有工具主要围绕 JavaScript/TypeScript 源码展开分析，例如统计敏感 API 调用、构建程序依赖图、提取行为图或生成行为序列，这些方法能够刻画包内代码行为，但忽视了系统性建模包名、版本号、依赖声明、描述信息、入口配置以及包级文件结构等元数据特征。另一方面，部分检测流程采用多阶段过滤或独立模块判断，不同阶段产生的证据并未统一映射到包级特征空间中，导致源码行为、供应链元数据和包结构异常之间的互补关系利用不足。对于部分攻击，仅依赖源码敏感 API 或单一入口分析容易遗漏关键风险信号。
2. 对敏感 API、行为图或行为序列的建模仍需要大量专家知识。 现有学习型检测器通常依赖人工定义的敏感 API 列表、代码切片、程序依赖图、行为图或行为序列来刻画恶意行为。这些方法能够比简单规则捕获更复杂的攻击链，但其有效性仍取决于专家预先定义哪些 API、参数、路径和行为组合具有安全意义。当新型攻击出现时，研究者往往需要重新定位恶意片段、分析攻击模式、补充特征或更新行为模板，这一过程耗时较长且依赖安全专家经验。此外，复杂行为图或行为序列虽然提高了表达能力，但也可能增加人工确认成本，并在面对 JavaScript 动态特性、跨文件触发和非典型调用模式时产生漏报或误报。
3. 对混淆、代码变换等对抗手段的鲁棒性仍然不足。 恶意 NPM 包常通过字符串编码、标识符重命名、动态属性访问、无效代码注入和多层包装等方式改变代码表面形态，以规避基于规则或静态学习的检测器。现有研究表明，混淆会显著影响静态机器学习 JavaScript 恶意检测器的效果[]；与此同时，传统混淆检测器通常只能判断代码是否存在混淆，而难以区分良性构建/压缩/保护性混淆与真正服务于恶意行为隐藏的混淆。因此，仅检测“是否混淆”并不足以支撑恶意包判定，检测器还需要更细粒度地刻画混淆模式，并系统评估自身面对语义保持代码变换时的稳定性。
为解决上述局限性，本文提出 MalnpmDetective，一种面向恶意 NPM 包检测的分层证据融合框架。MalnpmDetective 将语义分析、静态特征建模与鲁棒性评估分别放置在不同层级：首先，系统利用 LLM 对 package.json 中高语义密度的供应链元数据进行结构化风险分析，提取安装脚本、入口配置、依赖声明、包名和描述信息中的全局恶意性证据；其次，在离线特征设计阶段，本文借助 coding agent 辅助归纳恶意 NPM 包的代码结构、依赖关系、入口路径和真实行为模式，并将这些分析结果固化为可自动执行的 AST/API、混淆和包级结构特征提取器；最后，检测阶段仅需运行脚本分析器和静态特征提取器，并通过 TabPFN 融合多源特征完成包级恶意性判别。同时，本文利用语义保持的 JavaScript/TypeScript 对抗样本生成机制评估模型在代码变换场景下的鲁棒性。
本文的主要贡献如下。
1. 我们提出 MalnpmDetective，一种面向恶意 NPM 包检测的多阶段证据融合框架。该框架联合建模 package.json 元数据语义、JavaScript/TypeScript 源码静态行为、混淆模式和包级文件结构，并将不同来源的证据统一转化为包级特征表示，从而解决现有方法对代码特征与元数据特征融合不足的问题。该框架使用coding-agent 关注并自动识别 NPM 恶意代码控制流并生成特征，从而减少对专家知识的依赖。
2. 我们设计一种面向 JavaScript/TypeScript 代码变换的鲁棒性评估机制。该机制通过语义保持的代码变换和代码混淆技术构造对抗软件包数据集，用于评估检测器面对代码形态扰动时的稳定性。该机制同时支持对抗训练，在模型训练过程中生成并加入对抗样本，使模型在测试阶段能够抵御相应的逃逸攻击模式。
3. 我们使用由代码变换增强过的 MalnpmDB 数据集来评估 MalnpmDetective 和现有开源可用检测器的有效性。实验结果表明，MalnpmDetective 优于现有检测器，其精确率达到 0.994，召回率达到 0.982，F1 分数为 0.988；消融实验进一步表明，脚本语义、混淆模式和包级结构特征均对最终检测效果具有贡献。

## 2 背景与动机 Background and Motivation

本节介绍恶意 NPM 包的结构特点、供应链元数据风险、静态特征构建挑战以及代码变换带来的鲁棒性问题。与传统恶意 JavaScript 文件检测不同，恶意 NPM 包检测的对象并不是单个脚本，而是一个包含源码、元数据、依赖关系、安装脚本和包级文件结构的完整软件包。因此，检测器需要在包级别理解恶意行为的触发时机、隐藏位置、行为能力和供应链传播路径。

### 2.1 NPM 包结构与恶意行为触发阶段

一个 NPM 包通常由 package.json、JavaScript/TypeScript 源文件、说明文件、依赖声明和其他资源文件组成。其中，package.json 是连接软件包元数据与运行行为的关键文件，它不仅描述包名、版本、依赖和入口文件，也决定安装脚本、命令行入口和模块导入路径。相比单个 JavaScript 文件，NPM 包的恶意性往往同时取决于“何时触发”和“触发后执行什么行为”。
参考已有恶意 NPM 包检测研究，恶意行为的触发方式通常可以分为三类：
1. 安装阶段攻击：用户安装 NPM 包时，会自动执行包及其依赖中 package.json 指定的脚本。攻击会在安装时直接触发。恶意脚本可能包含的行为有：恶意shell指令、从url下载并执行恶意载荷、执行包内恶意载荷等。
2. 导入阶段攻击：JavaScript 的 require 机制会在文件被导入时立即执行代码，无论用户是否主动调用。因此，导入被入侵的文件就会触发恶意逻辑。
3. 运行时攻击：若恶意代码被注入到模块函数中，会在用户实际调用该函数时触发执行。
这三类触发方式说明，恶意 NPM 包检测不能只判断源码中是否存在敏感 API，也不能只分析安装脚本。安装阶段和导入阶段的触发入口通常由 package.json 中的 scripts、main、bin、exports 等字段决定，而运行时攻击则更多隐藏在源码函数、依赖调用和条件分支中。因此，有效检测器需要同时建模 package.json 中的入口语义和源码中的行为能力，并将二者在包级别融合。

### 2.2 观察一：供应链风险隐藏在包级元数据组合关系中

NPM 生态中的供应链攻击经常首先暴露在包级元数据之间的组合关系中，而不是直接表现为源码中的可疑 API 调用。Typosquatting 通过构造与流行包名称相似的包名诱导用户误安装；Dependency Confusion 则利用公开注册表与私有依赖解析优先级之间的差异，通过异常版本号或同名公开包抢占依赖解析路径；恶意依赖注入可能通过新增依赖、可选依赖或安装阶段脚本触发二级载荷。这些攻击线索往往分散在包名、版本号、依赖声明、描述信息、入口字段和安装脚本中，需要结合多个字段共同判断。
已有方法已经证明，分析安装脚本和入口字段能够增强对 NPM 攻击入口的理解。例如 SpiderScan 使用脚本分析器提取安装阶段和导入阶段入口，并利用大语言模型判断安装阶段 shell 命令是否恶意。然而，仅围绕 scripts 或 main 等入口字段进行分析，仍可能忽略包名、版本号、依赖声明、描述信息与脚本之间形成的供应链语义。例如，一个包若同时具有异常高版本号、自引用依赖、静默安装脚本和疑似仿冒名称，其风险并不能由单个字段充分解释，而需要在完整 package.json 范围内联合建模。
因此，本文将 package.json 视为高语义密度的包级特征来源，而不仅是安装脚本和入口字段的索引文件。对该层信息的建模需要同时回答三个问题：是否存在安装阶段触发点，包名/版本/依赖等元数据是否构成供应链伪装或依赖混淆风险，以及这些字段共同作用时是否提高整体恶意评分。这一观察直接支撑 3.1 节的 LLM package.json 脚本检测器，并最终映射为 hasMaliciousScript、potentialTyposquattingPacName 和 packageJSONRiskScore 等元数据语义特征。

### 2.3 观察二：静态行为特征的来源多样化

尽管 package.json 能够提供安装阶段、导入阶段和供应链元数据层面的重要证据，大量恶意行为仍然隐藏在包内源码、依赖调用、混淆载荷和包级文件结构中。现有学习型检测器通常通过敏感 API 计数、AST 结构、程序依赖图、行为图或行为序列刻画恶意行为。这类方法比简单规则具有更强表达能力，能够捕获命令执行、文件读写、网络通信、动态代码执行、环境变量读取和编码解码等高风险行为，但它们往往仍以源码 API 为中心，对包级结构、混淆形态和触发路径之间的互补关系利用不足。
从真实恶意 NPM 包来看，静态行为证据具有明显的多源性。源码层面可能出现 child_process、fs、网络通信、Buffer、crypto、eval、动态 import 或非字面量 require 等高风险能力；混淆层面可能出现 Base64/Hex 解码执行、字符串数组、动态方法访问或 Packer 风格壳代码；包结构层面可能出现 .exe、.dll、.wasm、.sh、.ps1 等非常规文件；解析层面还可能出现由混淆器或刻意破坏语法造成的解析失败。这些信号单独看未必都能判定恶意，但在包级别组合后能够刻画更完整的攻击链。
因此，本文不把静态特征限制为单一 API 列表，而是从真实恶意包行为中归纳多类特征来源。具体而言，本文在离线特征构建阶段使用 coding agent 辅助研究者批量读取包结构、追踪入口路径、分析依赖关系、判断恶意行为并总结跨样本共性；随后将这些共性固化为确定性的 AST/API 计数、混淆模式、包级文件结构和语法健壮性特征。该过程对应 3.2 节的 agent 辅助包级特征发现与静态提取，最终检测阶段并不调用 coding agent，而只运行已经实现好的自动化特征提取器。

### 2.4 观察三：对抗变换可以增强检测器对混淆代码鲁棒性

恶意 NPM 包经常使用混淆和代码变换隐藏真实逻辑。例如，攻击者可以将远程域名拆分为字符串数组，将 child_process.exec 改写为动态属性访问，将关键字符串编码为 Base64 或十六进制形式，或者通过标识符重命名、无效代码注入和多层包装改变代码表面形态。这些变换并不一定改变恶意目的，却会削弱依赖固定字符串、固定 API 名称或浅层语法模式的检测方法。
同时，“是否混淆”本身并不等价于“是否恶意”。良性 NPM 包也可能因为压缩、打包、性能优化或商业保护而包含混淆代码。因此，面向恶意包检测的鲁棒性不能只依赖二元混淆标记，而需要同时做到两点：一方面提取更细粒度的混淆模式特征，区分字符串数组、Base64/Hex 解码执行、动态方法调用等不同隐藏方式；另一方面构造语义保持的代码变换样本，观察检测器在代码表面形态发生变化时是否仍能识别恶意包。
已有面向 PyPI 恶意包鲁棒检测的工作说明，对抗样本生成可以用于评估检测器在代码形态扰动下的稳定性；但 Python/PyPI 与 JavaScript/NPM 在语法结构、包元数据、安装机制和常见攻击载荷上均存在差异，相关变换不能直接迁移到 NPM 场景。基于这一观察，本文设计适配 JavaScript/TypeScript 语法的语义保持代码变换，用于生成对抗查询集；同时将检测器在对抗查询集中漏报的恶意变体作为困难样本，用于后续增强实验。这样，对抗变换不仅用于暴露模型的鲁棒性弱点，也可作为提升检测器对混淆变体适应能力的样本来源。

## 3 MalnpmDetective

为克服现有工具的局限性，本文提出恶意 NPM 包检测器 MalnpmDetective。该系统并非单一分类模型，而是一条由四个核心模块组成的检测流水线：LLM package.json Script Analyzer、AST-based Feature Extractor、TabPFN Prediction Module，以及 Adversarial Sample Generation。整体设计的目标是在保证可解释性的同时兼顾工程可落地性与批量检测效率。
系统工作流程如下。首先，脚本检测器对 package.json 中的安装脚本、入口字段、依赖项与元数据字段进行风险分析，提取安装阶段与导入阶段可能的攻击入口。随后，特征提取器对包内 JavaScript/TypeScript 源文件进行静态分析，提取 API 调用、混淆模式、文件扩展名分布等结构化特征。之后，系统将脚本层语义特征与源码层静态特征进行融合，并统一输入 TabPFN 分类器完成包级恶意性判断。最后，为了提高模型对代码变种与规避手法的鲁棒性，本文构建了语义保持的对抗样本生成模块，对恶意样本进行自动化变换，并用于鲁棒性评估和数据集增强。
图 1 MalnpmDetective 整体方法框架

![MalnpmDetective 整体方法框架](E:\Desktop\MalnpmDetective\paper\figure\malnpmdetective_final.drawio.png)

### 3.1 基于 LLM 的 package.json 元数据风险分析器

MalnpmDetective 的第一部分是基于 LLM 的 package.json 脚本检测器。该模块对应 2.2 节提出的供应链元数据风险：恶意 NPM 包的风险并不总是直接出现在源码 API 调用中，也可能由包名、版本号、依赖声明、入口字段、描述信息和安装脚本之间的组合关系体现出来。已有方法如 SpiderScan 已经关注安装阶段和导入阶段入口，并利用 LLM 判断安装阶段 shell 命令是否恶意；本文在此基础上进一步扩大 package.json 的语义分析范围，将 SpiderScan 较少利用的包名、版本号、依赖关系、描述信息、binary、gypfile 和 config 等字段也纳入统一判断。
这种设计的目标不是让 LLM 直接替代最终分类器，而是利用其语义理解能力提取元数据层面的高价值风险信号。具体而言，脚本检测器将完整 package.json 作为输入，判断安装脚本是否可能触发恶意执行，包名和描述是否存在 Typosquatting 倾向，版本号与依赖声明是否体现 Dependency Confusion 或自引用依赖等异常模式，并将这些判断压缩为后续分类器可使用的结构化特征。其中，malicious 被映射为 hasMaliciousScript，potential_typosquatting_pac_name 被映射为 potentialTyposquattingPacName，risk_score 被映射为 packageJSONRiskScore；同时，has_install_script 作为独立特征记录安装钩子的存在性。由此，LLM 的输出不只是人工审计文本，而是包级特征空间中的一组元数据语义信号。

#### 3.1.1 zero-shot CoT

本文采用 Chain-of-Thought（CoT）提示方法指引 LLM（deepseek-v4-flash）对 package.json 进行安全语义分析。CoT 通过引导模型执行逐步推理，而不是直接给出二分类结论，可提升复杂判断任务中的推理质量 [21]。结合批量检测场景，本文将该提示方式设定为 zero-shot CoT：不向模型提供恶意或良性样本示例，而是直接输入完整 package.json，并要求模型围绕高风险字段、恶意行为类型、风险评分和字段级证据完成结构化分析。这一设置既能保留推理透明性，又能避免 few-shot 示例选择带来的偏置和额外上下文成本 [22]。
为便于说明，图示化的核心提示词可简化表示如下。实际实现中的提示词包含更完整的字段说明和输出约束，但其核心接口与该示例一致。

```text
You are an NPM package security analyst.
Analyze the following complete package.json for malicious supply-chain risk.

<PACKAGE_JSON>
{package_json}
</PACKAGE_JSON>

Reason step by step about risk evidence in:
scripts: install, preinstall, postinstall and other lifecycle commands.
entry points: main, bin, exports and hidden execution paths.
dependencies: suspicious, self-referential or confusing dependency names.
metadata: name, version, description, binary, gypfile and config fields.

Focus on malicious install-time execution, system command execution,
suspicious download, data exfiltration, hidden entry activation,
typosquatting and dependency confusion.

Return only JSON:
{
  "malicious": true | false,
  "has_install_script": true | false,
  "potential_typosquatting_pac_name": true | false,
  "malicious_type": "...",
  "risk_score": 0-10,
  "suspicious_fields": [
    {
      "field": "...",
      "content": "...",
      "type": "...",
      "description": "...",
      "severity": "low | medium | high"
    }
  ]
}
```

该提示词的关键在于把 CoT 推理约束在 package.json 的元数据风险判断中：模型需要先识别安装阶段触发点，再综合入口字段、依赖字段和包元数据判断风险是否被放大，最后将字段级证据压缩为统一 JSON 输出。这样既保留了 LLM 对包名、依赖、版本号等组合语义的理解能力，也保证其结果能够被稳定映射到 hasMaliciousScript、potentialTyposquattingPacName 和 packageJSONRiskScore 等下游特征。

#### 3.1.2 脚本检测器示例

为说明脚本检测器如何将 package.json 中的供应链风险转化为结构化特征，本文选取一个显式安装阶段攻击样本作为方法示例。该示例的作用是展示模块的输入、输出字段和特征映射方式，而不是作为脚本检测器独立准确率的评估结果。更复杂的多字段综合判断示例将在第 4.2 节结合实验输出讨论。

该样本展示了直接的安装阶段命令执行。其 package.json 关键字段如下所示。该包在 preinstall 阶段执行 Bash 反向 Shell 命令，并连接到外部 ngrok 隧道地址。一旦用户安装该包，恶意命令将在安装阶段被自动触发，从而可能导致攻击者获得远程控制能力。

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

该输出体现了脚本检测器的两个作用。首先，它能够将可疑行为定位到具体字段，并给出恶意类型、风险等级和简要解释。其次，它将自然语言层面的安全判断压缩为可复用的结构化字段：malicious 被映射为 hasMaliciousScript，has_install_script 被映射为 hasInstallScript，risk_score 被映射为 packageJSONRiskScore，而 potential_typosquatting_pac_name 被映射为 potentialTyposquattingPacName。因此，该模块不仅提供审计证据，也为后续分类器提供了稳定的包级语义特征。

### 3.2 包级静态行为与结构特征提取 Package-Level Static Behavioral and Structural Feature Extraction

3.1 节的 package.json 元数据风险分析器主要刻画安装脚本、入口字段、依赖声明、包名和版本号等供应链语义风险。然而，恶意 NPM 包的真实攻击能力仍大量存在于源码文件、跨文件依赖调用、混淆载荷和包级文件结构中。因此，本节关注 package.json 之外的包级静态行为与结构特征提取。

本文的特征构建并不只是预先列举一组敏感 API，也不是在检测阶段调用 coding agent 判断软件包是否恶意。相反，coding agent 仅被用于离线特征发现阶段，作为工具增强的代码审计助手，辅助研究者在完整包目录中追踪入口文件、依赖调用、混淆片段和潜在载荷之间的关系。随后，研究者对 agent 产生的候选证据进行核对、归纳和抽象，并将可迁移的攻击共性实现为确定性的静态特征提取逻辑。检测阶段只运行已经固化的 TypeScript/Node.js 特征提取器。

#### 3.2.1 Coding agent 辅助的离线特征发现流程

本文的离线特征发现流程如图 2 所示，可概括为五个步骤：代表性恶意包批次选择、工具增强的 coding-agent 审计、候选行为证据提取、跨样本模式归纳，以及人工核对与特征抽象。

图 2 离线特征发现与工程化流程

![离线特征发现与工程化流程](E:\Desktop\MalnpmDetective\paper\figure\coding_agent_assist.drawio.png)

首先，研究者从恶意 NPM 包语料中选取代表性样本批次，覆盖安装脚本投毒、远程载荷下载、信息窃取、依赖混淆、混淆执行和异常二进制携带等常见攻击类型。每个样本均以完整包目录为分析对象，使审计过程能够同时观察 package.json、入口文件、源码目录、依赖声明和包内资源文件之间的关系。

其次，coding agent 被用于工具增强的包级审计。与直接要求 LLM 对每个软件包输出恶意/良性标签不同，coding agent 可以结合文件检索、代码搜索和局部语义解释，在包内不同文件之间追踪入口文件、依赖调用和恶意载荷之间的控制流关系；对于经过 Base64、十六进制字符串、动态属性访问或字符串数组隐藏的片段，agent 可以辅助研究者还原部分真实意图，并将脚本字段、源码调用、混淆痕迹和包级文件结构等多方证据组织为候选行为证据。

随后，研究者在多个样本之间比较这些候选证据，归纳重复出现的攻击行为和混淆模式。例如，多个恶意包会在安装阶段执行本地脚本，而本地脚本进一步调用 child_process.exec 收集系统信息并访问外部域名；另一些样本使用 Buffer.from(..., 'base64') 或 atob/btoa 解码字符串后交给 eval 或 Function 执行；还有样本通过十六进制字符串恢复模块名或网络目标，或者携带非 JavaScript 负载文件配合安装脚本释放执行。

最后，研究者对候选模式进行人工核对和特征抽象，仅保留可解释、可复现、可批量统计的共性。本文不直接采用 agent 给出的恶意/良性判断作为训练标签或分类特征，也不依赖 agent 自然语言输出的逐字一致性。最终进入检测流水线的是固定的特征定义、输出 schema 和确定性的提取器实现。

#### 3.2.2 从攻击共性到自动化特征提取器

为了将离线总结得到的攻击模式应用到大规模 NPM 包检测中，MalnpmDetective 构建了基于 Node.js/TypeScript 的自动化静态特征提取器。该提取器遍历包内 JavaScript/TypeScript 相关文件，跳过 node_modules、构建产物和过大文件等低价值目录或文件，并使用 Babel 将源码解析为 AST。AST 将源代码表示为结构化语法树，使系统能够在不执行包代码的情况下识别函数调用、模块导入、字符串字面量、成员访问、动态执行语句和编码解码操作等结构。
自动化提取器的设计遵循两个原则。第一，所有特征必须能够从包目录中批量、确定性地提取，避免将 agent 的开放式解释直接作为分类输入。第二，特征应当保持包级表达能力，既覆盖源码中的真实行为能力，也覆盖触发路径、混淆形态和包结构异常。为此，提取器在文件级别收集证据，在包级别聚合为统一特征向量，使不同文件中的局部风险能够共同作用于最终分类器。
具体实现上，源码行为特征分为语义指示和细粒度计数两层。语义指示特征回答“是否出现某类高风险行为”，例如是否使用进程控制、文件系统、网络通信、环境变量、Buffer、eval、Base64 转换或加密编码。计数特征进一步刻画“该行为出现得多频繁、以何种组合出现”，例如分别统计 child_process 的 spawn、exec、fork 调用，fs 的读、写、元数据和危险操作，HTTP/HTTPS、fetch、DNS、socket、crypto、Buffer.from、Base64 编解码、动态 import、非字面量 require，以及 URL/IP 形态字符串数量。这种两层设计既保留了规则特征的可解释性，也为分类器提供了行为强度和组合模式。
对于混淆行为，本文并不试图完整反混淆所有代码，而是检测恶意样本中反复出现且可迁移的混淆痕迹。提取器识别字符串数组混淆、Packer 类 eval(function(...)) 模式、数组拼接混淆、函数注释字符提取、Base64 结果篡改、动态方法调用、Base64 解码后执行、十六进制编码模块加载、十六进制混淆执行、Hex 字符串经 Buffer 解码，以及 javascript-obfuscator 风格壳代码。这些特征来自 agent 辅助审计过程中对多类恶意样本的共性总结，能够在不恢复完整语义的情况下捕获隐藏载荷的典型外观。
此外，提取器还显式保留包级结构信号。恶意包并不总是只通过 .js 文件表达攻击能力，部分样本会携带可执行文件、原生组件、WebAssembly、Shell/PowerShell 脚本或异常资源文件。因此，系统统计包内 91 类文件扩展名的出现次数，用于描述包级文件组成。对于无法被 Babel 正常解析的源码，系统不会简单丢弃样本，而是记录 hasSyntaxError；解析失败可能来自语法不兼容、刻意破坏的源码片段或混淆器生成的非常规结构，本身也可以作为包级风险信号。

#### 3.2.3 新特征类别与输出表示

表 1 给出了 MalnpmDetective 当前实现的核心特征类别。表中所有标记为 new 的特征组均来源于上述离线特征发现流程，并被实现为确定性的批量提取逻辑。为方便与后文消融实验的 base_static_api、script_analysis、obfuscation 和 package_structure 四组特征对应，本文将特征分为基础静态/行为特征、脚本语义特征、混淆模式特征和包级文件结构特征四组；其中，基础静态/行为特征进一步拆分为语义指示特征与 API 行为计数特征。最终，每个 NPM 包被表示为包含一百余维字段的包级特征向量。
| 类别               | 小类说明                                                     | 种类（B/N）        | 个数 | 来源 | 主要贡献                                                     |
| ------------------ | ------------------------------------------------------------ | ------------------ | ---- | ---- | ------------------------------------------------------------ |
| 基础静态/行为特征  | 语义指示特征：includeIP、useBase64Conversion、includeBase64String、includeByteString、includeDomain、useBuffer、useEval、useProcess、useFileSystem、useNetwork、useProcessEnv、containSuspicousString、useEncryptAndEncode、useOperatingSystem | B/N 混合（13B+1N） | 14   | new  | 快速标记是否具备命令执行、网络通信、环境读取、动态执行和编码解码等高风险能力 |
| 基础静态/行为特征  | API 行为计数：child_process / fs / 网络 / Buffer / 编解码 / 密码学 / eval 类 / 动态 import / 非字面量 require / URL/IP 形态字符串等计数 | N                  | 21   | new  | 刻画高风险行为的强度、密度和组合方式，补充布尔特征的信息量   |
| 脚本语义特征       | package.json 风险：hasMaliciousScript、hasInstallScript、packageJSONRiskScore、potentialTyposquattingPacName | B/N 混合（3B+1N）  | 4    | new  | 将安装触发点、包名/依赖/版本号组合风险和整体元数据评分引入分类器 |
| 混淆模式特征       | 典型恶意混淆技法标记：obfStringArray、obfPacker、obfArrayJoin、obfCommentChar、obfBase64Tamper、obfDynamicMethod、obfBase64Exec、obfHexModule、obfHexExec、obfHexBuffer、obfJsShell | B                  | 11   | new  | 捕获隐藏载荷、动态恢复模块名、解码后执行和混淆器壳代码等稳定痕迹 |
| 包结构与健壮性特征 | 文件扩展名分布：各扩展名（.js、.json、.css、.exe、.wasm 等）在包内出现次数 | N                  | 91   | new  | 表征包是否携带异常二进制、脚本、原生组件或跨平台执行资源     |
| 包结构与健壮性特征 | 语法与解析健壮性：hasSyntaxError（例如整包或脚本无法被解析） | B                  | 1    | new  | 保留解析失败、非常规语法和潜在混淆结构造成的风险信号         |

### 3.3 分类与评估

在完成脚本语义分析与 AST 特征提取之后，MalnpmDetective 采用 TabPFN 作为最终的包级分类器。TabPFN 本质上是一种面向表格数据的小样本先验分类模型，能够在不依赖复杂后处理的情况下直接对结构化特征向量完成判别。考虑到本文最终输入由布尔特征、计数特征与风险评分共同组成，整体呈现出典型的表格数据形态，因此 TabPFN 与该任务具有较好的适配性。
在分类阶段，系统首先将每个软件包转换为统一长度的包级特征向量。该向量由三部分组成：一是来自 package.json 脚本检测器的语义风险特征；二是来自 AST 静态分析器的 API 调用、混淆模式与语法健壮性特征；三是反映包结构组成的文件扩展名分布特征。所有特征在包级别聚合后输入分类器，最终输出该包属于 benign 或 malicious 的预测标签及其对应置信度。
本文采用三种互补的评估设置。第一种是常规交叉验证设置，即在良性包与恶意包构成的标注数据集上训练并评估分类器，用于衡量系统在标准监督场景下的整体检测能力。第二种是独立对抗查询评估，即将语义保持变换生成的对抗恶意包输入已完成的检测器，观察其在未显式见过的代码形态下是否仍能维持稳定判别能力。第三种是困难样本增强交叉验证，即将初始检测器在对抗查询集上漏报的恶意样本加入训练数据，再重新进行交叉验证，用于检验对抗样本增强是否能够修复部分原有盲点。对抗样本的生成方式与数据隔离原则将在 3.4 节进一步说明。
需要强调的是，TabPFN 在本文中的作用并不是替代特征设计，而是作为多源特征融合后的最终判别器。MalnpmDetective 的性能提升并非单纯来源于某一个分类算法，而是来源于脚本语义、源码结构、混淆痕迹与包级元数据之间的联合建模。分类阶段的意义在于将这些异质但互补的信号统一映射为包级恶意性判断，从而形成完整的检测闭环。

### 3.4 对抗样本生成

为了评估并增强检测器在面对代码变种时的稳定性，本文设计了面向 JavaScript/TypeScript 的对抗样本生成模块。该模块以恶意 NPM 包为输入，对包内源码施加语义保持的源到源变换，生成在代码表面形态上发生扰动但仍保留原始恶意意图的变种包。当前实现支持六类变换：encoding、binary_array、reorder、api_obfuscation、junk_injection 与 identifier_rename。这些变换分别对应字符串编码改写、二进制数组替换、语句顺序重排、API 调用伪装、无效代码注入与标识符重命名等常见规避手法。
实现流程上，该模块首先复制原始恶意包目录，再调用基于 Node.js 与 Babel 的变换脚本逐文件处理 .js、.mjs、.cjs、.ts、.tsx 与 .jsx 等源码文件，同时跳过 node_modules、构建产物和过大文件。变换过程尽量保持原始控制逻辑、调用目标与攻击载荷不变，只改变字符串表示、标识符命名、语句排列或调用形式等表层结构。因此，生成结果并不被视为真实攻击自动生成器，而是用于模拟恶意包在混淆和规避层面可能出现的代码形态扰动。
需要说明的是，对抗样本生成模块是在脚本分析、静态特征集合与完整检测器均已确定之后引入的，因此它不参与前述特征设计过程。本文使用对抗样本有两个目的：第一，作为独立鲁棒性查询集，用于检验完整检测流水线在未显式见过的代码变换形态下是否仍能识别恶意包；第二，作为困难样本增强来源，即收集完整检测器在对抗查询集上漏报的恶意变种，将其作为 hard malicious samples 加入恶意数据集并重新进行交叉验证。
为避免数据泄漏，本文在包含对抗样本的交叉验证中采用包级隔离原则：同一原始包及其对抗变体不应同时出现在训练折与测试折中。换言之，训练集和测试集可以同时包含对抗样本，但这些对抗样本必须来自不同原始包。

## 4 实验与评估 Experiments / Evaluation

### 4.1 实验设计

#### 4.1.1 数据集

本文主要基于 MalnpmDB 开展实验。与只关注少量攻击类型或包含大量重复恶意片段的早期数据集相比，MalnpmDB 在样本规模、攻击多样性和代表性方面更适合作为统一评测基准。根据当前实验配置，本文使用的主数据集包含 3243 个良性包与 3258 个恶意包，恶意样本覆盖依赖混淆、安装脚本投毒、信息窃取、隐藏后门等多类攻击行为，良恶性比例接近 1:1。
|                              | 良性 | 恶意 |
| ---------------------------- | ---- | ---- |
| BKC                          | -    | 2124 |
| Maloss                       | -    | 562  |
| Maltracker                   | -    | 229  |
| MalnpmDB                     | 3243 | 3258 |
| MalnpmDB+Adversarial Samples | 3243 | 3479 |

### 4.2 LLM CoT 脚本检测器的有效性

```json
{
  "package_name": "boost-for-react-native-69.69.69",
  "malicious": true,
  "has_install_script": true,
  "potential_typosquatting_pac_name": true,
  "malicious_type": "Malicious Install Script, Data Exfiltration, Typosquatting",
  "risk_score": 10,
  "suspicious_fields": [
    {
      "field": "scripts.preinstall",
      "content": "curl https://45-79-227-226.ip.linodeusercontent.com:8080",
      "type": "Malicious Install Script / Data Exfiltration",
      "description": "安装时执行curl命令连接外部IP，可能窃取环境变量或下载恶意载荷",
      "severity": "high"
    },
    {
      "field": "name",
      "content": "boost-for-react-native",
      "type": "Typosquatting",
      "description": "包名模仿知名库boost-for-react-native，版本号69.69.69异常，疑似恶意混淆",
      "severity": "high"
    },
    {
      "field": "version",
      "content": "69.69.69",
      "type": "Abnormal Version",
      "description": "版本号69.69.69不符合语义化版本规范，常用于测试或恶意包标记",
      "severity": "medium"
    }
  ]
}
```

该示例用于说明 LLM package.json 脚本检测器如何把元数据语义转化为后续分类器可使用的结构化特征。需要强调的是，检测器的实际输入仅包含 package.json 文件内容，不包含样本所在路径、数据集目录名、良恶性标签或其他外部标注信息；上例展示的是分析后的 JSON 输出格式，而不是额外提供给模型的监督线索。因此，模型需要根据 package.json 内部字段本身完成判断，而不能依赖本地目录名或数据集来源推断标签。

从输出可以看出，脚本检测器并不是只给出 malicious=true 的二分类结论，而是进一步定位触发字段、风险类型和字段级证据。对于该样本，scripts.preinstall 表明软件包会在安装阶段自动执行 curl 命令并连接外部 IP 地址，这类行为可能对应远程载荷下载、环境信息收集或数据外传；name 字段显示包名与 React Native 生态中常见依赖命名方式相近，可能诱导用户误安装；version 字段中的 69.69.69 虽然形式上可以被解析为版本号，但在真实发布语境中明显异常，进一步增强了包名伪装和投毒风险。换言之，高风险判断并非由单一关键词决定，而是由安装阶段外联命令、疑似仿冒包名和异常版本号共同支撑。这样的字段级输出能够解释 risk_score=10 的来源，也能帮助区分“存在安装脚本”与“安装脚本具有恶意或高风险语义”这两种不同情况。

在 MalnpmDetective 中，这些自然语言分析结果不会直接作为最终判定，而是被压缩为固定的元数据语义特征：malicious 映射为 hasMaliciousScript，has_install_script 映射为 hasInstallScript，potential_typosquatting_pac_name 映射为 potentialTyposquattingPacName，risk_score 映射为 packageJSONRiskScore。字段级 suspicious_fields 主要用于解释和人工核查，不直接替代分类器。这样设计的目的，是让 LLM 只承担 package.json 层面的高语义密度分析任务，再由 TabPFN 将该层证据与 AST/API、混淆模式和包级结构特征进行融合。

因此，4.2 节并不把脚本检测器作为一个独立恶意包检测器来评价，而是验证其作为特征生成模块的有效性：它能否从 package.json 中提取安装触发、外部通信、名称仿冒、异常版本号和整体风险评分等稳定信号，并在后续系统级实验中体现贡献。第 4.5 节的消融实验进一步从整体模型角度检验这一点：当移除 script_analysis 特征组时，模型性能出现明显下降，说明这些元数据语义特征为完整检测器提供了不可忽略的补充信息。

### 4.3 包检测器的有效性

| Precision                 | Recall | F1-score | TP(true positive) | FN   | TN   | FP   |      |
| ------------------------- | ------ | -------- | ----------------- | ---- | ---- | ---- | ---- |
| Guarddog                  | 0.833  | 0.951    | 0.888             | 3100 | 158  | 2621 | 622  |
| AMALFI                    | 0.8    | 0.808    | 0.803             | 2632 | 626  | 2585 | 658  |
| MalPacDetector            | 0.996  | 0.935    | 0.964             | 3047 | 211  | 3231 | 12   |
| MalnpmDetective (reduced) | 0.991  | 0.975    | 0.983             | 3178 | 80   | 3213 | 30   |
| MalnpmDetective (full)    | 0.994  | 0.982    | 0.988             | 3417 | 62   | 3222 | 21   |

### 4.4 对抗样本的有效性

对抗样本有效性的评估主要回答三个问题：第一，语义保持变换是否能够构造具有挑战性的恶意变种；第二，融合多源特征后的分类器在面对这类变种时能否保持稳定检测能力；第三，将漏报对抗样本作为困难样本加入训练数据后，是否会破坏原有分类性能，或帮助模型修复部分检测盲点。为此，本文分别进行独立对抗查询评估和困难样本增强交叉验证。
在独立查询评估中，本文使用对抗样本生成模块对原始恶意包进行自动化变换，并将生成结果输入已完成的完整检测器进行预测。根据 predictions_unknown19.json 的统计结果，完整模型在 3256 个对抗查询样本中，将 3035 个样本预测为 malicious，仅有 221 个样本被预测为 benign。换言之，在编码改写、标识符重命名、无效代码注入、调用伪装与语句重排等变换后，大多数恶意变种仍能被系统识别。这说明本文的特征表示并未完全依赖固定语法形态，而是能够在一定程度上捕获攻击行为背后的稳定语义与结构信号。
进一步地，本文将上述 221 个漏报对抗样本作为 hard malicious samples 加入恶意数据集，并重新进行 10 折交叉验证。表 3 给出了增强前后的结果对比。增强前的 classification_results18.json 对应 6501 个样本，其中良性样本 3243 个、恶意样本 3258 个；增强后的 classification_results21.json 对应 6722 个样本，其中良性样本仍为 3243 个，恶意样本增加至 3479 个。
| 设置   | 样本数 | 恶意样本数 | FP   | FN   | Accuracy | Macro F1 | Malicious F1 |
| ------ | ------ | ---------- | ---- | ---- | -------- | -------- | ------------ |
| 增强前 | 6501   | 3258       | 21   | 60   | 0.98754  | 0.98754  | 0.98749      |
| 增强后 | 6722   | 3479       | 21   | 62   | 0.98765  | 0.98764  | 0.988        |

### 4.5 消融实验

为进一步分析各类特征对检测效果的贡献，本文在 6722 个样本和 142 维完整特征上进行 10 折分层交叉验证消融实验，随机种子设为 42。消融实验分为两类：第一类为正向消融，即从基础静态/API 特征出发，逐步加入脚本语义、混淆模式和包结构特征；第二类为反向消融，即以完整特征集合为基线，每次移除一个特征组，观察模型性能下降幅度。评价指标采用加权 F1、宏平均 F1 以及恶意类 F1。
表 4 给出了正向消融结果。其中，base_static_api 包含 14 维传统静态标记和 21 维 API/行为计数特征，共 35 维；script 表示 4 维 LLM package.json 脚本语义特征；obfuscation 表示 11 维混淆模式特征；package 表示文件扩展名分布与语法错误等 92 维包结构特征。
| 特征集合                     | 特征数 | Weighted F1 | Macro F1 | Malicious F1 | 相对 Base 提升 |
| ---------------------------- | ------ | ----------- | -------- | ------------ | -------------- |
| Base static/API              | 35     | 0.8982      | 0.898    | 0.9044       | 0              |
| Base + Script                | 39     | 0.9768      | 0.9768   | 0.9772       | 0.0786         |
| Base + Obfuscation           | 46     | 0.9033      | 0.903    | 0.9094       | 0.005          |
| Base + Package               | 127    | 0.9622      | 0.9622   | 0.9627       | 0.064          |
| Base + Script + Obfuscation  | 50     | 0.981       | 0.9809   | 0.9814       | 0.0827         |
| Base + Script + Package      | 131    | 0.9862      | 0.9862   | 0.9866       | 0.0879         |
| Base + Obfuscation + Package | 138    | 0.9634      | 0.9634   | 0.9639       | 0.0652         |
| Full                         | 142    | 0.988       | 0.9879   | 0.9883       | 0.0897         |

## 5 结果与讨论 Results and Discussion

综合上述实验，可以得到以下三点主要结论。
第一，多源特征融合能够显著提升恶意 NPM 包检测性能。脚本检测器提供了安装阶段与依赖元数据层面的语义信息，AST 特征提取器提供了源码中的调用结构与混淆痕迹，而文件扩展名分布与语法错误等包级特征则补充了纯语义分析之外的结构信息。这些信息覆盖了不同攻击面，具有明显互补性，因此完整模型相较低维基线能够取得更高的准确率和更低的误分类数。
第二，package.json 的独立建模是必要的。大量真实恶意包并非在主体业务逻辑中直接暴露恶意意图，而是在安装阶段通过 preinstall、postinstall 等脚本执行系统命令、下载远程载荷或触发依赖混淆。如果缺少对 package.json 的专门分析，这类攻击信号往往会在后续源码分析中被稀释。本文的脚本检测器正是为了解决这一问题，并将其输出进一步融入分类阶段。
第三，细粒度混淆特征对变种检测具有重要价值。攻击者在修改变量名、编码方式、调用形式或注入无效代码后，常规基于语法或关键字的检测方法容易失效。但本文构造的 11 维混淆模式特征能够捕获较稳定的实现痕迹，因此在对抗查询集上仍保持了较高的恶意预测比例。这说明仅仅判断“是否混淆”是不够的，面向恶意包检测的混淆建模需要更细粒度的结构表达。
与此同时，本文方法仍存在若干局限。首先，当前 LLM 模块仅分析 package.json，尚未直接对包内所有源码文件进行逐段推理，因此对于隐藏在运行阶段深层逻辑中的复杂攻击，仍主要依赖静态特征模块进行补足。其次，对抗样本生成虽尽量保持语义一致，但本质上仍是基于预定义变换模板的近似模拟，尚不能覆盖攻击者在真实环境中的全部规避策略。最后，TabPFN 在当前数据规模上表现优良，但其判别能力仍受到训练样本覆盖范围与标签质量的影响，对于极少见的新型攻击模式仍可能出现误判。
从误报与漏报的角度分析，剩余错误样本大致可归纳为两类：一类是良性包中包含编码、网络或构建逻辑等“高风险外观”但具有正常用途的实现；另一类是恶意包通过更强的上下文伪装、分阶段触发或更深层的运行时依赖削弱了静态信号。这说明后续研究仍需在高召回与低误报之间做更精细的平衡，尤其需要增强对复杂上下文的语义区分能力。

## 6 相关工作 Related Work

恶意软件包检测与传统恶意 JavaScript 代码检测、漏洞检测存在明显差异。已有 JavaScript 安全分析研究主要关注单个脚本文件中的恶意行为或漏洞模式 [8, 9, 10]，而恶意 NPM 包检测需要同时处理源码、package.json 元数据、安装脚本、依赖关系、入口文件以及包级结构信息。围绕恶意软件包检测这一目标，现有工作大体可以分为基于规则的方法、基于机器学习的方法以及基于大语言模型的方法。

### 6.1 基于规则的方法

基于规则的方法通常依赖预定义模式、黑名单、正则表达式或安全规则集合，对 JavaScript 源文件、package.json 安装脚本和敏感字符串进行匹配。这类方法实现简单、检测速度快，并且便于将已知攻击模式转化为可执行规则，因此常被用于工程化扫描和初步审计。
GuardDog [11] 是由 Datadog 开发的开源恶意软件包检测工具，可基于 Semgrep 和 YARA 规则扫描 npm、PyPI 等生态中的软件包，并对潜在恶意代码给出类型标记和位置提示。Microsoft Application Inspector [12] 和 OSS Detect Backdoor [13] 也采用规则或模式匹配方式识别高风险 API、可疑命令和潜在后门行为。这类工具的优势在于部署成本低、规则可扩展、结果较易解释，适合快速定位已知恶意模式。
然而，规则方法的表达能力受限于人工编写的模式集合。面对变量名改写、字符串编码、API 调用伪装、动态加载和多阶段载荷等变种时，固定规则容易漏报；而当规则过于宽泛时，又容易将良性包中的正常加密、压缩、构建脚本或安装脚本误判为恶意行为。因此，规则方法虽然适合高效过滤和辅助审计，但难以单独应对快速演化的恶意 NPM 包。

### 6.2 基于机器学习的方法

基于机器学习的方法通过提取静态特征、行为特征或包级元数据，并训练分类器完成恶意性判断。与纯规则匹配相比，这类方法能够学习多种特征之间的组合关系，对未知样本具有更好的泛化潜力。
Sejfia 等人提出 Amalfi [14]，用于自动检测恶意 npm 包。该系统提取单版本与多版本特征，包括基于 Tree-sitter 的 JavaScript/TypeScript AST 特征、package.json 安装脚本、文件熵、版本更新时间间隔和依赖语义版本信息，并结合决策树、朴素贝叶斯和一类支持向量机进行分类。Amalfi 还引入复现器与克隆检测器，以辅助减少误报和识别重复恶意包。该方法具有较高效率，但其特征主要来自语法和包版本信息，对深层语义、相似但非完全相同的变种包以及复杂混淆代码的刻画仍然有限。
Yu 等人提出 Maltracker [15]，利用敏感 API、程序依赖图和图嵌入跟踪恶意 npm 包。该方法基于预定义敏感 API 构建调用图，识别直接或间接调用敏感 API 的可疑函数，并为可疑函数构建程序依赖图；随后通过社区检测和 Node2Vec 图嵌入提取结构特征。Maltracker 能够较细粒度地定位可疑代码片段，但其分析过程依赖静态调用图和依赖图构建，面对 JavaScript 动态特性、混淆代码和大型包时可能产生较高分析成本。
Ladisa 等人 [16] 研究了跨语言恶意软件包检测问题，面向 NPM 和 PyPI 提取语言无关特征，并使用 Decision Tree、Random Forest 和 eXtreme Gradient Boosting 等模型进行分类。该工作强调安装钩子、代码混淆、敏感字符串、代码结构和包结构等跨生态特征，具有较好的可迁移性。不过，由于语言无关特征通常较为抽象，该类方法可能难以捕获 JavaScript/NPM 生态中特有的安装脚本、入口字段和依赖混淆语义。
Cheng 等人提出 DONAPI [17]，结合静态分析与动态分析检测恶意 npm 包。该系统通过代码依赖重构模拟安装和导入阶段的执行路径，提取入口文件并合并相关代码，同时结合恶意 shell 命令检测、混淆代码检测、静态标识符分析、动态行为提取和分层分类器进行判断。Yu 等人提出 Maldet [18]，结合混淆检测、恶意混淆识别、名称混淆检测和恶意行为分类，以多模块方式降低漏报。这类系统化方法提升了检测覆盖面，但也进一步增加了分析复杂度和工程成本。
Wang 等人提出 MalPacDetector [19]，利用大语言模型辅助识别恶意代码片段并生成特征，从而减少完全依赖人工专家定义特征的问题。该工作还构建了 MalnpmDB 基准数据集，包含多类恶意 NPM 包与良性包，为后续研究提供了更系统的评测基础。与传统机器学习方法相比，MalPacDetector 将大语言模型引入特征构建过程，提高了特征更新的灵活性；但其检测能力仍依赖生成特征与后续分类器的质量，且对 package.json 中供应链元数据风险的单独建模仍有进一步扩展空间。

### 6.3 基于大语言模型的方法

大语言模型具备较强的代码理解、自然语言解释和上下文推理能力，因此近年来被用于恶意代码识别、行为解释和安全特征生成。与传统静态分析相比，大语言模型更擅长综合代码片段、命令含义和上下文描述给出语义判断；但在包级批量检测场景中，模型调用成本、上下文长度限制和输出稳定性仍是主要约束。
Zahan 等人提出 SecurityAI [20]，将 npm 包拆分和筛选后输入大语言模型，并通过提示工程辅助判断包是否恶意。该工作展示了大语言模型在恶意代码语义分析中的潜力，但也指出了数据集偏差、重复攻击样本、输出不确定性和大规模分析成本等问题。当软件包文件数量较多或代码规模较大时，直接调用大语言模型分析全量源码会带来较高时间与经济开销。
Huang 等人提出 SpiderScan [18]，基于图的行为建模与匹配检测恶意 NPM 包。SpiderScan 包含可疑行为提取器、脚本分析器、混淆检测器、恶意性检测器和恶意性验证器等组件。其中，脚本分析器分析 package.json 文件以提取安装阶段和导入阶段入口，并利用大语言模型判断安装阶段 shell 命令是否恶意；恶意性验证器则在部分易误报场景中结合动态分析与大语言模型进行确认。该方法能够定位恶意代码位置并降低误报，但其 LLM 使用重点主要集中在安装命令与验证阶段，对包名、版本、依赖字段以及更广泛 package.json 元数据风险的利用仍有扩展空间。
此外，已有工作也尝试将行为序列抽象与预训练语言模型结合，用于跨生态恶意软件包检测。这类方法通常先通过静态分析提取语言无关行为特征，再根据执行可能性和执行顺序组织为行为序列，最后由模型判断软件包是否恶意。行为序列建模提高了跨生态检测的一致性，但语言无关抽象也可能削弱对 NPM 特定入口机制、安装脚本和依赖配置风险的表达能力。

### 6.4 与本文工作的区别

综上，现有方法在效率、语义理解和鲁棒性之间各有取舍。规则方法高效且可解释，但难以覆盖未知变种；机器学习方法能够融合多类特征，但依赖特征设计质量，且对混淆和供应链元数据语义的表达不足；大语言模型方法提升了语义理解能力，但若直接用于全量源码分析，会受到成本和稳定性的限制。
与上述工作不同，MalnpmDetective 将大语言模型限定在 package.json 层面的高价值语义分析任务中，以较低成本提取安装脚本、入口字段、包名、版本和依赖配置中的供应链风险；同时，通过 AST 特征、混淆模式特征、文件结构特征和 TabPFN 分类器完成可扩展的包级检测。本文还进一步引入面向 JavaScript/TypeScript 的语义保持对抗样本生成模块，用于评估检测器面对代码变种时的鲁棒性。该设计使 MalnpmDetective 不依赖单一规则或单一模型，而是通过多源证据融合覆盖恶意 NPM 包的不同攻击面。

## 7 结论与未来工作 Conclusion and Future Work

本文围绕恶意 NPM 包检测问题，设计并实现了 MalnpmDetective。该系统通过 LLM 驱动的 package.json 脚本分析、AST 与包级静态特征提取、对抗样本生成以及 TabPFN 分类等模块，构建了一条面向软件供应链安全场景的多阶段检测流水线。实验结果表明，融合脚本语义、混淆模式、API 行为统计与元数据风险后，系统在 MalnpmDB 及其扩展评测上取得了较好的准确率、F1 分数与对抗变种检出表现。
本文工作的意义主要体现在两个方面。一方面，MalnpmDetective 证明了 package.json 的语义分析、源码级静态分析与包级结构分析之间具有良好的互补性；另一方面，实验结果表明语义保持的对抗变换能够作为评估检测鲁棒性的有效补充，从而帮助系统更好地应对恶意样本的快速变种。
未来工作可从以下几个方向继续推进。第一，将 LLM 的分析范围从 package.json 扩展到安装脚本入口文件、可疑函数片段乃至跨文件行为链，以提升对隐蔽恶意逻辑的解释能力。第二，设计更系统的消融实验与跨数据集评测，验证不同特征在不同攻击家族上的稳定贡献。第三，扩展对抗样本生成策略，引入更复杂的数据流改写、跨文件载荷拆分与第三方依赖伪装，以更接近真实攻击者的规避方式。第四，将本文方法推广到 PyPI、RubyGems 等其他软件包生态，探索更具通用性的跨语言恶意包检测框架。

## 参考文献
[1] N. Zahan, T. Zimmermann, P. Godefroid, B. Murphy, C. Maddila, and L. Williams, “What are weak links in the npm supply chain?,” in Proc. IEEE/ACM 44th Int. Conf. Softw. Engineering: Softw. Eng. Pract. (ICSESEIP), Pittsburgh, PA, USA, May 2022, pp. 331–340.
[2] https://nx.dev/blog/s1ngularity-postmortem
[3] https://www.microsoft.com/en-us/security/blog/2026/04/01/mitigating-the-axios-npm-supply-chain-compromise/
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
