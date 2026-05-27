# MalnpmDetective: Multi-Source Evidence Fusion for Malicious NPM Package Detection

## 摘要

NPM 软件包注册库持续受到恶意包、依赖混淆和载荷隐藏等供应链攻击威胁，而现有检测方法通常难以同时利用 package.json 元数据、源码行为、混淆模式和包级结构等多源证据。本文提出 MalnpmDetective，一种面向恶意 NPM 包检测的多源证据融合框架：系统将大语言模型限定在 package.json 元数据风险分析任务中，提取安装入口、包名、版本号和依赖声明中的供应链语义信号；同时通过离线包级审计归纳可迁移恶意模式，并将其固化为确定性的 AST/API 行为计数、恶意混淆模式和包级结构特征。最终，MalnpmDetective 将上述证据统一表示为 142 维特征向量，并使用监督式分类器完成包级恶意性判别。实验结果表明，在清洗后的 MalnpmDB 数据集内部评估设置（dataset-internal setting）下，MalnpmDetective 在完整特征设置下取得约 0.986--0.989 的 F1-score，且 Random Forest、TabPFN 和 XGBoost 表现接近，说明性能提升主要来自多源包级特征表示而非单一分类器选择。外部查询和对抗查询评估进一步显示，完整模型在 229 个 MalTracker 恶意包中检出 220 个，在 TopDownload-Benign 上的 FPR 为 1.8%，并在 3258 个语义保持对抗恶意变体中检出 3037 个；外部消融表明 package.json 语义特征并非外部预测结果的唯一来源。结果说明，面向 NPM 包级攻击面的多源静态证据融合能够提升恶意包检测效果；同时，面向真实持续部署、时间切分和良性混淆构建产物的评估仍需进一步扩展。

**关键词：** 恶意 NPM 包检测；软件供应链安全；大语言模型；包级特征；特征融合

## 1 引言 Introduction

随着开源软件生态的快速发展，软件包注册库已经成为现代软件供应链的重要基础设施。Node Package Manager（NPM）作为 JavaScript/Node.js 生态中最主要的软件包管理平台，承担着 JavaScript 包的发布、分发、安装和依赖解析任务。NPM 包中不仅包含源代码，也包含 package.json 等描述依赖关系、入口文件和安装脚本的元数据。由于 JavaScript 被广泛应用于 Web、移动端与服务端开发，NPM 托管的软件包数量已超过 200 万[1,2]，其庞大的生态规模使其成为攻击者传播恶意代码、实施依赖混淆和污染软件供应链的重要目标[3,4,5]。
近年来，NPM 供应链攻击的频率与复杂性显著上升，真实事件充分表明恶意包能够对开发者、企业系统及终端用户造成严重、多层次影响。例如，2025 年 8 月的 Nx “s1ngularity”攻击中，攻击者利用 CI/CD 配置缺陷窃取发布令牌，并向 Nx 相关 npm 包注入凭证窃取载荷，导致大量开发者密钥和私有仓库暴露[6]。2026 年 3 月的 Axios 妥协则进一步证明了高流行基础库的脆弱性：维护者账号被劫持后，攻击者发布恶意版本并引入隐藏依赖，在安装阶段部署跨平台远程访问木马，可能造成持久化后门和数据泄露[7]。这些案例共同说明，NPM 恶意包不仅影响单个开发者，还可通过依赖链快速波及企业生产系统和最终用户，凸显了加强供应链安全治理的紧迫性。
现有针对恶意 NPM 包的检测研究大致可以分为三类：基于规则的方法、基于机器学习的方法，以及基于大语言模型的方法。基于规则的方法通常依赖 Semgrep、YARA 或正则表达式匹配可疑 API、命令字符串和已知恶意模式[8]，具有实现简单、速度较快的优点，但会对规则外的恶意行为产生漏报，并且通常有较高误报率。基于机器学习的方法通过提取特征、代码片段、控制流、数据流、行为图或行为序列来建模恶意行为[9,10,11,12,13,14,15]，并使用分类器或聚类方法识别恶意包，其效果高度依赖特征质量；当攻击者采用混淆、动态加载和跨文件触发等技术时，这些建模方案往往会出现性能下降。近年来，也有工作尝试利用大语言模型和提示工程方法检测恶意性[16,17,18]，但由于 NPM 包没有严格大小限制，直接对完整包或大量源码片段调用大语言模型会带来较高时间与算力成本，难以满足大规模批量检测需求。
概括而言，现有恶意 NPM 包检测工具面临以下局限性。

1. 现有工具对 package.json 的利用仍以脚本入口或少量元数据字段为主，缺少对多字段供应链语义的显式建模。已有方法能够分析安装脚本、入口文件、敏感 API 或恶意源码片段 [10,13,14,15]，但较少把包名、版本号、依赖声明、描述信息、入口配置和脚本字段之间的组合关系整合为可复用、可消融检验的包级语义特征。因此，对于依赖混淆、仿冒命名、异常版本号、自引用依赖和静默安装脚本共同构成风险的样本，单独依赖源码行为或脚本入口会遗漏部分供应链层面的全局证据。
2. 现有静态特征对源码行为强度和包结构组成之间的互补关系刻画不足。已有工作广泛使用敏感 API、库函数导入、可疑字符串、URL 正则匹配、行为图或行为序列等特征 [10,13,14,15]，能够覆盖网络通信、文件读写、动态执行和子进程调用等高风险能力；但这些信号往往以布尔规则或单一行为视角出现，缺少对 API 调用强度、API 计数分布以及包文件后缀组成的统一包级建模。对于同时存在少量高风险调用、异常二进制/脚本资源和解析失败信号的恶意包，单一 API 列表或单一结构视角难以充分表达其攻击面。
3. 对代码混淆、代码变换等对抗手段的鲁棒性仍然不足。恶意 NPM 包常通过字符串编码、标识符重命名、动态属性访问、无效代码注入和多层包装等方式改变代码表面形态，以规避基于规则或静态学习的检测器。现有研究表明，混淆会显著影响静态机器学习 JavaScript 恶意检测器的效果；与此同时，传统混淆检测器通常只能判断代码是否存在混淆，而难以区分良性构建/压缩/保护性混淆与真正服务于恶意行为隐藏的混淆[19]。因此，仅检测“是否混淆”并不足以支撑恶意包判定，检测器还需要更细粒度地刻画混淆模式，并系统评估自身面对语义保持代码变换时的稳定性。

为解决上述局限性，本文提出 MalnpmDetective，一种面向恶意 NPM 包检测的分层证据融合框架。MalnpmDetective 将语义分析、静态特征建模与鲁棒性评估分别放置在不同层级：首先，系统将 LLM 限定在 package.json 中高语义密度的供应链元数据上，进行结构化风险分析，提取安装脚本、入口配置、依赖声明、包名和描述信息中的全局恶意性证据；其次，在离线特征设计阶段，本文参考 MalPacDetector 的特征发现思路，对覆盖不同恶意类型和可疑入口线索的 NPM 包进行包级审计，形成恶意行为报告与跨样本模式归纳，并经人工筛选后固化为可自动执行的 AST/API 行为计数、混淆模式与包级结构特征提取器；最后，检测阶段运行 package.json 元数据风险分析器和确定性静态特征提取器，并通过监督式分类器融合多源特征完成包级恶意性判别。同时，本文利用语义保持的 JavaScript/TypeScript 对抗样本生成机制评估模型在代码变换场景下的鲁棒性。
本文采用与已有 LLM 驱动检测工作不同的任务分工 [14,15,16]。MalnpmDetective 将 LLM 限定在 package.json 这一高语义密度、低上下文成本的元数据层，用于生成可复用的结构化供应链风险特征；源码侧和包结构侧则使用 MalPacDetector 基础静态特征、API 行为计数和包级结构特征进行补足，并在鲁棒性分析中进一步引入细粒度混淆模式。这样的设计使本文的核心问题从“LLM 能否发现恶意代码片段”转向“package.json 语义、源码行为、包结构和代码变换鲁棒性能否在统一特征向量表示中形成互补证据”。
本文的主要贡献如下。

1. 我们提出 MalnpmDetective，一种面向恶意 NPM 包检测的多阶段证据融合框架。该框架将 LLM 的使用边界限定在 package.json 多字段元数据语义分析上，并将元数据风险、JavaScript 源码静态行为、混淆模式和包级结构统一转化为确定性的包级特征表示。与已有侧重源码片段 LLM 特征生成或行为图匹配的方法不同 [14,15]，本文将 package.json 多字段组合风险作为独立语义特征层，并与确定性源码和包结构特征融合，从而补足现有方法对供应链元数据证据利用不足的问题。
2. 我们设计一种面向 JavaScript/TypeScript 代码变换的鲁棒性评估机制。该机制通过语义保持的代码变换和代码混淆技术构造对抗软件包数据集，用于评估检测器面对代码形态扰动时的稳定性；同时将漏报对抗样本作为困难样本增强来源，用于检验加入困难变体后是否维持整体检测性能，并为后续增强提供样本来源。
3. 我们基于清洗后的 MalnpmDB、外部良性与恶意查询集及语义保持对抗变换样本评估 MalnpmDetective 和现有开源可用检测器的有效性。实验结果表明，MalnpmDetective 在清洗后的 MalnpmDB 数据集内部评估设置下优于本文可运行复现的基线；进一步的分类器对照显示，Random Forest、TabPFN 和 XGBoost 在相同特征向量上的 F1 分数均接近 0.99，表明性能提升主要来自 MalPacDetector 基础静态特征、package.json 语义、API 行为计数、混淆模式和包级结构特征的互补表示，而非某一个特定分类器。外部查询集实验进一步从非 MalnpmDB 恶意样本召回、TopDownload-Benign 误报率和 package.json 语义特征外部消融三个角度补充了外部有效性观察。

## 2 背景与动机 Background and Motivation

本节介绍恶意 NPM 包的结构特点、供应链元数据风险、静态特征构建挑战以及代码变换带来的鲁棒性问题。

### 2.1 NPM 包级结构与特征来源

一个 NPM 包通常由 package.json、JavaScript/TypeScript 源文件、说明文件、依赖声明和其他资源文件组成。与单个 JavaScript 文件不同，NPM 包的安全风险并不只存在于某一段源码中，而是分布在元数据、源码行为和包级结构之间[10,13,14,15]。package.json 描述包名、版本、依赖、入口文件和安装脚本，是连接供应链元数据与运行行为的关键文件；JavaScript/TypeScript 源文件承载具体 API 调用、模块导入、动态执行和潜在混淆逻辑；整个包目录的文件后缀分布、二进制/脚本资源和语法解析状态则反映包级结构特征。

图 1 典型 NPM 包结构与包级特征来源

![npm_package_structure_features](../figure/npm_package_structure_features.drawio.png)


如图 1 所示，NPM 包天然提供了多层次检测信号。package.json 中的 scripts、main、bin、exports、name、version 和 dependencies 等字段可用于刻画安装入口、导入入口和供应链伪装风险；JS/TS 源码文件中的函数调用、库导入和字符串形态可用于提取 API 行为特征和混淆模式特征；包目录中的文件扩展名、可执行资源、Shell/PowerShell 脚本和解析失败情况则可进一步补充包级结构证据。因此，恶意 NPM 包检测需要从完整软件包出发，而不是只分析单个源码文件或单个安装脚本。基于这一结构特点，2.2 节进一步讨论 package.json 元数据组合关系，2.3 节讨论源码 API 行为与包级结构特征，2.4 节讨论源码混淆特征和代码变换评估。

### 2.2 Motivation 1: 恶意 NPM 包的供应链风险往往由 package.json 中多个元数据字段共同体现。

NPM 包不同于单个 JavaScript 文件，其传播、安装和导入都依赖包级配置。Typosquatting 需要借助相似包名诱导误安装，Dependency Confusion 常通过异常版本号或公开注册表中的同名包影响依赖解析，安装阶段攻击则通常由 scripts 字段触发[20,21,22]。因此，package.json 不是附属说明文件，而是 NPM 攻击面的组成部分。

图 2 展示了恶意包 xdefi-distribution-rewards 的 package.json 片段。该包声明了异常版本号 99.9.9，并在 preinstall、postinstall 和 start 中都执行同一个入口文件 index.js。与此同时，它的包名带有 XDEFI 相关语义，依赖字段中还同时出现 request 与 requests 这类容易造成混淆的依赖名称。换言之，该样本的风险并不来自单一字段，而是由包名、版本号、安装脚本和依赖声明之间的组合关系共同构成。

图 2 xdefi-distribution-rewards 的 package.json 元数据风险

![fig2_package_json_metadata_risk](../figure/code_figures/fig2_package_json_metadata_risk.drawio.png)

已有工作已经说明，分析安装脚本和入口字段有助于定位 NPM 包的安装阶段和导入阶段攻击入口 [13,14,22]。例如，SpiderScan 提取 package.json 中的安装脚本和入口文件，并利用大语言模型判断安装阶段 shell 命令是否恶意 [14]。然而，如果检测过程主要围绕 scripts、main、bin 或 exports 等触发入口展开，就容易把 package.json 简化为“入口发现文件”，而较少建模包名仿冒、异常版本、可疑依赖和描述信息之间的供应链语义。基于这一动机，本文在 3.1 节进一步讨论如何对完整 package.json 进行多字段元数据风险分析，使包级配置中的组合关系能够进入后续检测过程。

### 2.3 Motivation 2: 恶意行为常由多个普通 API 调用组合完成，单个敏感 API 标记难以完整表达攻击链。

现有检测器通常利用敏感 API、库函数导入、可疑字符串、URL 正则匹配、AST 结构、程序依赖图、行为图或行为序列刻画恶意行为 [10,11,12,13,14,15]。这些方法已经能够覆盖命令执行、文件读写、网络通信、动态代码执行和编码解码等高风险行为；但真实 NPM 包中的恶意逻辑往往分布在多个文件、多个 API 类型和包级结构之间，需要在包级别观察行为组合。

图 3 给出了 xdefi-distribution-rewards 入口文件中的核心代码。该代码首先导入 os、fs 和 requests，然后读取主机名、平台、用户信息和当前工作目录；随后将这些信息序列化并编码为 Base64，通过 HTTP 请求发送到外部域名；最后写入本地文件作为执行痕迹。这个过程没有显式调用 child_process，也没有直接执行 shell 命令，但仍然形成了“收集环境信息、编码数据、外连发送、写入文件”的完整行为链。

图 3 xdefi-distribution-rewards 的源码行为片段

![fig3_source_behavior_features](../figure/code_figures/fig3_source_behavior_features.drawio.png)

这类样本说明，传统静态检测中的“敏感 API 是否出现”并不总是足够。基于规则的工具更容易捕获显式的 child_process、eval、硬编码 IP、危险 shell 命令或已知恶意字符串；而图 3 中的恶意意图来自 os、fs、Buffer 和 HTTP 请求之间的组合关系，单个调用本身未必构成高置信规则。学习型方法如果主要使用粗粒度布尔标记或少量源码片段表示，也难以区分“偶然使用一次编码函数”与“收集环境信息后编码并发送到外部地址”之间的行为差异。由此，恶意包检测不仅需要识别 API 类型，还需要在包级别组织调用强度、URL 形态、文件组成和解析状态等互补证据。基于这一动机，3.2 节进一步给出包级静态行为与结构特征提取器的设计。

### 2.4 Motivation 3: 恶意包可以通过混淆和代码变换隐藏语义，使依赖固定字符串或固定调用形式的检测方法失效。

攻击者可以将远程域名拆分为字符串数组，将关键属性改写为动态访问，将敏感字符串编码为 Base64 或十六进制形式，或者通过标识符重命名、无效代码注入和多层包装改变源码表面形态 [13,14,19,23]。这些技术既会留下可被静态分析捕获的混淆痕迹，也会削弱浅层规则和词法模式的稳定性。

图 4 展示了 ca-bucky-client 中的一段混淆逻辑。与 2.2 中的样本不同，该包的 package.json 配置较为普通，没有明显的安装生命周期脚本、仿冒命名或异常依赖线索；但其源码通过函数注释提取词语，再使用字符串切片、数组拼接和反转操作恢复隐藏字符串，并对 Base64 编码结果插入额外字符。该片段只是完整恶意逻辑的一部分，却已经体现出攻击者如何把关键语义拆散到注释、数组索引和字符串操作之中。

图 4 ca-bucky-client 的混淆逻辑片段

![fig4_obfuscation_patterns](../figure/code_figures/fig4_obfuscation_patterns.drawio.png)

这类写法会削弱多种传统检测信号。对于 GuardDog 或 Semgrep/YARA 风格的规则，如果规则依赖稳定的字符串、固定属性名、显式 URL 或直接的方法调用，注释取词、字符串切片和数组拼接会让真实语义在源码表面被拆散。对于学习型静态检测器，如果输入主要来自词法 token、敏感 API 是否出现或短代码片段表示，动态恢复的方法名和被扰动的编码字符串也可能降低特征稳定性。与此同时，混淆本身并不等价于恶意：良性包也可能因为压缩、打包、性能优化或商业保护而包含混淆代码。因此，检测器既需要区分不同混淆模式，也需要评估模型在语义保持代码变换下的稳定性。

已有面向 PyPI 恶意包鲁棒检测的工作说明，对抗样本生成可以用于评估检测器在代码形态扰动下的稳定性 [23]。但 Python/PyPI 与 JavaScript/NPM 在语法结构、包元数据、安装机制和常见攻击载荷上均存在差异，相关变换不能直接迁移到 NPM 场景。基于这一动机，3.2 节进一步给出混淆模式的静态提取设计，3.4 节设计适配 JavaScript/TypeScript 语法的语义保持代码变换，用于生成对抗查询集，并将检测器在对抗查询集中漏报的恶意变体作为困难样本用于后续增强实验。

## 3 MalnpmDetective

为克服现有工具的局限性，本文提出恶意 NPM 包检测器 MalnpmDetective。该系统并非单一分类模型，而是一条由五类功能组件组成的检测流水线：LLM package.json 元数据风险分析器、AST/API 行为特征提取器、混淆模式提取器、包级结构提取器，以及特征向量分类与对抗样本评估模块。整体设计的目标是在保证可解释性的同时兼顾工程可落地性与批量检测效率。
系统工作流程如下。首先，元数据风险分析器对 package.json 中的安装脚本、入口字段、依赖项与元数据字段进行风险分析，提取安装阶段、导入阶段和供应链伪装相关的语义信号。随后，特征提取器对包内 JavaScript 源码和包级结构进行静态分析，提取 API 调用、混淆模式、文件扩展名分布等结构化特征。之后，系统将 package.json 语义特征与源码层静态特征进行融合，并统一输入监督式分类器完成包级恶意性判断。最后，为了提高模型对代码变种与规避手法的鲁棒性，本文构建了语义保持的对抗样本生成模块，对恶意样本进行自动化变换，并用于鲁棒性评估和数据集增强。
图 5 MalnpmDetective 整体方法框架

![malnpmdetective_final](../figure/malnpmdetective_final.drawio.png)

### 3.1 基于 LLM 的 package.json 元数据风险分析器

package.json 是 NPM 包连接供应链元数据与运行时行为的核心文件。恶意包为了在安装阶段或导入阶段触发载荷，往往需要在 scripts、main、bin、exports 或依赖字段中暴露入口线索；而 typosquatting、dependency confusion、自引用依赖和异常版本号等供应链伪装行为，也通常首先体现在包名、版本、描述和依赖声明等元数据字段中。因此，仅把 package.json 视为安装脚本定位文件是不够的，还需要分析多个字段之间的组合风险。

基于这一观察，MalnpmDetective 将 LLM 限定在 package.json 元数据风险分析任务中。该模块以完整 package.json 为输入，判断安装脚本是否可能触发可疑执行，入口字段是否指向可疑载荷，包名和描述是否存在 typosquatting 倾向，版本号与依赖声明是否体现 dependency confusion、自引用依赖或异常依赖组合，并将这些判断压缩为后续分类器可使用的结构化特征。与直接要求 LLM 输出恶意/良性标签不同，本文仅保留 hasInstallScript、hasSuspiciousPackageJson、potentialTyposquattingPacName 和 packageJSONRiskScore 四个字段，使 LLM 输出成为特征向量中的一组元数据语义信号，而不是最终判定结果。

本节随后介绍这四个 package.json 语义特征的选择依据，并说明 zero-shot structured risk-analysis prompt 如何将开放式元数据分析约束为可批量复用的 JSON 输出。

#### 3.1.1 package.json 语义特征选择

元数据风险分析器最终输出四个 package.json 语义特征：hasInstallScript、hasSuspiciousPackageJson、potentialTyposquattingPacName 和 packageJSONRiskScore。本文选择这四个字段的依据不是让 LLM 直接替代最终分类器，而是将 package.json 中最稳定、最容易批量复用的供应链风险线索压缩为固定维度的包级特征。其中，hasInstallScript 和 potentialTyposquattingPacName 分别刻画具体入口条件与命名伪装风险；packageJSONRiskScore 和 hasSuspiciousPackageJson 则共同刻画整体元数据风险，前者保留风险强度，后者提供二值可疑边界。

hasInstallScript 记录 package.json 是否包含 install、preinstall 或 postinstall 等安装生命周期脚本。该字段沿用 MalPacDetector 等已有工作对安装阶段触发点的关注 [15]，用于表示包是否具备安装即执行的入口条件。它本身不判定恶意，但为后续模型提供重要的触发面证据。

potentialTyposquattingPacName 是本文新增的 package.json 命名风险特征。Typosquatting 和 Dependency Confusion 往往需要结合包名、版本号、描述和依赖声明共同判断[20,21]；LLM 的外部知识和语言相似性理解能力可以帮助识别当前包名是否与知名库、高频依赖或私有依赖命名模式高度相似，从而补充纯字符串规则难以稳定覆盖的供应链伪装线索。

packageJSONRiskScore 是本文新增的整体元数据风险强度特征。实现中，分析器按照 package_json_detector.py 中的提示规则，依据 package.json 中的脚本、入口、依赖、包名、版本、描述、binary、gypfile 和 config 等字段给出 0--10 的整数评分：低分对应正常配置或弱风险信号，中高分对应需要关注的可疑组合，高分对应高度可疑的安装执行、下载载荷、数据外传、命令执行、依赖混淆或仿冒命名等组合风险。与布尔字段不同，该特征保留了元数据风险的强弱差异，使分类器能够区分弱可疑配置和高置信风险组合。

hasSuspiciousPackageJson 表示分析器对完整 package.json 的二值综合可疑性判断。该字段不直接使用“恶意脚本”命名，是因为其依据并不限于 scripts 字段，而是综合安装脚本、入口字段、依赖声明、命名伪装、异常版本和描述信息等多类元数据证据。与 packageJSONRiskScore 的强度表示不同，hasSuspiciousPackageJson 提供一个更稳定的高层布尔信号，用于表示 package.json 是否已经达到整体可疑的判断边界。最终恶意/良性判定仍由后续监督式分类器在多源特征融合后完成。具体输出示例和分布统计放在第 4.3 节结合实验结果讨论，第三章不再展示单个样本示例。

#### 3.1.2 Zero-shot structured prompt for package.json risk analysis

本文采用 zero-shot structured risk-analysis prompt 指引 LLM（deepseek-v4-flash）对 package.json 进行安全语义分析。已有提示工程研究表明，任务说明、上下文约束、输出格式和字段级检查项能够引导大语言模型在复杂任务中关注关键信息，并将自由文本输入转化为结构化输出 [17,18]。结合批量检测场景，本文不向模型提供良性或恶意样本示例，而是直接输入完整 package.json，并显式给出待关注字段、可疑行为类型、风险评分标准和 JSON 输出 schema。检测流水线仅保留结构化 JSON 字段，不保存或依赖自由形式的自然语言推理链。

为避免跨样本上下文对判定结果造成影响，元数据分析器以单包 package.json 为最小调用单位。每次调用均重新构造 prompt，并仅输入当前软件包的 package.json 内容；不同包之间不共享对话历史、样本标签、数据集来源或前序分析结果。因此，分析器无法在同一会话中根据已分析样本记忆某一攻击家族或数据集模式，并将其直接迁移到后续样本判断中。该设计使 package.json 语义特征更接近逐包独立的静态元数据分析结果。

为便于说明，图示化的核心提示词可简化表示如下。实际实现中的提示词包含更完整的字段说明和输出约束，但其核心接口与该示例一致。受篇幅限制，正文仅展示 prompt 的核心结构；完整 prompt、JSON 解析逻辑和重试机制随源代码一并提供。

图 6 package.json 元数据风险分析的核心提示词结构

![fig6_package_json_prompt](../figure/code_figures/fig6_package_json_prompt.drawio.png)

该提示词的关键在于把 package.json 元数据风险判断约束为结构化特征生成任务：模型需要识别安装阶段触发点，综合入口字段、依赖字段和包元数据判断风险是否被放大，最后将字段级证据压缩为统一 JSON 输出。这样既利用了 LLM 对包名、依赖、版本号等组合语义的理解能力，也保证其结果能够被稳定映射到 hasInstallScript、hasSuspiciousPackageJson、potentialTyposquattingPacName 和 packageJSONRiskScore 等下游特征。论文中使用归一化后的特征名展示输出；实现中的原始 JSON 字段在写入特征表时会被转换为上述四个字段。

### 3.2 包级静态特征提取

3.1 节从 package.json 中提取安装入口、依赖声明、包名和版本号等供应链语义风险，但恶意 NPM 包的攻击证据并不局限于元数据。许多样本的恶意性还体现在源码中的 API 组合、混淆载荷、跨文件触发关系，以及包目录中的非 JavaScript 资源和语法异常。因此，本文在 package.json 语义特征之外，进一步构建包级静态特征，用于刻画源码行为能力、恶意混淆模式和包级结构信号。

本文的特征设计继承了 MalPacDetector 中利用 LLM 辅助发现恶意行为特征、再将其固化为静态特征的基本思想，但将分析粒度从源码片段扩展到完整 NPM 包。具体而言，MalnpmDetective 保留 MalPacDetector 的基础静态特征作为 common-risk signals，并通过 coding agent 辅助的离线包级审计，进一步发现基础特征难以覆盖的跨文件行为组合、隐藏载荷恢复、动态执行形态和非 JavaScript 资源信号。Coding agent 仅用于离线特征发现阶段，不在检测阶段直接输出恶意性判断；最终进入分类器的是由 TypeScript/Node.js 提取器确定性生成的布尔值和数值统计特征。

基于上述设计，本文形成三类扩展特征：静态行为特征、恶意混淆模式特征和包级结构特征。它们与 3.1 节的 package.json 语义特征共同构成统一的包级特征向量，用于后续分类器学习多源证据之间的组合关系。

#### 3.2.1 面向包级审计的离线特征发现

本文的离线特征发现流程如图 7 所示，可概括为五个步骤：Package-Level Sample Collection、Agent-Assisted Package Audit、Cross-Sample Pattern Generalization、Manual Feature Selection 和 Deterministic Feature Schema。该流程的目标是对 NPM 包中的源码、package.json、依赖声明、入口路径和资源文件进行包级审计，先形成可解释的恶意行为报告和候选特征线索，再将跨样本反复出现的线索转化为可定位、可复现、可批量提取的静态特征。Coding agent 在该流程中只参与离线特征发现，不在检测阶段直接输出恶意性判断。

图 7 面向包级审计的离线特征发现流程

![coding_agent_assist](../figure/coding_agent_assist.drawio.png)

步骤 a，研究者首先进行包级样本收集。本文参考 MalPacDetector 的特征发现思路，将恶意包作为完整包目录进行离线审计，而不是只针对最终实验中的误报或漏报样本进行特征补丁式分析。具体而言，待审计样本根据已有恶意类型、可疑关键词和包级入口线索进行筛选，并覆盖安装脚本、依赖混淆、typosquatting、源码混淆、远程载荷、凭证窃取和非 JavaScript 资源等不同风险维度。每个样本均以完整包目录为分析对象，从而保留 package.json、入口文件、源码目录、依赖声明和包内资源文件之间的上下文关系。

步骤 b，coding agent 被用于工具增强的包级审计，而不是直接承担最终分类器角色。它结合文件检索、代码搜索和局部语义解释，在包内追踪 package.json 入口、源码调用、依赖关系和潜在载荷之间的联系，并输出面向研究者阅读的恶意行为报告。例如，对于安装脚本触发 `index.js`、收集主机与用户信息、经 JSON/Base64 编码后发送到外部端点的样本，agent 报告会标出入口、数据源、编码转换、外连端点和本地副作用等证据。对于经过 Base64、十六进制字符串、动态属性访问或字符串数组隐藏的片段，agent 辅助研究者恢复部分语义，并将脚本字段、源码调用、混淆痕迹和包级结构等证据整理为候选行为模式。

步骤 c，研究者对候选证据进行跨样本模式归纳。该阶段将单个样本中的代码片段和恶意行为描述对齐为“代码位置--行为语义”的映射，例如安装期触发、主机指纹收集、编码数据封装、外部端点通信和本地文件写入等。跨样本归纳重点保留三类可补充信号：其一，围绕隐藏载荷恢复、动态执行和模块名恢复形成的恶意混淆模式；其二，能够反映行为强度和组合关系的 API 调用计数；其三，能够补充非 JavaScript 载荷的文件后缀与语法健壮性信号。该阶段关注跨样本可迁移的共性，而不是为单个样本生成个案解释。

步骤 d，本文对候选模式进行人工特征筛选。该步骤并不把 agent 报告中的自然语言条目直接作为模型输入，而是将其转化为候选特征线索，例如安装脚本触发、元数据风险线索、OS/环境 API 使用、用户信息访问、当前工作目录访问、JSON 序列化、Buffer-based Base64 编码、外部端点字符串、编码外传数据流和文件写入副作用等。候选线索只有同时满足三个条件才会被保留：第一，能够从源码、package.json 或包目录结构中直接定位；第二，能够在多个样本或攻击家族中复现；第三，能够转化为确定性的布尔或数值统计特征。仅在个别样本中出现、难以自动化提取，或容易导致良性代码误报的候选规则会被丢弃。

步骤 e，在完成候选特征筛选后，本文将保留的线索固化为确定性特征 schema。该 schema 在第四章所有实验运行之前即已冻结；RQ1--RQ4 实验期间，本文未根据任一交叉验证折、grouped split、外部查询集或对抗查询集的误报/漏报结果新增、删除或调整特征，也未修改特征提取代码。最终进入分类器的是由同一套 TypeScript/Node.js 提取器生成的包级特征向量，而不是 agent 的个案解释或自然语言判断。第四章 RQ1--RQ4 中的基线对比、分类器对照、消融实验、grouped split、外部良性与恶意查询集预测和对抗样本评估均基于该冻结特征集合重新提取特征并完成评估。

#### 3.2.2 自动化特征提取与输出表示

为了将 3.2.1 节离线流程筛选出的候选特征线索应用到大规模 NPM 包检测中，MalnpmDetective 构建了基于 Node.js/TypeScript 的自动化静态特征提取器。该提取器以完整包目录为输入，读取 package.json 中的安装脚本和 JavaScript 入口线索，并在排除 node_modules 的条件下遍历包内文件。对于 JavaScript 源码，系统通过 AST 解析与正则匹配提取函数调用、模块导入、字符串字面量、成员访问、动态执行和编码解码等源码侧证据；对于整个包目录，系统进一步统计文件组成，以保留非 JavaScript 载荷和异常资源文件带来的结构信号。上述过程不执行包代码，所有输出均被聚合为包级布尔值或数值特征。

自动化提取器的设计遵循两个原则。第一，候选特征线索必须被转化为可批量、确定性提取的程序化定义，避免将 agent 的恶意行为报告或开放式解释直接作为分类输入。第二，特征表示应保持包级视角，使 package.json 触发入口、源码行为能力、混淆形态和包结构异常能够在同一特征向量中共同参与判别。

表 1 展示了 MalnpmDetective 包级特征向量的五个特征组。本文按证据来源组织特征，并将每组映射到后文消融实验中的固定口径。其中，命令执行、文件读写、网络通信、动态执行和编码解码等底层风险能力已被已有工作广泛用作敏感行为信号；本文进一步将这些信号细化为包级计数，并与 package.json 语义、恶意混淆模式和包结构统计统一到固定长度的特征向量中。

表 1 MalnpmDetective 包级特征组

| 特征组              | 特征类型                          | 维度 | 来源/定位                                                                                                | 消融口径             | 主要作用                                                                                                  |
| ------------------- | --------------------------------- | ---- | -------------------------------------------------------------------------------------------------------- | -------------------- | --------------------------------------------------------------------------------------------------------- |
| legacy_static_flags | MalPacDetector 基础静态特征       | 14   | adapted from MalPacDetector baseline features [15]                                                       | base                 | 统计库函数导入、可疑字符串和 URL 正则匹配等基础静态信号，快速标记网络、文件、代码转换和子进程等高风险能力 |
| api_behavior_counts | 高风险 API 与字符串形态的包级计数 | 21   | added from package-level audit and sensitive-API literature [10,13,14,15]                              | +api_behavior_counts | 刻画高风险行为的强度、密度和组合方式，补充布尔特征无法表达的频次信息                                      |
| script_analysis     | package.json 多字段语义风险       | 4    | new package.json semantic feature group                                                                  | +script_analysis     | 将安装触发点、包名/版本/依赖组合风险和整体元数据评分引入分类器                                            |
| obfuscation         | 典型恶意混淆模式标记              | 11   | added from package-level audit, adapted from obfuscation concepts [13,14,23]                            | +obfuscation         | 捕获隐藏载荷、动态恢复模块名、解码后执行和混淆器壳代码等稳定痕迹                                          |
| package_structure   | 文件扩展名分布与语法健壮性        | 92   | adopted/adapted package-level aggregation inspired by package-structure features [10,12,23]              | +package_structure   | 表征包是否携带异常二进制、脚本、原生组件或跨平台执行资源，并保留解析失败信号                              |

围绕上述特征组，本文进一步说明其中的主要特征类型。首先，静态行为特征由 MalPacDetector 基础静态标志和细粒度 API 行为计数组成。基础静态标志覆盖 IP、域名、Base64 字符串、Buffer、eval、process、文件系统、网络通信、环境变量、敏感字符串、加密编码和操作系统访问等常见风险信号。包级审计显示，部分恶意样本并不依赖显式安装命令或单个高置信敏感 API，而是通过多个普通 API 的组合完成环境收集、编码、外连、文件写入或动态加载。因此，本文进一步统计 child_process、fs、网络通信、Buffer/Base64、crypto、eval-like 调用、动态 import、非字面量 require，以及 URL/IP 形态字符串等 21 类 API 计数，用于刻画高风险行为的频次、强度和组合关系。

其次，package.json 语义特征来自 3.1 节的元数据风险分析器，包括 hasInstallScript、hasSuspiciousPackageJson、packageJSONRiskScore 和 potentialTyposquattingPacName。该组特征不替代最终分类器，而是将安装触发点、入口字段、依赖声明、命名伪装和版本异常等多字段供应链风险压缩为固定维度的结构化信号，并与源码侧静态特征共同参与分类。实现中，元数据分析器输出的原始字段 `malicious` 写入特征表时对应 `hasMaliciousScript`；论文统一表述为 hasSuspiciousPackageJson，以避免被误解为仅针对 scripts 字段的恶意脚本判断。

第三，恶意混淆模式特征关注包级审计中反复出现、且更接近隐藏载荷恢复或动态执行链条的模式。通用混淆检测器容易同时命中良性压缩、打包或商业保护代码，因此本文不以“是否混淆”作为唯一判断依据，而是识别字符串数组混淆、Packer 类外壳、数组拼接、注释字符提取、Base64 结果篡改、动态方法调用、Base64 解码后执行、十六进制模块名恢复、十六进制混淆执行、Hex 字符串经 Buffer 解码，以及 javascript-obfuscator 风格壳代码等 11 类特征。这些特征不要求完整反混淆源码，而是捕获隐藏载荷、动态恢复模块名、解码后执行和混淆器壳代码等稳定外观。

最后，包级结构特征用于补充源码 AST 分析难以覆盖的资源文件与结构异常。Coding agent 辅助审计显示，部分恶意载荷并不位于普通 JavaScript 文件，而是隐藏在 `.sh`、`.py`、二进制文件、原生组件、WebAssembly 或其他资源文件中。因此，本文参考鲁棒 PyPI 恶意包检测工作中的文件后缀统计思想 [23]，引入 91 维文件扩展名计数描述包内文件组成。对于无法被 Babel 正常解析的源码，系统记录 hasSyntaxError；解析失败可能来自语法不兼容、混淆器输出或刻意破坏的源码片段，因此也可作为包级健壮性异常信号。

表 2 进一步展开本文新增或扩展的特征类别。child_process、fs、网络通信、eval、Buffer 或 Base64 等风险能力已经在 AMALFI、DONAPI、SpiderScan、MalPacDetector 等工作中以敏感 API、行为序列、行为图或 LLM 生成特征的形式出现 [10,13,14,15]；文件后缀统计也已有包级结构特征思想可参考 [10,12,23]。本文在此基础上形成三方面增量：第一，将已有高风险能力从“是否出现”细化为包级调用强度和组合计数；第二，面向包级审计中反复出现的隐藏载荷恢复与动态执行场景，总结更贴近恶意行为链的混淆模式；第三，将 agent 审计发现的非 JavaScript 载荷现象与已有文件后缀统计思想结合，形成包级结构特征。最终，这些特征与 package.json 语义共同构成可消融检验的固定特征向量。

表 2 新增或扩展的包级特征类别

<table>
  <thead>
    <tr>
      <th>新增/扩展类别</th>
      <th>具体特征</th>
      <th>特征类型</th>
      <th>作用</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td>api behavior counts</td>
      <td>21 类高风险 API 与字符串形态计数</td>
      <td>Count</td>
      <td>将 child_process、fs、网络通信、Buffer/Base64、crypto、eval-like 调用、动态 import、非字面量 require 以及 URL/IP 形态字符串等信号从布尔标记扩展为包级频次统计，用于刻画行为强度和组合关系。</td>
    </tr>
    <tr>
      <td rowspan="4">package.json semantic signals</td>
      <td>hasInstallScript</td>
      <td>Boolean</td>
      <td>记录 package.json 中是否存在 preinstall、install、postinstall 等安装阶段触发点，为安装期攻击提供入口证据。</td>
    </tr>
    <tr>
      <td>hasSuspiciousPackageJson</td>
      <td>Boolean</td>
      <td>将 LLM 对完整 package.json 的综合可疑性判断压缩为布尔特征，用于刻画多字段元数据风险。</td>
    </tr>
    <tr>
      <td>packageJSONRiskScore</td>
      <td>Integer score (0--10)</td>
      <td>综合包名、版本号、依赖声明、入口字段、描述信息和脚本字段，形成 0--10 的元数据整体风险评分。</td>
    </tr>
    <tr>
      <td>potentialTyposquattingPacName</td>
      <td>Boolean</td>
      <td>标记包名是否存在疑似仿冒、拼写混淆或供应链伪装倾向，补充源码侧特征难以表达的命名风险。</td>
    </tr>
    <tr>
      <td rowspan="11">Obfuscation pattern group</td>
      <td>obfStringArray</td>
      <td>Boolean</td>
      <td>捕获字符串数组集中存储和索引恢复模式，用于识别载荷字符串、模块名或远程地址被隐藏的情况。</td>
    </tr>
    <tr>
      <td>obfPacker</td>
      <td>Boolean</td>
      <td>识别 Packer 风格 eval(function(...)) 壳代码，刻画压缩/混淆器生成的动态恢复执行外观。</td>
    </tr>
    <tr>
      <td>obfArrayJoin</td>
      <td>Boolean</td>
      <td>识别通过数组拼接恢复命令、URL、模块名或敏感字符串的模式。</td>
    </tr>
    <tr>
      <td>obfCommentChar</td>
      <td>Boolean</td>
      <td>识别从注释或字符片段中抽取有效代码/字符串的隐藏方式。</td>
    </tr>
    <tr>
      <td>obfBase64Tamper</td>
      <td>Boolean</td>
      <td>捕获 Base64 字符串被拆分、替换或轻微扰动后再恢复的载荷隐藏方式。</td>
    </tr>
    <tr>
      <td>obfDynamicMethod</td>
      <td>Boolean</td>
      <td>识别通过动态属性访问恢复敏感方法名的模式，例如将 exec、eval、require 等调用目标拆分或间接访问。</td>
    </tr>
    <tr>
      <td>obfBase64Exec</td>
      <td>Boolean</td>
      <td>识别 Base64 解码结果被进一步执行或加载的模式，直接刻画“解码后执行”的恶意载荷链。</td>
    </tr>
    <tr>
      <td>obfHexModule</td>
      <td>Boolean</td>
      <td>识别通过十六进制字符串恢复模块名并加载模块的模式。</td>
    </tr>
    <tr>
      <td>obfHexExec</td>
      <td>Boolean</td>
      <td>识别十六进制字符串解码后参与命令执行、动态执行或载荷触发的模式。</td>
    </tr>
    <tr>
      <td>obfHexBuffer</td>
      <td>Boolean</td>
      <td>识别通过 Buffer 和十六进制字节序列恢复隐藏字符串或载荷片段的模式。</td>
    </tr>
    <tr>
      <td>obfJsShell</td>
      <td>Boolean</td>
      <td>识别 javascript-obfuscator 风格壳代码或自保护外壳，用于捕获高度模板化的恶意混淆外观。</td>
    </tr>
    <tr>
      <td rowspan="2">Package structure aggregation<br>（已有包结构思想的细化聚合）</td>
      <td>91 类文件扩展名出现次数</td>
      <td>Count</td>
      <td>参考已有包结构/文件组成特征，将 .js、.json、.exe、.dll、.wasm、.sh、.ps1 等扩展名统一聚合到包级表示中，用于刻画异常二进制、脚本、原生组件或跨平台执行资源；该类扩展名统计本身不作为本文首创点。</td>
    </tr>
    <tr>
      <td>hasSyntaxError</td>
      <td>Boolean</td>
      <td>补充源码解析失败信号，保留由非常规语法、混淆器输出或刻意破坏语法造成的包级健壮性异常，并与其他结构特征共同参与融合判断。</td>
    </tr>
  </tbody>
</table>

主模型中的 obfuscation 组包含 11 个核心混淆模式特征；第 4 章的 obfuscation_feature_stats 统计表额外保留 includeSuspiciousObfuscate 与 obfuscation_score 两个汇总维度，用于分布分析和人工核查，不改变消融实验中的主模型特征口径。最终，每个 NPM 包被表示为包含 142 维字段的包级结构化数值特征向量。后文简称为特征向量。

### 3.3 特征向量分类与评估

在完成 package.json 语义分析与 AST 特征提取之后，MalnpmDetective 将每个 NPM 包表示为统一长度的特征向量，并使用监督式分类器完成恶意性判别。该向量由五部分组成：legacy_static_flags、api_behavior_counts、script_analysis、obfuscation 与 package_structure，覆盖布尔标记、计数特征、风险评分和包级结构统计。由于输入已经被规整为稳定的数值特征空间，分类阶段的核心作用是学习这些异质证据之间的组合关系，而不是重新发现源码语义或替代前述特征提取过程。
具体实现上，本文将 Random Forest、TabPFN 和 XGBoost 作为候选监督式分类器进行对照 [24,25,26]。Random Forest 和 XGBoost 代表常用树模型，便于检验特征向量在传统结构化特征分类器上的有效性；TabPFN 则作为面向表格型结构化数据的小样本先验模型，用于检验该特征向量是否也能被不同归纳偏置的分类器稳定利用。检测阶段最终输出该包属于 benign 或 malicious 的预测标签及其对应置信度。
本文围绕第四章中的四个研究问题组织评估。首先，RQ1 在清洗后的 MalnpmDB 数据集内部评估设置下比较 MalnpmDetective 与 Guarddog、AMALFI、MalPacDetector 等可复现基线，并在同一完整特征向量上报告 Random Forest、TabPFN 和 XGBoost 的结果，以检验整体检测效果及其对分类器选择的敏感性。其次，RQ2 从特征分布、单独使用和去除实验三个角度分析 package.json 语义特征，检验 hasSuspiciousPackageJson、hasInstallScript、packageJSONRiskScore 和 potentialTyposquattingPacName 是否提供可分离的供应链风险信号。第三，RQ3 通过 forward ablation 依次加入 legacy_static_flags、api_behavior_counts、script_analysis、obfuscation 和 package_structure，量化各特征组对完整模型的增量贡献。最后，RQ4 结合 package-name/version grouped split、外部良性与恶意查询集预测、独立对抗查询评估和困难样本增强交叉验证，检验模型在包族隔离、外部样本查询和语义保持代码变换场景下的稳定性。对抗样本的生成方式与数据隔离原则将在 3.4 节进一步说明。
分类器在本文中作为多源特征融合后的最终判别层。后文实验显示，不同监督式分类器在相同特征向量上的性能差距较小，说明 MalnpmDetective 的主要收益来自 MalPacDetector 基础静态特征、package.json 语义、API 行为计数、混淆痕迹与包级结构之间的联合建模。分类阶段将这些异质但互补的信号统一映射为包级恶意性判断，从而形成完整的检测闭环。

### 3.4 对抗样本生成

为了评估并增强检测器在面对代码变种时的稳定性，本文设计了面向 JavaScript/TypeScript 的对抗样本生成模块。该模块受到已有面向 PyPI 恶意包鲁棒性评估工作的启发 [23]，但并不复用其 Python 包变换器或模型引导的多轮优化攻击流程；本文实现的是适配 NPM 包结构和 JS/TS 语法的固定源到源变换流水线，用于构造代码表面形态发生扰动的恶意包变体。当前实现支持六类变换：encoding、binary_array、reorder、api_obfuscation、junk_injection 与 identifier_rename，分别对应字符串编码改写、二进制数组替换、语句顺序重排、API 调用伪装、无效代码注入与标识符重命名等常见规避手法。
实现流程上，该模块首先复制原始恶意包目录，再调用基于 Node.js 与 Babel 的变换脚本逐文件处理 .js、.mjs、.cjs、.ts、.tsx、.jsx、.mts 与 .cts 等源码文件，同时跳过 node_modules、构建产物、隐藏目录和过大文件。默认变换流水线包含 reorder、api_obfuscation、junk_injection、encoding 和 identifier_rename；binary_array 作为可选变换单独使用，以避免与 encoding 在同一轮中叠加后破坏 Buffer 字面量。变换过程尽量保持原始控制逻辑、调用目标与攻击载荷不变，只改变字符串表示、标识符命名、语句排列或调用形式等表层结构。因此，生成结果定位为鲁棒性评估与困难样本构造工具，用于模拟恶意包在混淆和规避层面可能出现的代码形态扰动，而不是声称覆盖所有真实攻击者的自适应规避策略。
对抗样本生成模块在脚本分析、静态特征集合与完整检测器均已确定之后引入，因此独立于前述特征设计过程。本文使用对抗样本有两个目的：第一，作为独立鲁棒性查询集，用于检验完整检测流水线在未显式见过的代码变换形态下是否仍能识别恶意包；第二，作为困难样本增强来源，即收集完整检测器在对抗查询集上漏报的恶意变种，将其作为 hard malicious samples 加入恶意数据集并重新进行交叉验证。对于涉及原始包和对抗变体共同参与评估的 grouped split，本文采用包级隔离原则：同一原始包及其对抗变体不会同时出现在训练折与测试折中。普通困难样本增强交叉验证则用于观察加入 hard malicious samples 后的整体检测性能变化。

需要强调的是，本文的对抗样本生成模块主要用于模拟恶意包为规避静态检测而可能采用的源码级语义保持扰动，包括字符串编码、模块名隐藏、无效代码注入、局部标识符重命名和字面量拆分。该流程不同于良性 NPM 包发布过程中常见的构建产物，例如 minification、bundling、transpilation、source map 生成和自动生成代码。因此，对抗查询实验主要用于评估检测器面对恶意代码表面形态扰动时的召回稳定性，而不能替代良性压缩、打包或商业保护型混淆场景下的误报评估。

## 4 实验与评估 Experiments / Evaluation

### 4.1 实验设计

本节围绕四个研究问题展开，分别评估整体检测效果、package.json 语义特征贡献、特征组增量贡献，以及泛化和代码变换场景下的稳定性。

**RQ1：在清洗后的 MalnpmDB 数据集内部评估设置下，MalnpmDetective 是否优于可运行复现基线？** 该问题对应清洗后 MalnpmDB 上的整体检测效果，重点比较 MalnpmDetective 与 Guarddog、AMALFI、MalPacDetector 等可运行复现工具在 Precision、Recall 和 F1-score 上的差异，并在相同完整特征向量上比较 Random Forest、TabPFN 和 XGBoost，以检验结果是否依赖特定分类器。

**RQ2：package.json 语义特征是否为最终分类器提供了有效且可分离的供应链风险信号？** 该问题关注 LLM 生成的 hasSuspiciousPackageJson、hasInstallScript、packageJSONRiskScore 和 potentialTyposquattingPacName 四个结构化特征在良恶性样本中的分布差异，以及它们在完整模型中的增量贡献。

**RQ3：各类特征组对检测效果分别贡献多少？** 该问题通过 forward ablation 检验 legacy_static_flags、api_behavior_counts、script_analysis、obfuscation 和 package_structure 的增量收益，从而分析性能提升来自哪些证据来源。

**RQ4：MalnpmDetective 是否能在包族隔离、外部查询集和代码变换场景下保持稳定？** 该问题包含四部分：一是 package-name/version grouped split，用于评估模型在包名与版本族隔离后的泛化能力；二是外部查询集预测，同时使用 MalTracker 公开恶意包集合和 TopDownload-Benign，分别观察模型在非 MalnpmDB 恶意样本上的召回迁移能力、外部良性样本上的误报率，以及 package.json 语义特征是否会单独主导外部预测；三是独立语义保持对抗查询集，用于观察模型面对编码、重排、API 伪装、无效代码注入和标识符重命名等代码形态扰动时的鲁棒性；四是困难样本增强交叉验证，用于检验将漏报对抗样本加入恶意样本集合后是否会破坏整体检测性能，并将这些样本作为后续增强来源。

除特别说明外，RQ1、RQ2 和 RQ3 使用清洗后的 MalnpmDB 原始集，共 6501 个样本。RQ4 中，外部查询集预测使用 229 个 MalTracker 恶意包和 1000 个 TopDownload-Benign 样本作为 unknown query，并额外比较 script_analysis_only、full_without_script_analysis 和 full 三种特征设置；独立对抗查询评估使用 3258 个语义保持恶意变体；困难样本增强评测使用加入 221 个漏报对抗样本后的 6722 个样本；grouped split 分别在原始集和增强集上进行，并通过包名/版本归一化避免同一原始包及其对抗变体跨训练折和测试折泄漏。

#### 4.1.1 实验环境与实现

实验在 Ubuntu 24.04.4 LTS 服务器上完成，硬件配置为 Intel Xeon Silver 4210R CPU（共 40 个逻辑核心）、125 GB 内存和 2 块 NVIDIA GeForce RTX 3090 GPU。元数据风险分析器的 package.json 分析结果于 2026-05-07 统一生成，使用的 LLM 为 deepseek-v4-flash，调用参数设置为 temperature = 0.1、max_tokens = 2000、timeout = 60 s，并关闭 thinking 输出。每个 package.json 均以独立请求输入完整 prompt 与完整 package.json，不跨样本保留会话上下文。若发生网络超时或 HTTP 请求错误，程序最多重试 3 次，重试间隔为 2 s；若返回内容无法解析为 JSON，则记录错误并不将自然语言输出作为特征。分类交叉验证过程中不再动态调用 LLM 或 coding agent。

监督式分类器实验使用 Random Forest、TabPFN 和 XGBoost。除独立对抗查询评估外，本文采用 10 折分层交叉验证，随机种子设为 42。Random Forest 使用 200 棵树和 `balanced_subsample` 类权重；XGBoost 使用 200 棵树、最大深度 8、学习率 0.05 和 `hist` tree method；TabPFN 使用默认分类配置并配置为 CUDA 运行。

#### 4.1.2 评价指标

本文以 malicious 作为正类，并根据混淆矩阵统计 TP、FN、TN 和 FP。其中，TP 表示恶意包被正确判定为恶意，FN 表示恶意包被误判为良性，TN 表示良性包被正确判定为良性，FP 表示良性包被误判为恶意。本文主要使用 Precision、Recall 和 F1-score 评价检测效果：

```text
Precision = TP / (TP + FP)
Recall    = TP / (TP + FN)
F1-score  = 2 * Precision * Recall / (Precision + Recall)
```

Precision 反映预测为恶意的样本中有多少是真正恶意包，Recall 反映真实恶意包中有多少被成功检出，F1-score 综合考虑 Precision 和 Recall 的调和平均数。考虑到恶意包检测中漏报和误报都具有实际安全影响，本文在主要结果表中同时给出 FN 和 FP，用于直接观察漏检恶意包和误报良性包的数量。对于仅包含恶意样本或仅包含良性样本的外部 unknown query，本文分别报告恶意类 Recall 和良性类 false positive rate（FPR），其中 FPR = FP / (FP + TN)。

#### 4.1.3 数据集与分组规则

本文主要基于 MalnpmDB[15] 开展实验。MalnpmDB 的恶意样本由 MalPacDetector 作者从 Knife、MalOSS、Docker Hub 相关样本和企业来源中收集，原始集合包含 6789 个恶意包，去重后保留 3258 个恶意包。本文不直接在这些来源数据集上分别训练或测试，而是使用 MalnpmDB 发布的去重后恶意样本。在复现过程中，我们发现作者提供的 benign 数据包含空包；经与原作者确认后，本文移除空包并在清洗后数据集上统一评估所有可运行基线。因此，本文在清洗空包后使用 3243 个良性包与 3258 个恶意包作为主数据集，恶意样本覆盖依赖混淆、安装脚本投毒、信息窃取、隐藏后门等多类攻击行为，良恶性比例接近 1:1。

除 MalnpmDB 外，本文进一步构建两个外部 unknown query set。第一，本文使用 MalTracker 公开恶意包集合中的 229 个恶意 NPM 包作为外部恶意查询集。该集合不参与特征发现、模型训练或交叉验证，仅在 RQ4 中用于观察模型在非 MalnpmDB 恶意样本上的召回迁移能力。需要区分的是，本文无法在当前环境中复现运行的是 MalTracker detector implementation，而非其公开恶意样本集合；后者可作为独立查询数据使用。第二，本文构建 TopDownload-Benign 作为外部高下载良性查询集，包含 1000 个 npm 高下载包样本，且不与 MalnpmDB 良性集共享包名。该集合仅用于 RQ4 的外部良性误报率评估，不参与训练或特征设计。

表 3 实验数据集规模

| 数据集                              | 良性 | 恶意 | 用途                               |
| ----------------------------------- | ---- | ---- | ---------------------------------- |
| Cleaned MalnpmDB                    | 3243 | 3258 | RQ1--RQ3 主实验，RQ4 grouped split |
| MalTracker malicious query set      | -    | 229  | RQ4 外部恶意集预测                 |
| TopDownload-Benign                  | 1000 | -    | RQ4 外部良性误报率评估             |
| Adversarial query set               | -    | 3258 | RQ4 独立对抗查询                   |
| MalnpmDB + hard adversarial samples | 3243 | 3479 | RQ4 困难样本增强                   |

为评估包名与版本族隔离后的泛化能力，本文进一步构建 package-name/version grouped split。具体做法是先剥离已知对抗变换后缀，再去掉尾部 semver 版本号，并以归一化后的包名作为分组键。同一组中的良性、原始恶意或对抗恶意变体不会同时出现在训练折与测试折中。该设置覆盖 5238 个分组，其中 6 组存在跨标签共享的真实命名冲突，例如 conventional-changelog、cli、react、eslint-scope、rc 和 event-stream。需要注意的是，该包级隔离规则用于 grouped split；表 9 中的困难样本增强实验仍采用常规 10 折分层交叉验证，用于观察加入 hard malicious samples 后的整体性能变化。

### 4.2 RQ1：清洗后 MalnpmDB 数据集内部评估结果

表 4 同一清洗后 MalnpmDB 数据集上的整体检测结果

| 模型                           | Precision | Recall | F1-score | TP(true positive) | FN  | TN   | FP  |
| ------------------------------ | --------- | ------ | -------- | ----------------- | --- | ---- | --- |
| Guarddog                       | 0.833     | 0.951  | 0.888    | 3100              | 158 | 2621 | 622 |
| AMALFI                         | 0.800     | 0.808  | 0.803    | 2632              | 626 | 2585 | 658 |
| MalPacDetector                 | 0.996     | 0.935  | 0.964    | 3047              | 211 | 3231 | 12  |
| MalnpmDetective(Random Forest) | 0.996     | 0.982  | 0.989    | 3198              | 60  | 3230 | 13  |
| MalnpmDetective(TabPFN)        | 0.994     | 0.982  | 0.988    | 3199              | 59  | 3223 | 20  |
| MalnpmDetective(XGBoost)       | 0.990     | 0.981  | 0.986    | 3196              | 62  | 3212 | 31  |

表中 MalPacDetector 的结果来自在上述清洗后 MalnpmDB 数据集上的重新运行，而非直接引用原论文数值。该设置使 MalPacDetector、Guarddog、AMALFI 与 MalnpmDetective 使用相同的良性/恶意样本集合进行比较，并减少原始 benign 数据中空包对复现结果的影响。所有可运行 baseline 均在同一清洗后的 MalnpmDB 样本集合上评估。

基线选择遵循可复现性和同数据集可运行两个原则。本文未将 SpiderScan 和 DONAPI 纳入直接数值比较，主要原因是未能获得完整可运行源码，且其中涉及的动态分析流程难以在相同实验环境下稳定复现。MalTracker 检测器虽公开了部分实现，但其源码特征提取模块在本文环境中无法正常运行；SAP 的特征提取流程在大量包上无法生成完整特征，约 60% 的样本存在特征值缺失，因此也未纳入主表比较。对于可复现基线，本文使用决策树模型训练 AMALFI，因为该模型在本文数据集上表现最佳；Guarddog 则采用实验时最新的 v2.9.0 版本。

在清洗后的 MalnpmDB 数据集内部 10-fold 评估设置下，MalnpmDetective 在三种监督式分类器上均取得接近 0.99 的 F1，并优于本文可运行复现的基线检测器。与 MalPacDetector 相比，MalnpmDetective 的 Precision 基本持平，Recall 明显提高；其中 Random Forest、TabPFN 和 XGBoost 的恶意类 Recall 分别达到 0.982、0.982 和 0.981，说明 package.json 语义特征、API 行为计数、混淆模式与包结构特征的联合建模能够补足部分源码片段特征难以覆盖的攻击入口和包级异常信号。

同时，三种分类器在同一 142 维完整特征向量上的性能差距较小。Random Forest 在当前数据划分下略优于 TabPFN，XGBoost 也保持在 0.986 左右的 F1。该结果与 3.3 节的分类层设计一致：监督式分类器负责把已提取的包级多源证据映射为最终标签，而检测效果主要来自 MalPacDetector 基础静态特征、package.json 语义、API 行为计数、混淆模式和包级结构特征之间的互补表示。为保持后续实验之间的可比性，RQ2--RQ4 固定采用 TabPFN 作为 MalnpmDetective 的分类层。TabPFN 面向表格数据分类任务，在默认配置下无需大量超参数搜索，适合作为本文消融实验、特征敏感性分析、grouped split 和对抗样本评估中的统一监督式分类器。该结果回答 RQ1：在清洗后的 MalnpmDB 数据集内部评估设置下，MalnpmDetective 在保持低误报的同时减少了漏报，并且这一优势不依赖某一个特定分类器。

### 4.3 RQ2：LLM package.json 语义特征的有效性

为展示 package.json 元数据风险如何被压缩为结构化特征，下面给出 xdefi-distribution-rewards 样本经元数据分析器分析的结果。

图 8 xdefi-distribution-rewards 的 package.json 语义分析结构化输出示例

![fig8_package_json_analysis_output](../figure/code_figures/fig8_package_json_analysis_output.drawio.png)

该样本展示了元数据分析器如何把多个 package.json 字段中的弱线索组合为结构化风险证据。首先，包名 `xdefi-distribution-rewards` 带有明确的项目语义，可能被用于仿冒相关生态中的真实依赖；其次，版本号 `99.9.9` 明显高于常规语义版本，符合依赖混淆攻击中通过高版本抢占解析优先级的常见特征；再次，依赖声明中同时出现 `request` 与 `requests`，体现出命名相近依赖带来的 Typosquatting 风险；最后，preinstall、postinstall 和 start 等多个生命周期脚本均指向同一入口文件，使该包具备安装阶段自动触发代码的条件。上述字段单独出现时未必足以判定恶意，但它们在同一 package.json 中同时出现，会显著放大供应链风险。因此，分析器将 hasSuspiciousPackageJson、hasInstallScript 和 potentialTyposquattingPacName 均置为 true，并给出 10 分的 packageJSONRiskScore。

在实现中，LLM 输入仅包含原始 package.json 内容，不包含样本路径、数据集目录名、良恶性标签、来源数据集标识或训练/测试划分信息。所有 package.json 分析结果均由逐包独立调用生成，不共享会话上下文，以避免同一批样本或同一家族样本在上下文中相互影响。本文进一步统计 hasSuspiciousPackageJson、hasInstallScript、packageJSONRiskScore 和 potentialTyposquattingPacName 四个结构化特征在良性包和原始恶意包中的分布。其中，三个布尔特征以 true 为命中，packageJSONRiskScore 的取值范围为 0--10，并以 score >= 6 作为风险正例阈值。

图 9 展示了三个布尔型 package.json 语义特征在良性包和恶意包中的命中占比。hasSuspiciousPackageJson 在良性包中的命中率为 0.0006，在恶意包中为 0.8852；hasInstallScript 在良性包和恶意包中的命中率分别为 0.0225 和 0.8769；potentialTyposquattingPacName 在良性包和恶意包中的命中率分别为 0.0142 和 0.3923。

图 9 package.json 布尔语义特征在良性包与恶意包中的命中占比

![package_json_boolean_positive_rates](../figure/package_json_boolean_positive_rates.png)

图 10 进一步给出了 packageJSONRiskScore 在 0--10 分上的分布。良性包主要集中在 0 分，占比为 0.9217；恶意包则主要集中在 8、9 和 10 分，其中 9 分和 10 分分别占 0.4727 和 0.2139。按照 score >= 6 作为风险正例阈值时，良性包的正例率为 0.0015，恶意包的正例率为 0.8883。

图 10 packageJSONRiskScore 在良性包与恶意包中的分布

![package_json_risk_score_distribution](../figure/package_json_risk_score_distribution.png)

统计结果表明，package.json 语义特征在良性包与恶意包之间表现出清晰分离，尤其是 hasInstallScript、hasSuspiciousPackageJson 和 packageJSONRiskScore 在恶意样本中具有较高命中率或高分集中趋势。这一现象与 NPM 恶意包常在安装阶段或导入阶段触发攻击的事实一致：大量恶意包必须通过 package.json 暴露脚本入口、入口文件、依赖关系或伪装性元数据，才能在用户安装或导入时执行攻击逻辑。

进一步地，本文检验 package.json 语义特征组是否由单个字段主导。按照与消融实验相同的 10 折分层交叉验证设置，本文对 script_analysis 特征进行单独、整体去除和单字段去除实验。后续表 5--表 9 均固定采用 MalnpmDetective(TabPFN)，并以恶意类 Precision、Recall、F1-score、FN 和 FP 作为统一指标。结果如表 5 所示。

表 5 package.json 语义特征组单独与去除实验

| 特征设置                                                       | 特征数 | Precision | Recall | F1-score | FN  | FP  |
| -------------------------------------------------------------- | ------ | --------- | ------ | -------- | --- | --- |
| script_analysis_only                                           | 4      | 0.974     | 0.944  | 0.959    | 182 | 81  |
| full                                                           | 142    | 0.994     | 0.982  | 0.988    | 59  | 20  |
| full_without_script_analysis                                   | 138    | 0.986     | 0.944  | 0.965    | 181 | 44  |
| full_without_hasSuspiciousPackageJson                          | 141    | 0.993     | 0.981  | 0.987    | 62  | 22  |
| full_without_hasInstallScript                                  | 141    | 0.993     | 0.979  | 0.986    | 67  | 22  |
| full_without_packageJSONRiskScore                              | 141    | 0.994     | 0.979  | 0.986    | 68  | 20  |
| full_without_potentialTyposquattingPacName                     | 141    | 0.993     | 0.980  | 0.987    | 64  | 21  |
| full_without_hasSuspiciousPackageJson_and_packageJSONRiskScore | 140    | 0.989     | 0.977  | 0.983    | 76  | 37  |

表 5 中 full 行复用表 4 的 MalnpmDetective(TabPFN) 原始集结果作为参照。该结果说明两点。第一，仅使用四个 package.json 语义特征已经可以达到 0.959 的 F1-score，表明元数据风险信号本身是 NPM 恶意包检测中的强证据来源。第二，从完整模型中去掉整个 script_analysis 组会使 F1-score 从 0.988 降至 0.965，FN 从 59 增至 181，降幅明显大于只去掉单个字段。这表明完整模型同时利用安装脚本存在性、package.json 综合可疑性、风险评分和疑似仿冒命名等多个元数据语义信号，并将其与 MalPacDetector 基础静态特征、API 行为计数、混淆模式和包级结构特征形成互补。单独去除 hasSuspiciousPackageJson、hasInstallScript、packageJSONRiskScore 或 potentialTyposquattingPacName 时性能仅小幅下降，而同时去除 hasSuspiciousPackageJson 与 packageJSONRiskScore 会带来更明显的 FN 和 FP 增加，说明综合可疑性判断与风险评分之间存在互补关系。

需要说明的是，package.json 语义特征的高区分度并不意味着本文方法仅依赖元数据模板完成检测。该现象首先与 NPM 恶意包的攻击触发机制有关。大量真实恶意包为了在安装后立即执行代码，会通过 preinstall、install、postinstall 或 prepare 等生命周期脚本触发恶意逻辑；另一类恶意包则通过 main、bin、exports 等入口字段在导入阶段触发载荷；此外，typosquatting、异常版本号和可疑依赖声明通常服务于骗取下载、依赖混淆或提升被解析概率。因此，package.json 本身就是恶意 NPM 包攻击面的组成部分，而不是与恶意行为无关的外部元数据。

与此同时，本文不将 script_analysis 结果解释为对所有恶意 NPM 包的充分检测器。MalnpmDB 中恶意样本可能包含较高比例的安装时攻击、依赖混淆和仿冒命名样本，这会增强 package.json 特征在该数据集上的区分度。为降低单一特征来源带来的偏差风险，MalnpmDetective 将 package.json 语义仅作为 142 维特征向量中的一组证据，并与源码 API 行为计数、混淆模式、MalPacDetector 基础静态特征和包级结构特征共同参与分类。后续 RQ3 和 RQ4 进一步从特征组增量、package-name/version grouped split 和语义保持对抗样本角度检验这种多源融合表示，而不是把 package.json 单独结果作为最终检测能力的唯一依据。

因此，LLM 模块在本文中承担特征生成器角色，提供 package.json 语义层面的高价值证据；最终分类决策则由监督式分类器在多源特征融合后完成。RQ2 的分布统计、单独实验和去除实验共同表明，该模块提供了稳定的元数据风险信号，且完整模型利用的是多个 package.json 语义字段与 MalPacDetector 基础静态特征、API 行为计数、混淆模式和包级结构特征之间的互补关系。

### 4.4 RQ3：消融实验

RQ2 已分析 script_analysis 组内字段敏感性，RQ3 进一步从跨特征组角度分析多源证据的增量贡献。本文在 6501 个原始样本上进行 10 折分层交叉验证消融实验，随机种子设为 42。为控制变量，消融实验固定采用 MalnpmDetective(TabPFN)，并采用 forward ablation 口径，从 legacy_static_flags 出发，依次加入 api_behavior_counts、script_analysis、obfuscation 和 package_structure，并保留 full 作为完整特征口径。该消融是顺序相关的前向构建实验，主要用于观察特征工程流程中各组证据被加入后的增量效果，而不是对每个特征组作顺序无关的因果归因。

表 6 特征组前向消融实验结果

| 特征集合              | 特征数 | Precision | Recall | F1-score | FN  | FP  |
| --------------------- | ------ | --------- | ------ | -------- | --- | --- |
| legacy_static_flags   | 14     | 0.842     | 0.904  | 0.872    | 312 | 552 |
| + api_behavior_counts | 35     | 0.875     | 0.928  | 0.901    | 236 | 430 |
| + script_analysis     | 39     | 0.994     | 0.963  | 0.978    | 119 | 20  |
| + obfuscation         | 50     | 0.995     | 0.971  | 0.983    | 93  | 16  |
| + package_structure   | 142    | 0.993     | 0.982  | 0.988    | 58  | 21  |

从增益幅度看，api_behavior_counts 使 F1-score 从 0.872 提升到 0.901，并同时减少 FN 和 FP，说明高风险 API 调用计数能够补充基础静态布尔特征。加入 script_analysis 后，F1-score 进一步提升到 0.978，FP 从 430 大幅下降到 20，表明 package.json 语义风险在区分良性安装逻辑与恶意供应链入口方面具有重要作用。obfuscation 和 package_structure 则提供稳定补充，使 FN 继续从 119 降至 58。表 6 的最后一行对应该 forward ablation 运行中的完整 142 维特征口径。

### 4.5 RQ4：泛化与鲁棒性评估

#### 4.5.1 package-name/version grouped split

为评估模型在包名与版本族隔离后的泛化能力，本文在 package-name/version grouped split 下重新评估完整模型。相较随机 10-fold，这一设置更接近“包族级泛化”场景，用于检验模型是否学习到跨变体稳定的检测信号。

表 7 package-name/version grouped split 结果

| 设置                                | 样本数 | 恶意样本数 | Precision | Recall | F1-score | FN  | FP  |
| ----------------------------------- | ------ | ---------- | --------- | ------ | -------- | --- | --- |
| MalnpmDB                            | 6501   | 3258       | 0.993     | 0.972  | 0.982    | 92  | 23  |
| MalnpmDB + hard adversarial samples | 6722   | 3479       | 0.993     | 0.971  | 0.982    | 101 | 24  |

其中，MalnpmDB 行对应原始数据集上的 package-name/version grouped split，是对 RQ1 中常规 10-fold 结果的更严格复核；MalnpmDB + hard adversarial samples 行则用于检验加入漏报对抗样本后，包名/版本分组隔离下的泛化能力是否仍然稳定。结果表明，在严格按包名/版本分组后，模型性能仅出现小幅下降，F1-score 仍保持在 0.982 左右。这说明模型能够在包名和版本变体隔离后继续利用 package.json 语义、行为计数、混淆痕迹和包结构中的稳定证据完成判别。该结果回答 RQ4 的第一部分：在包族级隔离设置下，MalnpmDetective 仍具有较强泛化能力。

#### 4.5.2 外部良性与恶意查询集预测

为进一步检验模型在 MalnpmDB 之外的样本上的表现，本文构建两个外部 unknown query set：一组为 MalTracker 仓库公开的 229 个恶意 npm 包，另一组为 TopDownload-Benign。实验中，MalnpmDetective(TabPFN) 仅使用清洗后的 MalnpmDB 良性包和恶意包特征进行训练，然后分别对两个外部查询集进行 prediction。两个查询集均不参与特征发现、模型训练或交叉验证，因此可用于补充观察模型在外部恶意样本上的检出能力以及在外部良性样本上的误报边界。

需要说明的是，本文无法在当前环境中复现运行的是 MalTracker detector implementation，而非其公开恶意样本集合；后者仍可作为外部恶意查询集使用。TopDownload-Benign 的构建方式见 4.1.3 节；该集合与 MalnpmDB 良性集不存在包名重叠，仅作为外部良性 unknown query 使用，不参与特征发现、模型训练或交叉验证。由于两个外部查询集分别只包含单一标签，本文对 MalTracker 查询集报告 Recall 和 FN，对 TopDownload-Benign 报告 FP 和 FPR，而不在该设置下报告 Precision 或 F1-score。

为进一步回应 package.json 语义特征可能过强、模型可能主要学习元数据模板的质疑，本文在外部查询集上额外报告三种特征设置：script_analysis_only 仅使用 4 个 package.json 语义特征；full_without_script_analysis 去除这 4 个语义特征，仅使用其余 138 维源码行为、混淆模式、基础静态标记和包级结构特征；full 使用完整 142 维特征。三种设置使用相同训练集、相同分类器和相同外部查询集。

表 8 外部查询集上的 package.json 语义特征消融预测结果

| 特征设置                     | 特征数 | MalTracker Recall | MalTracker FN | TopDownload-Benign FPR | TopDownload-Benign FP |
| ---------------------------- | ------ | ----------------- | ------------- | ---------------------- | --------------------- |
| script_analysis_only         | 4      | 0.900             | 23            | 0.059                  | 59                    |
| full_without_script_analysis | 138    | 0.965             | 8             | 0.018                  | 18                    |
| full                         | 142    | 0.961             | 9             | 0.018                  | 18                    |

结果显示，仅使用 package.json 语义特征时，模型在 MalTracker 上达到 0.900 的 Recall，但在 TopDownload-Benign 上产生 59 个误报，FPR 为 5.9%。这说明 package.json 语义确实能够捕获安装入口、可疑命名、版本号和依赖声明中的供应链风险，但单独使用该特征组容易对外部良性包中过时占位包、可疑依赖声明或异常元数据产生过度触发。相比之下，去除 script_analysis 后，模型在 MalTracker 上达到 0.965 的 Recall，并且在 TopDownload-Benign 上只产生 18 个误报，FPR 为 1.8%。完整模型在 MalTracker 上检出 220 个恶意包，Recall 为 0.961；在 TopDownload-Benign 上产生 18 个误报，FPR 同样为 1.8%。换言之，在 MalTracker 这一外部恶意查询集上，script_analysis 并未带来额外召回增益，甚至出现轻微下降，说明 package.json 语义特征的外部贡献具有数据分布依赖性。

上述结果表明，package.json 语义特征是有用但并非充分的检测依据；源码 API 行为计数、混淆模式、MalPacDetector 基础静态标记和包级结构特征在外部查询集上也提供了独立判别能力。因此，完整模型的外部表现并不是单纯由 package.json 元数据模板驱动的。更谨慎地说，完整特征集合的互补性主要体现在清洗后的 MalnpmDB 内部基准、特征组消融和整体误报边界上；在具体外部查询集上，单个特征组的增益可能随样本来源和攻击类型分布变化。该实验回答 RQ4 的第二部分：在外部恶意查询集上，MalnpmDetective 仍保持较高召回；在 TopDownload-Benign 上，其误报率保持在较低水平。

同时，该实验仍应被解释为外部查询集补充验证，而不是完整真实生态部署评估。TopDownload-Benign 来自高下载量 npm 包候选集，能够补充观察模型在流行良性包上的误报边界，但仍不能代表长尾新发布包、低下载量实验性包或复杂构建产物。因此，1.8% 的 FPR 应被理解为该外部良性查询集上的误报率，而不是对完整 npm 生态误报率的估计。

#### 4.5.3 对抗样本评估与困难样本增强

在进入对抗查询结果之前，本文先统计混淆特征在良性包、原始恶意包和漏报对抗恶意包中的分布，以刻画混淆信号在不同样本类型中的覆盖情况。统计结果显示，良性包中任一核心混淆特征命中的比例仅为 0.925%，而原始恶意包和漏报对抗恶意包分别达到 10.13% 和 5.88%。这说明混淆痕迹更多出现在恶意样本中，但单独使用混淆信号仍不足以支撑恶意判定；因此，MalnpmDetective 将混淆特征作为五类特征组之一，与 MalPacDetector 基础静态特征、package.json 语义、API 行为计数和包级结构共同参与分类。

在独立对抗查询评估中，本文先在原始良性包和原始恶意包上训练 MalnpmDetective(TabPFN)，再将由固定 JS/TS 源到源变换流水线生成的恶意变体作为无标签查询集输入完整检测器。根据 predictions_unknown19.json 的统计结果，完整模型在 3258 个对抗查询样本中将 3037 个样本预测为 malicious，仅有 221 个样本被预测为 benign。换言之，约 93.2% 的恶意变种仍能被识别，说明模型并未完全依赖固定语法形态。这一结果应解释为恶意变体召回鲁棒性，而不是良性混淆代码误报鲁棒性的完整证据；后者在 6.4 节作为有效性威胁进一步讨论。

进一步地，本文将这 221 个漏报样本作为 hard malicious samples 加入恶意样本集合，再次进行 10 折交叉验证，用于观察加入困难变体后整体检测性能是否保持稳定。增强前后结果如下：

表 9 加入对抗漏报样本后的交叉验证结果

| 设置         | 样本数 | 恶意样本数 | Precision | Recall | F1-score | FN  | FP  |
| ------------ | ------ | ---------- | --------- | ------ | -------- | --- | --- |
| Original set | 6501   | 3258       | 0.994     | 0.982  | 0.988    | 59  | 20  |
| Enhanced set | 6722   | 3479       | 0.994     | 0.982  | 0.988    | 63  | 21  |

表 9 中 Original set 与表 4 中 MalnpmDetective(TabPFN) 对应同一原始集 10-fold 设置，用作困难样本增强前的参照。Enhanced set 将 221 个独立对抗查询中被漏报的恶意变体加入恶意样本集合后重新进行常规 10 折分层交叉验证。增强后恶意类 Precision 为 0.9939、Recall 为 0.9819、F1-score 为 0.9879，与增强前基本持平。这组结果说明，将 hard malicious samples 纳入训练与测试总体后没有破坏原有检测性能；同时，考虑到增强集恶意样本数量增加到 3479，增强后仍能保持接近 0.988 的 F1-score，说明这些困难变体可以作为后续增强和误差分析的样本来源。需要注意的是，表 9 只证明加入困难变体后整体交叉验证性能保持稳定，并不直接证明原先漏报的 221 个对抗样本已被逐一修复。结合 grouped split 的结果可以看出，MalnpmDetective 的性能提升更主要来自多源证据融合本身。该结果回答 RQ4 的第三部分：在加入困难恶意变体后，完整模型的整体检测性能没有明显下降。

## 5 结果与讨论 Results and Discussion

综合上述实验，本文的核心发现是：恶意 NPM 包检测不能仅依赖单一源码规则、单一敏感 API 或单一分类器，而需要在包级视角下融合 package.json 元数据、源码行为、混淆形态和文件结构等多类证据。RQ1 表明，在清洗后的 MalnpmDB 数据集内部评估设置下，MalnpmDetective 相比可运行复现基线主要减少了恶意样本漏报；同时，Random Forest、TabPFN 和 XGBoost 在同一 142 维特征向量上的结果接近，说明性能提升主要来自特征表示本身，而不是某个特定分类器的偶然优势。

首先，多源特征融合能够缓解单一证据来源的覆盖不足。MalPacDetector 基础静态特征可以快速捕获网络、文件、进程、编码和字符串等常见风险能力，但布尔式静态标志难以表达行为强度和跨文件组合关系。api_behavior_counts 将高风险 API 和字符串形态进一步转化为包级计数，使模型能够区分偶发调用与密集行为组合。script_analysis 则补充了源码侧难以稳定表达的供应链入口信息，例如安装脚本、入口字段、异常版本号、疑似仿冒命名和可疑依赖组合。obfuscation 和 package_structure 进一步覆盖隐藏载荷、动态执行形态、非 JavaScript 资源和语法异常等包级信号。前向消融结果显示，各特征组在不同阶段均带来增量贡献，说明本文方法的有效性来自多个攻击面的互补，而不是某一组特征的孤立作用。

其次，package.json 语义特征在 NPM 恶意包检测中具有特殊价值。与通用恶意 JavaScript 检测不同，NPM 包的攻击触发路径常与包管理器生命周期、入口文件解析和依赖解析机制紧密相关。大量恶意包为了在安装阶段或导入阶段触发载荷，需要在 package.json 中暴露 preinstall、install、postinstall、main、bin、exports 或依赖声明等线索；依赖混淆、typosquatting 和异常版本号也往往首先体现为元数据异常。因此，RQ2 中 script_analysis_only 已取得较高 F1-score 并不必然意味着标签泄漏，而是反映 package.json 本身就是 NPM 供应链攻击面的重要组成部分。与此同时，本文并不把 package.json 语义特征解释为充分检测器：RQ4 的外部消融显示，仅使用 package.json 语义特征会显著提高 TopDownload-Benign 上的误报率；去除该特征组后模型仍能在 MalTracker 和 TopDownload-Benign 上保持接近完整模型的表现，并且在 MalTracker 上略高于完整模型。这说明 package.json 语义特征的贡献具有数据分布依赖性，完整模型仍需要结合源码 API 行为、混淆模式和包结构特征，以降低数据集分布偏差和单一元数据模板带来的风险。

第三，细粒度混淆模式和代码变换评估为变种检测提供了补充视角。攻击者可以通过字符串编码、标识符重命名、动态属性访问、无效代码注入和调用形式改写改变代码表面形态，使固定关键字或固定语法模式的规则更容易失效。本文没有简单使用“是否混淆”作为恶意判定依据，而是将字符串数组恢复、Base64 解码后执行、十六进制模块名恢复、Packer 类壳代码和动态方法调用等更接近恶意行为链的模式转化为独立特征。RQ4 的对抗查询结果表明，完整模型在多数语义保持恶意变体上仍能给出恶意判断，说明多源特征表示并未完全依赖原始源码的固定表面形态。

从实际应用角度看，MalnpmDetective 更适合作为恶意 NPM 包批量筛查和审计优先级排序工具，而不是完全替代人工确认的最终裁决器。其优势在于能够以静态方式快速整合元数据、源码和包结构信号，并为安全分析人员指出高风险包、潜在安装入口、可疑行为能力和混淆痕迹。对于注册库治理、企业依赖准入检查和安全研究中的大规模样本筛选，这种包级特征向量表示具有较好的可扩展性和可解释性。对于高影响力依赖、生产环境关键包或模型判定边界附近的样本，仍应结合动态分析、人工代码审计和供应链上下文进行进一步确认。

从当前误分类样本的初步观察看，剩余错误大致可归纳为两类。第一类是良性包中包含编码、网络、安装脚本、构建逻辑或压缩产物等“高风险外观”，但其真实用途属于正常构建、发布或跨平台兼容逻辑。这类样本容易提高 FP，说明检测器需要更细粒度地区分良性工程实践与恶意载荷隐藏。第二类是恶意包通过更强的上下文伪装、分阶段触发、运行时下载或更深层的依赖链削弱静态信号，使源码和 package.json 中的可见证据不足。这类样本容易造成 FN，说明静态包级特征仍难以覆盖所有运行时行为和环境触发条件。

因此，本文结果更适合被理解为对包级多源静态证据融合有效性的验证，而不是对真实 NPM 生态部署效果的最终估计。外部 MalTracker 恶意查询集和 TopDownload-Benign 分别补充了恶意召回与良性误报率观察，其上的 package.json 语义特征消融进一步显示完整模型没有完全依赖单一元数据特征组；但这些实验仍是离线构造的独立查询集，不能替代持续时间切分或真实注册库在线评估。后续研究可以在三个方向继续深化：其一，在冻结特征 schema 后引入时间切分或更多跨来源数据集，检验特征是否能迁移到新攻击活动和新发布良性包；其二，构建良性 minified、bundled、transpiled 和 protected packages 变换集，更系统地评估良性构建产物下的误报边界；其三，将静态特征与轻量动态执行、依赖解析上下文和维护者信誉信号结合，以进一步提升对复杂供应链攻击的解释能力和部署可靠性。

## 6 有效性威胁 Threats to Validity

本文从数据集与评估边界、特征工程过程、LLM 稳定性以及对抗变换有效性四个方面讨论可能影响实验结论的因素。

### 6.1 数据集与评估偏差

本文主要基于清洗后的 MalnpmDB 进行评估。该数据集为恶意 NPM 包检测研究提供了统一基准，但其良性样本、恶意样本和攻击家族分布仍可能与真实 NPM 生态中持续发布的新包存在差异。特别地，NPM 生态中的良性包会包含大量构建脚本、压缩代码、安装钩子和跨平台资源文件，而恶意包也会随攻击活动不断演化。因此，MalnpmDB 上的实验结果不能完全代表检测器在未来未知包或真实持续部署场景中的表现。

此外，本文最终 142 维特征 schema 是在 MalnpmDB 上通过包级样本收集、agent 辅助审计、跨样本模式归纳和人工特征筛选形成的，复现 MalPacDetector 后得到的误报/漏报样本仅作为补充检查来源。由于同一基准数据集也参与了离线特征发现过程，本文主实验不能被解释为完全独立于 MalnpmDB 的外部泛化评估。为降低测试反馈驱动特征修补的风险，本文在第四章所有实验运行前冻结特征 schema；RQ1--RQ4 期间，本文未根据任何交叉验证测试折、grouped split 测试组、外部查询集或对抗查询集的误报/漏报结果新增、删除或调整特征，也未修改特征提取代码。

因此，标准 10 折交叉验证结果应被理解为对所提出包级特征表示的数据集内评估，而不是对未来未知 NPM 包检测性能的完全独立估计。为缓解这一问题，本文进一步报告 package-name/version grouped split、外部 MalTracker 恶意集预测、TopDownload-Benign 预测、外部查询集上的 package.json 语义特征消融和独立对抗查询评估，用于检验模型在包族隔离、外部恶意样本召回、外部良性误报率、元数据特征依赖和代码形态扰动下的稳定性。需要注意的是，TopDownload-Benign 能够补充观察模型在高下载量良性包上的误报边界，但这类样本更接近高流行、元数据较完整的良性包分布，不能代表长尾新发布包、低下载量实验性包、自动生成包、复杂构建产物或良性保护型混淆包；MalTracker 查询集也只覆盖其公开恶意样本集合。因此，这些结果仍应被视为外部查询集补充验证，更完整的时间切分、跨来源混合数据集、良性构建产物集合和真实 NPM 生态部署评测仍有待进一步开展。

### 6.2 特征工程与研究者偏差

MalnpmDetective 的特征设计包含人工参与的 audit-driven feature engineering 过程。研究者和 coding agent 通过分析覆盖不同恶意类型、关键词和入口线索的软件包，先形成恶意行为报告和“代码位置--行为语义”映射，再从中筛选 package.json 语义、API 行为计数、混淆模式和包级结构等候选特征线索，并将其固化为确定性的特征提取器。复现基线后得到的误报和漏报样本用于补充检查候选特征的覆盖不足和误报风险，而不是作为唯一特征来源。这一流程有助于发现已有特征难以覆盖的包级证据，但也可能使特征集合偏向已观察到的攻击模式和研究者关注的风险维度。

为降低开放式 agent 输出带来的不稳定性，本文仅在离线特征发现阶段使用 coding agent；检测阶段不使用 agent 的自然语言判断，也不将个案解释直接输入分类器。所有进入模型的字段均由固定程序提取为布尔值或数值特征，并在 RQ1--RQ4 中保持相同 schema。尽管如此，人工筛选候选特征的过程仍可能引入研究者判断偏差。未来工作需要在冻结特征集合后引入独立时间切分测试集或跨数据集验证，以进一步检验这些特征是否具有跨攻击活动的稳定性。

### 6.3 LLM 稳定性与可复现性

本文使用 LLM 对 package.json 进行 zero-shot structured risk analysis，并将输出映射为 hasSuspiciousPackageJson、hasInstallScript、packageJSONRiskScore 和 potentialTyposquattingPacName 等结构化特征。该设计降低了直接分析完整源码包的上下文成本，但 LLM 输出仍可能受到模型版本、提示词实现、采样参数和服务端更新的影响。

本文通过固定输出 schema、仅保留结构化 JSON 字段、并将 LLM 限定在 package.json 元数据分析任务中来降低不确定性。分类交叉验证阶段不再动态调用 LLM 或 coding agent，而是使用已经生成的结构化特征表进行评估。本文在 2026-05-07 统一生成 package.json 语义特征，并固定模型名称、temperature、max_tokens、timeout、thinking 配置和完整 prompt；在本文实验涉及的 package.json 特征生成过程中，未观察到 JSON 解析失败。请求层面采用最多 3 次重试机制处理超时和 HTTP 错误，重试间隔为 2 s；解析层面仅接受可提取的 JSON 对象，并将字段映射为固定的布尔值或整数风险评分。

尽管如此，如果底层 LLM 版本、服务端实现或提示词发生变化，package.json 风险评分和可疑字段判断仍可能出现差异。本文没有进一步开展抽样重复调用一致性实验，也未系统报告平均调用成本和处理延迟。因此，本文的 LLM 可复现性主要依赖固定调用配置、完整 prompt/代码公开和已生成特征表复用；重复调用稳定性和成本延迟分析仍是后续工作需要补充的内容。

### 6.4 对抗变换有效性

本文构造的对抗查询集通过 encoding、binary_array、reorder、api_obfuscation、junk_injection 和 identifier_rename 等源到源变换生成，用于模拟恶意 NPM 包面对代码表面形态扰动时的检测场景。这些变换尽量保持原始恶意逻辑不变，并用于检验完整模型是否过度依赖固定字符串或固定调用形式。

然而，当前对抗样本仍然基于预定义变换模板，无法覆盖真实攻击者可能采用的全部规避策略，例如跨文件载荷拆分、运行时下载、环境触发、依赖投毒、动态代码生成或更复杂的数据流改写。因此，对抗样本结果应被理解为对若干常见代码变换场景下鲁棒性的近似检验，而不是对所有真实规避攻击的完整覆盖。

此外，本文的对抗查询集主要由恶意包变体组成，其目标是评估检测器在恶意代码表面形态发生扰动时的召回稳定性，而不是系统评估良性构建产物下的误报风险。现实 NPM 包中的良性不可读代码常来自 minification、bundling、transpilation、source map 关联发布、自动生成代码或商业保护型 obfuscation；这些过程可能产生短变量名、单行长文件、模块包装器、编译器 helper、生成式模板代码和字符串保护逻辑[27,28,29]。本文当前变换器没有完整模拟这些良性构建管线，因此尚不能充分回答良性压缩包、打包产物或保护型混淆包是否会导致误报上升。后续工作需要在冻结检测器后构建 benign transformed set，以进一步评估良性 minified、bundled、transpiled 和 protected packages 下的误报边界。

## 7 相关工作 Related Work

恶意软件包检测与传统恶意 JavaScript 代码检测、漏洞检测存在明显差异。已有 JavaScript 安全分析研究主要关注单个脚本文件中的恶意行为或漏洞模式 [19,30,31]，而恶意 NPM 包检测需要同时处理源码、package.json 元数据、安装脚本、依赖关系、入口文件以及包级结构信息 [10,13,14,15]。围绕恶意软件包检测这一目标，现有工作大体可以分为基于规则的方法、基于机器学习的方法以及基于大语言模型的方法 [8,10,13,14,15,16]。

### 7.1 基于规则的方法

基于规则的方法通常依赖预定义模式、黑名单、正则表达式或安全规则集合，对 JavaScript 源文件、package.json 安装脚本和敏感字符串进行匹配 [8,32,33]。这类方法实现简单、检测速度快，并且便于将已知攻击模式转化为可执行规则，因此常被用于工程化扫描和初步审计。
GuardDog [8] 是由 Datadog 开发的开源恶意软件包检测工具，可基于 Semgrep 和 YARA 规则扫描 npm、PyPI 等生态中的软件包，并对潜在恶意代码给出类型标记和位置提示。Microsoft Application Inspector [32] 和 OSS Detect Backdoor [33] 也采用规则或模式匹配方式识别高风险 API、可疑命令和潜在后门行为。这类工具的优势在于部署成本低、规则可扩展、结果较易解释，适合快速定位已知恶意模式。
然而，规则方法的表达能力受限于人工编写的模式集合。面对变量名改写、字符串编码、API 调用伪装、动态加载和多阶段载荷等变种时，固定规则容易漏报；而当规则过于宽泛时，又容易将良性包中的正常加密、压缩、构建脚本或安装脚本误判为恶意行为。因此，规则方法虽然适合高效过滤和辅助审计，但难以单独应对快速演化的恶意 NPM 包。

### 7.2 基于机器学习的方法

基于机器学习的方法通过提取静态特征、行为特征或包级元数据，并训练分类器完成恶意性判断 [10,11,12,13,15]。与纯规则匹配相比，这类方法能够学习多种特征之间的组合关系，对未知样本具有更好的泛化潜力。
Sejfia 等人提出 Amalfi [10]，用于自动检测恶意 npm 包。该系统提取单版本与多版本特征，包括基于 Tree-sitter 的 JavaScript/TypeScript AST 特征、package.json 安装脚本、文件熵、版本更新时间间隔和依赖语义版本信息，并结合决策树、朴素贝叶斯和一类支持向量机进行分类。Amalfi 还引入复现器与克隆检测器，以辅助减少误报和识别重复恶意包。该方法具有较高效率，但其特征主要来自语法和包版本信息，对深层语义、相似但非完全相同的变种包以及复杂混淆代码的刻画仍然有限。
Yu 等人提出 Maltracker [11]，利用敏感 API、程序依赖图和图嵌入跟踪恶意 npm 包。该方法基于预定义敏感 API 构建调用图，识别直接或间接调用敏感 API 的可疑函数，并为可疑函数构建程序依赖图；随后通过社区检测和 Node2Vec 图嵌入提取结构特征。Maltracker 能够较细粒度地定位可疑代码片段，但其分析过程依赖静态调用图和依赖图构建，面对 JavaScript 动态特性、混淆代码和大型包时可能产生较高分析成本。
Ladisa 等人 [12] 研究了跨语言恶意软件包检测问题，面向 NPM 和 PyPI 提取语言无关特征，并使用 Decision Tree、Random Forest 和 eXtreme Gradient Boosting 等模型进行分类。该工作强调安装钩子、代码混淆、敏感字符串、代码结构和包结构等跨生态特征，具有较好的可迁移性。不过，由于语言无关特征通常较为抽象，该类方法可能难以捕获 JavaScript/NPM 生态中特有的安装脚本、入口字段和依赖混淆语义。
Cheng 等人提出 DONAPI [13]，结合静态分析与动态分析检测恶意 npm 包。该系统通过代码依赖重构模拟安装和导入阶段的执行路径，提取入口文件并合并相关代码，同时结合恶意 shell 命令检测、混淆代码检测、静态标识符分析、动态行为提取和分层分类器进行判断。Zhang 等人提出 Maldet [34]，结合恶意行为模式库、攻击向量特征和补充检测器，以降低恶意 npm 包检测中的漏报。这类系统化方法提升了检测覆盖面，但也进一步增加了分析复杂度和工程成本。
Wang 等人提出 MalPacDetector [15]，利用大语言模型辅助识别恶意代码片段并生成特征，从而减少完全依赖人工专家定义特征的问题。该工作还构建了 MalnpmDB 基准数据集，包含多类恶意 NPM 包与良性包，为后续研究提供了更系统的评测基础。与传统机器学习方法相比，MalPacDetector 将大语言模型引入特征构建过程，提高了特征更新的灵活性；但其检测能力仍依赖生成特征与后续分类器的质量，且对 package.json 中供应链元数据风险的单独建模仍有进一步扩展空间。

### 7.3 基于大语言模型的方法

大语言模型具备较强的代码理解、自然语言解释和上下文推理能力，因此近年来被用于恶意代码识别、行为解释和安全特征生成 [14,15,16]。与传统静态分析相比，大语言模型更擅长综合代码片段、命令含义和上下文描述给出语义判断；但在包级批量检测场景中，模型调用成本、上下文长度限制和输出稳定性仍是主要约束。
Zahan 等人提出 SecurityAI [16]，将 npm 包拆分和筛选后输入大语言模型，并通过提示工程辅助判断包是否恶意。该工作展示了大语言模型在恶意代码语义分析中的潜力，但也指出了数据集偏差、重复攻击样本、输出不确定性和大规模分析成本等问题。当软件包文件数量较多或代码规模较大时，直接调用大语言模型分析全量源码会带来较高时间与经济开销。
Huang 等人提出 SpiderScan [14]，基于图的行为建模与匹配检测恶意 NPM 包。SpiderScan 包含可疑行为提取器、脚本分析器、混淆检测器、恶意性检测器和恶意性验证器等组件。其中，脚本分析器分析 package.json 文件以提取安装阶段和导入阶段入口，并利用大语言模型判断安装阶段 shell 命令是否恶意；恶意性验证器则在部分易误报场景中结合动态分析与大语言模型进行确认。该方法能够定位恶意代码位置并降低误报，但其 LLM 使用重点主要集中在安装命令与验证阶段，对包名、版本、依赖字段以及更广泛 package.json 元数据风险的利用仍有扩展空间。
此外，已有工作也尝试将行为序列抽象与预训练语言模型结合，用于跨生态恶意软件包检测 [9]。这类方法通常先通过静态分析提取语言无关行为特征，再根据执行可能性和执行顺序组织为行为序列，最后由模型判断软件包是否恶意。行为序列建模提高了跨生态检测的一致性，但语言无关抽象也可能削弱对 NPM 特定入口机制、安装脚本和依赖配置风险的表达能力。

### 7.4 与本文工作的区别

综上，现有方法在效率、语义理解和鲁棒性之间各有取舍 [8,10,13,14,15,16]。规则方法高效且可解释，但难以覆盖未知变种；机器学习方法能够融合多类特征，但依赖特征设计质量，且对混淆和供应链元数据语义的表达不足；大语言模型方法提升了语义理解能力，但若直接用于全量源码分析，会受到成本和稳定性的限制。
与上述工作不同，MalnpmDetective 将大语言模型限定在 package.json 层面的高价值语义分析任务中，以较低成本提取安装脚本、入口字段、包名、版本和依赖配置中的供应链风险；源码侧则将 coding agent 的完整包审计能力用于离线特征发现，辅助形成恶意行为报告、跨样本模式归纳和候选特征线索，而不是在检测阶段持续调用 agent 分析全包。直接全包级 LLM 检测在大规模批量场景中仍面临成本和时延问题，尤其当软件包包含大量文件时，持续调用模型会产生较高 token 开销和响应延迟 [16]。因此，本文在线检测阶段通过 MalPacDetector 基础静态特征、API 行为计数、混淆模式特征、包级结构特征和监督式分类器完成可扩展的包级检测。本文还进一步引入面向 JavaScript/TypeScript 的语义保持对抗样本生成模块，用于评估检测器面对代码变种时的鲁棒性。该设计使 MalnpmDetective 不依赖单一规则或单一模型，而是通过多源证据融合覆盖恶意 NPM 包的不同攻击面。

表 10 从检测粒度、LLM 使用方式、元数据建模、结构特征和鲁棒性评估等维度概括了本文与代表性工作的差异。MalPacDetector、SpiderScan 与本文分别覆盖恶意 NPM 包检测中的不同技术问题：MalPacDetector 关注如何用 LLM 从恶意源码片段中发现行为特征，SpiderScan 关注如何用行为图建模和匹配可疑行为，本文关注如何把 package.json 中的供应链语义、源码中的可计数行为、混淆形态和包级结构统一映射到稳定的特征向量，并检验这种融合表示在包族隔离和代码变换条件下是否仍然有效。三者的主要输入、LLM 角色、输出表示和评估重点并不相同。

表 10 与代表性恶意 NPM 包检测工作的对比

| 方法            | 主要检测对象           | LLM 使用方式                                                                            | package.json 多字段语义                              | 源码/行为建模                  | 包级结构特征                   | 代码变换鲁棒性评估                    |
| --------------- | ---------------------- | --------------------------------------------------------------------------------------- | ---------------------------------------------------- | ------------------------------ | ------------------------------ | ------------------------------------- |
| AMALFI          | 包版本与发布工件       | 不使用 LLM                                                                              | 使用安装脚本和部分元数据                             | 轻量语法与版本特征             | 部分使用                       | 未系统评估                            |
| DONAPI          | 安装与导入阶段行为     | 不使用 LLM                                                                              | 主要用于入口和脚本定位                               | 行为序列、静态与动态分析       | 有限使用                       | 未系统评估                            |
| SpiderScan      | 可疑行为图             | 分析安装脚本命令，并在部分场景辅助确认恶意性                                            | 关注安装/导入入口和脚本                              | 图行为建模与匹配               | 非核心                         | 未以语义保持变换为核心评估            |
| MalPacDetector  | 恶意源码片段与行为特征 | 面向恶意源码片段，自动总结恶意行为特征                                                  | package.json 主要作为包含脚本的输入文件之一          | LLM 辅助源码行为特征生成与分类 | 非核心                         | 未系统评估                            |
| MalnpmDetective | 包级多源证据           | LLM 仅面向 package.json 多字段组合风险；coding agent 只用于离线特征发现，不进入检测阶段 | 显式建模包名、版本、依赖、入口、脚本和描述等组合风险 | 确定性 AST/API 计数与混淆模式  | 显式统计扩展名分布和语法健壮性 | 使用 JS/TS 语义保持对抗样本评估与增强 |

相对于 MalPacDetector [15]，本文的主要增量体现在 LLM 的任务边界和证据融合方式。MalPacDetector 的 LLM 过程面向恶意源码片段，目标是自动总结恶意行为特征；MalnpmDetective 的 LLM 过程面向 package.json，目标是把供应链元数据中的组合风险压缩为固定字段。检测阶段中，MalnpmDetective 依赖确定性特征提取器和监督式分类器融合多源证据。这一边界降低了包级批量检测中的上下文成本，也使 package.json 语义特征可以通过 RQ2 的单独特征实验、去除实验、分布统计和 grouped split 进行独立检验。

相对于 SpiderScan [14]，本文采用更轻量的特征向量表示。SpiderScan 通过图表示保留控制流和数据依赖关系，适合定位和确认具体恶意行为；MalnpmDetective 则将 MalPacDetector 基础静态特征、package.json 语义、API 行为强度、混淆痕迹和包级结构组织到同一分类器中联合建模。本文的对抗样本实验进一步评估这种包级表示面对语义保持代码变换时的稳定性。

## 8 结论与未来工作 Conclusion and Future Work

本文围绕恶意 NPM 包检测问题，设计并实现了 MalnpmDetective。该系统通过 LLM 驱动的 package.json 语义分析、AST/API 行为计数与包级静态特征提取、特征向量分类以及对抗样本生成等模块，构建了一条面向软件供应链安全场景的多阶段检测流水线。实验结果表明，融合 MalPacDetector 基础静态特征、package.json 语义、API 行为统计、混淆模式与包级结构后，系统在清洗后的 MalnpmDB 数据集内部评估、困难样本增强评估和 package-name/version grouped split 中保持较高检测性能，并在 MalTracker 外部恶意查询集上保持较低漏报率、在 TopDownload-Benign 上保持较低误报率；外部消融进一步显示完整模型并非仅依赖 package.json 语义特征，同时该特征组的外部增益会受到查询集分布影响。分类器对照实验进一步说明，相同特征向量在 Random Forest、TabPFN 和 XGBoost 上均能取得接近结果，本文主要贡献来自包级多源证据表示而非某一个特定分类器。

本文工作的意义主要体现在两个方面。一方面，实验结果表明 package.json 语义、MalPacDetector 基础静态特征、API 行为计数、混淆模式与包级结构之间具有互补性；另一方面，实验结果表明语义保持的恶意样本变换能够作为评估检测器召回稳定性的有效补充，用于观察模型在若干代码表面形态扰动下是否仍能识别恶意变体。

未来工作可从以下几个方向继续推进。第一，在真实 NPM 生态中部署 MalnpmDetective，持续评估其在新发布包、良性构建脚本、真实混淆代码和新型攻击活动中的检测效果。第二，扩展对抗样本生成策略，引入更复杂的数据流改写、跨文件载荷拆分与第三方依赖伪装，以更接近真实攻击者的规避方式。第三，将本文方法推广到 PyPI、RubyGems 等其他软件包生态，探索更具通用性的跨语言恶意包检测框架。

## 参考文献

[1] N. Zahan, T. Zimmermann, P. Godefroid, B. Murphy, C. Maddila, and L. Williams, “What are weak links in the npm supply chain?,” in Proc. IEEE/ACM 44th Int. Conf. Softw. Engineering: Softw. Eng. Pract. (ICSESEIP), Pittsburgh, PA, USA, May 2022, pp. 331–340.

[2] Markus Zimmermann, Cristian-Alexandru Staicu, Cam Tenny, Michael Pradel. Small World with High Risks: A Study of Security Threats in the npm Ecosystem[C]//Proceedings of the 28th USENIX Security Symposium. 2019: 995-1010.

[3] Piergiorgio Ladisa, Henrik Plate, Matias Martinez, Olivier Barais. SoK: Taxonomy of Attacks on Open-Source Software Supply Chains[C]//Proceedings of the 2023 IEEE Symposium on Security and Privacy. 2023: 1509-1526. https://doi.org/10.1109/SP46215.2023.10179304.

[4] Marc Ohm, Henrik Plate, Arnold Sykosch, Michael Meier. Backstabber's Knife Collection: A Review of Open Source Software Supply Chain Attacks[C]//Proceedings of the 17th International Conference on Detection of Intrusions and Malware, and Vulnerability Assessment (DIMVA). 2020: 23-43. https://doi.org/10.1007/978-3-030-52683-2_2.

[5] Ruian Duan, Omar Alrawi, Ranjita Pai Kasturi, Ryan Elder, Brendan Saltaformaggio, Wenke Lee. Towards Measuring Supply Chain Attacks on Package Managers for Interpreted Languages[C]//Proceedings of the Network and Distributed System Security Symposium (NDSS). 2021. https://doi.org/10.14722/ndss.2021.23055.

[6] Nx Team. S1ngularity: What Happened, How We Responded, What We Learned[EB/OL]. Nx Blog, 2025. Available: https://nx.dev/blog/s1ngularity-postmortem.

[7] Microsoft Threat Intelligence and Microsoft Defender Security Research Team. Mitigating the Axios npm Supply Chain Compromise[EB/OL]. Microsoft Security Blog, 2026. Available: https://www.microsoft.com/en-us/security/blog/2026/04/01/mitigating-the-axios-npm-supply-chain-compromise/.

[8] DataDog. GuardDog[EB/OL]. GitHub repository. Available: https://github.com/DataDog/guarddog.

[9] Junan Zhang, Kaifeng Huang, Yiheng Huang, Bihuan Chen, Ruisi Wang, Chong Wang, Xin Peng. Killing Two Birds with One Stone: Malicious Package Detection in NPM and PyPI using a Single Model of Malicious Behavior Sequence[J]. ACM Transactions on Software Engineering and Methodology, 2025, 34(4): Article 104. https://doi.org/10.1145/3705304.

[10] Adriana Sejfia, Max Schäfer. Practical Automated Detection of Malicious npm Packages[C]//Proceedings of the 44th International Conference on Software Engineering. 2022: 1681-1693. https://doi.org/10.1145/3510003.3510104.

[11] Zeliang Yu, Ming Wen, Xiaochen Guo, Hai Jin. Maltracker: A Fine-Grained NPM Malware Tracker Copiloted by LLM-Enhanced Dataset[C]//Proceedings of the 33rd ACM SIGSOFT International Symposium on Software Testing and Analysis. 2024: 1759-1771. https://doi.org/10.1145/3650212.3680397.

[12] Piergiorgio Ladisa, Serena Elisa Ponta, Nicola Ronzoni, Matias Martinez, Olivier Barais. On the Feasibility of Cross-Language Detection of Malicious Packages in npm and PyPI[C]//Annual Computer Security Applications Conference. 2023. https://doi.org/10.1145/3627106.3627138.

[13] Cheng Huang, Nannan Wang, Ziyan Wang, Siqi Sun, Lingzi Li, Junren Chen, Qianchong Zhao, Jiaxuan Han, Zhen Yang, Lei Shi. DONAPI: Malicious NPM Packages Detector using Behavior Sequence Knowledge Mapping[EB/OL]. arXiv preprint arXiv:2409.12773, 2024.

[14] Yiheng Huang, Ruisi Wang, Wen Zheng, Zhuotong Zhou, Susheng Wu, Shulin Ke, Bihuan Chen, Shan Gao, Xin Peng. SpiderScan: Practical Detection of Malicious NPM Packages Based on Graph-Based Behavior Modeling and Matching[C]//Proceedings of the 39th IEEE/ACM International Conference on Automated Software Engineering. 2024: 1146-1158. https://doi.org/10.1145/3691620.3695492.

[15] Jian Wang, Zhen Li, Jixiang Qu, Deqing Zou, Shouhuai Xu, Ziteng Xu, Zhenwei Wang, Hai Jin. MalPacDetector: An LLM-Based Malicious NPM Package Detector[J]. IEEE Transactions on Information Forensics and Security, 2025, 20: 6279-6294. https://doi.org/10.1109/TIFS.2025.3580336.

[16] Nusrat Zahan, Philipp Burckhardt, Mikola Lysenko, Feross Aboukhadijeh, Laurie Williams. Shifting the Lens: Detecting Malicious npm Packages using Large Language Models[EB/OL]. arXiv preprint arXiv:2403.12196, 2024.

[17] Pengfei Liu, Weizhe Yuan, Jinlan Fu, Zhengbao Jiang, Hiroaki Hayashi, Graham Neubig. Pre-train, Prompt, and Predict: A Systematic Survey of Prompting Methods in Natural Language Processing[J]. ACM Computing Surveys, 2023, 55(9): 1-35. https://doi.org/10.1145/3560815.

[18] Sander Schulhoff, Michael Ilie, Nishant Balepur, Konstantine Kahadze, Amanda Liu, Chenglei Si, Yinheng Li, Aayush Gupta, HyoJung Han, et al. The Prompt Report: A Systematic Survey of Prompting Techniques[EB/OL]. arXiv preprint arXiv:2406.06608, 2024. https://doi.org/10.48550/arXiv.2406.06608.

[19] Kunlun Ren, Weizhong Qiang, Yueming Wu, Yi Zhou, Deqing Zou, Hai Jin. An Empirical Study on the Effects of Obfuscation on Static Machine Learning-based Malicious JavaScript Detectors[C]//Proceedings of the 32nd ACM SIGSOFT International Symposium on Software Testing and Analysis. 2023: 1420-1432. https://doi.org/10.1145/3597926.3598146.

[20] Shradha Neupane, Grant Holmes, Elizabeth Wyss, Drew Davidson, Lorenzo De Carli. Beyond Typosquatting: An In-depth Look at Package Confusion[C]//Proceedings of the 32nd USENIX Security Symposium. 2023: 3439-3456.

[21] Wenxin Jiang, Berk Cakar, Mikola Lysenko, James C. Davis. Detecting Active and Stealthy Typosquatting Threats in Package Registries[EB/OL]. arXiv preprint arXiv:2502.20528, 2025. https://arxiv.org/abs/2502.20528.

[22] npm. package.json: scripts and Lifecycle Scripts[EB/OL]. npm Documentation. Available: https://docs.npmjs.com/cli/v10/using-npm/scripts; https://docs.npmjs.com/cli/v10/configuring-npm/package-json.

[23] Biagio Montaruli, Luca Compagna, Serena Elisa Ponta, Davide Balzarotti. One Detector Fits All: Robust and Adaptive Detection of Malicious Packages from PyPI to Enterprises[EB/OL]. arXiv preprint arXiv:2512.04338, 2025.

[24] Leo Breiman. Random Forests[J]. Machine Learning, 2001, 45(1): 5-32. https://doi.org/10.1023/A:1010933404324.

[25] Tianqi Chen, Carlos Guestrin. XGBoost: A Scalable Tree Boosting System[C]//Proceedings of the 22nd ACM SIGKDD International Conference on Knowledge Discovery and Data Mining. 2016: 785-794. https://doi.org/10.1145/2939672.2939785.

[26] Noah Hollmann, Samuel Müller, Katharina Eggensperger, Frank Hutter. TabPFN: A Transformer That Solves Small Tabular Classification Problems in a Second[C]//Proceedings of the International Conference on Learning Representations. 2023.

[27] Terser. Terser: JavaScript Parser, Mangler and Compressor Toolkit for ES6+[EB/OL]. GitHub repository. Available: https://github.com/terser/terser.

[28] Webpack. Production Mode and Source Maps[EB/OL]. Webpack Documentation. Available: https://webpack.js.org/guides/production/; https://webpack.js.org/configuration/devtool/.

[29] Evan Wallace. esbuild Documentation: Bundling, Minification, and Source Maps[EB/OL]. Available: https://esbuild.github.io/.

[30] Charlie Curtsinger, Benjamin Livshits, Benjamin Zorn, Christian Seifert. ZOZZLE: Fast and Precise In-Browser JavaScript Malware Detection[C]//Proceedings of the 20th USENIX Security Symposium. 2011.

[31] Konrad Rieck, Tammo Krueger, Andreas Dewald. Cujo: Efficient Detection and Prevention of Drive-by-Download Attacks[C]//Proceedings of the 26th Annual Computer Security Applications Conference. 2010: 31-39. https://doi.org/10.1145/1920261.1920267.

[32] Microsoft. Application Inspector[EB/OL]. GitHub repository. Available: https://github.com/microsoft/ApplicationInspector.

[33] Microsoft. OSS Detect Backdoor[EB/OL]. OSSGadget Wiki. Available: https://github.com/microsoft/OSSGadget/wiki/OSS-Detect-Backdoor.

[34] Yu Zhang, Haipeng Qu, Lingyun Ying, Linghui Wang. Maldet: An Automated Malicious npm Package Detector Based on Behavior Characteristics and Attack Vectors[C]//Proceedings of the 2024 IEEE International Conference on Trust, Security and Privacy in Computing and Communications. 2024: 1942-1947. https://doi.org/10.1109/TrustCom63139.2024.00269.
