# MalnpmDetective: Multi-Source Evidence Fusion for Robust Malicious NPM Package Detection

## 摘要

NPM 生态已成为现代 JavaScript 软件供应链的重要基础设施，也成为攻击者传播恶意包、实施依赖混淆和隐藏恶意载荷的高价值目标。现有恶意 NPM 包检测方法通常依赖人工定义的敏感 API、规则匹配或单一代码视角，难以同时利用 package.json 元数据、源码静态行为、混淆模式和包级结构信息。本文提出 MalnpmDetective，一种面向恶意 NPM 包检测的多源证据融合框架。该框架首先利用 zero-shot Chain-of-Thought 提示的大语言模型对 package.json 进行元数据风险分析，提取安装脚本、入口字段、包名、版本号和依赖声明中的供应链风险信号；随后通过离线 coding-agent 辅助审计归纳恶意包中的可迁移行为共性，并将其固化为确定性的 AST/API 行为计数、混淆模式和包级结构特征提取器；最后使用监督式分类器对特征向量进行恶意性判别。基于 MalnpmDB 及其对抗变换扩展数据集的实验结果表明，MalnpmDetective 在完整特征设置下取得约 0.986 至 0.989 的 F1-score；其中 Random Forest、TabPFN 和 XGBoost 在相同 142 维特征向量上表现接近，说明性能主要来自多源包级特征表示而非单一分类器选择。在 3256 个语义保持对抗查询样本中，完整模型将 3035 个样本判定为恶意。消融实验进一步显示，MalPacDetector 基础静态特征、API 行为计数、package.json 语义特征、混淆模式和包级结构特征均对检测性能具有贡献。本文结果表明，将元数据语义分析、包级静态特征和对抗样本评估结合起来，有助于提升恶意 NPM 包检测的有效性与对代码变换的适应能力；同时，当前评估仍主要基于 MalnpmDB、包名/版本分组交叉验证和恶意样本变换，外部未知样本与更系统的良性混淆场景仍有待进一步扩展。

**关键词：** 恶意 NPM 包检测；软件供应链安全；大语言模型；静态分析；对抗样本；特征融合；包级特征

## 1 引言 Introduction

随着开源软件生态的快速发展，软件包注册库已经成为现代软件供应链的重要基础设施。Node Package Manager（NPM）作为 JavaScript/Node.js 生态中最主要的软件包管理平台，承担着 JavaScript 包的发布、分发、安装和依赖解析任务。NPM 包中不仅包含源代码，也包含 package.json 等描述依赖关系、入口文件和安装脚本的元数据。由于 JavaScript 被广泛应用于 Web、移动端与服务端开发，NPM 托管的软件包数量已超过 200 万[1,4]，其庞大的生态规模使其成为攻击者传播恶意代码、实施依赖混淆和污染软件供应链的重要目标[5,6]。
近年来，NPM 供应链攻击的频率与复杂性显著上升，真实事件充分表明恶意包能够对开发者、企业系统及终端用户造成严重、多层次影响。例如，2025 年 8 月的 Nx “s1ngularity”攻击中，攻击者利用 CI/CD 配置缺陷窃取发布令牌，并向 Nx 相关 npm 包注入凭证窃取载荷，导致大量开发者密钥和私有仓库暴露[2]。2026 年 3 月的 Axios 妥协则进一步证明了高流行基础库的脆弱性：维护者账号被劫持后，攻击者发布恶意版本并引入隐藏依赖，在安装阶段部署跨平台远程访问木马，可能造成持久化后门和数据泄露[3]。这些案例共同说明，NPM 恶意包不仅影响单个开发者，还可通过依赖链快速波及企业生产系统和最终用户，凸显了加强供应链安全治理的紧迫性。
现有针对恶意 NPM 包的检测研究大致可以分为三类：基于规则的方法、基于机器学习的方法，以及基于大语言模型的方法。基于规则的方法通常依赖 Semgrep、YARA 或正则表达式匹配可疑 API、命令字符串和已知恶意模式[11]，具有实现简单、速度较快的优点，但会对规则外的恶意行为产生漏报，并且通常有较高误报率。基于机器学习的方法通过提取特征、代码片段、控制流、数据流、行为图或行为序列来建模恶意行为[7,14,15,16,17,18,19]，并使用分类器或聚类方法识别恶意包，其效果高度依赖特征质量；当攻击者采用混淆、动态加载和跨文件触发等技术时，这些建模方案往往会出现性能下降。近年来，也有工作尝试利用大语言模型和思维链等提示技术检测恶意性[20]，但由于 NPM 包没有严格大小限制，直接对完整包或大量源码片段调用大语言模型会带来较高时间与算力成本，难以满足大规模批量检测需求。
概括而言，现有恶意 NPM 包检测工具面临以下局限性。

1. 现有工具对 package.json 的利用仍以脚本入口或少量元数据字段为主，缺少对多字段供应链语义的显式建模。已有方法能够分析安装脚本、入口文件、敏感 API 或恶意源码片段 [14,17,18,19]，但较少把包名、版本号、依赖声明、描述信息、入口配置和脚本字段之间的组合关系整合为可复用、可消融检验的包级语义特征。因此，对于依赖混淆、仿冒命名、异常版本号、自引用依赖和静默安装脚本共同构成风险的样本，单独依赖源码行为或脚本入口会遗漏部分供应链层面的全局证据。
2. 现有静态特征对源码行为强度和包结构组成之间的互补关系刻画不足。已有工作广泛使用敏感 API、库函数导入、可疑字符串、URL 正则匹配、行为图或行为序列等特征 [14,17,18,19]，能够覆盖网络通信、文件读写、动态执行和子进程调用等高风险能力；但这些信号往往以布尔规则或单一行为视角出现，缺少对 API 调用强度、API 计数分布以及包文件后缀组成的统一包级建模。对于同时存在少量高风险调用、异常二进制/脚本资源和解析失败信号的恶意包，单一 API 列表或单一结构视角难以充分表达其攻击面。
3. 对代码混淆、代码变换等对抗手段的鲁棒性仍然不足。恶意 NPM 包常通过字符串编码、标识符重命名、动态属性访问、无效代码注入和多层包装等方式改变代码表面形态，以规避基于规则或静态学习的检测器。现有研究表明，混淆会显著影响静态机器学习 JavaScript 恶意检测器的效果[10]；与此同时，传统混淆检测器通常只能判断代码是否存在混淆，而难以区分良性构建/压缩/保护性混淆与真正服务于恶意行为隐藏的混淆。因此，仅检测“是否混淆”并不足以支撑恶意包判定，检测器还需要更细粒度地刻画混淆模式，并系统评估自身面对语义保持代码变换时的稳定性。

为解决上述局限性，本文提出 MalnpmDetective，一种面向恶意 NPM 包检测的分层证据融合框架。MalnpmDetective 将语义分析、静态特征建模与鲁棒性评估分别放置在不同层级：首先，系统利用 LLM 对 package.json 中高语义密度的供应链元数据进行结构化风险分析，提取安装脚本、入口配置、依赖声明、包名和描述信息中的全局恶意性证据；其次，在离线特征设计阶段，本文借助 coding agent 辅助归纳恶意 NPM 包的代码结构、依赖关系、入口路径和真实行为模式，并将这些分析结果固化为可自动执行的 AST/API 行为计数与包级结构特征提取器；最后，检测阶段运行 package.json 元数据风险分析器和确定性静态特征提取器，并通过监督式分类器融合多源特征完成包级恶意性判别。同时，本文提取细粒度混淆模式并利用语义保持的 JavaScript/TypeScript 对抗样本生成机制评估模型在代码变换场景下的鲁棒性。
本文采用与已有 LLM 驱动检测工作不同的任务分工 [18,19,20]。MalnpmDetective 将 LLM 限定在 package.json 这一高语义密度、低上下文成本的元数据层，用于生成可复用的结构化供应链风险特征；源码侧和包结构侧则使用 MalPacDetector 基础静态特征、API 行为计数和包级结构特征进行补足，并在鲁棒性分析中进一步引入细粒度混淆模式。这样的设计使本文的核心问题从“LLM 能否发现恶意代码片段”转向“package.json 语义、源码行为、包结构和代码变换鲁棒性能否在统一特征向量表示中形成互补证据”。
本文的主要贡献如下。

1. 我们提出 MalnpmDetective，一种面向恶意 NPM 包检测的多阶段证据融合框架。该框架联合建模 package.json 元数据语义、JavaScript/TypeScript 源码静态行为、混淆模式和包级文件结构，并将不同来源的证据统一转化为包级特征表示。与已有侧重源码片段 LLM 特征生成或行为图匹配的方法不同 [18,19]，本文将 package.json 多字段组合风险作为独立语义特征层，并与确定性源码和包结构特征融合，从而补足现有方法对供应链元数据证据利用不足的问题。
2. 我们设计一种面向 JavaScript/TypeScript 代码变换的鲁棒性评估机制。该机制通过语义保持的代码变换和代码混淆技术构造对抗软件包数据集，用于评估检测器面对代码形态扰动时的稳定性；同时将漏报对抗样本作为困难样本增强来源，用于检验模型能否修复部分检测盲点。
3. 我们基于清洗后的 MalnpmDB 及其语义保持对抗变换样本评估 MalnpmDetective 和现有开源可用检测器的有效性。实验结果表明，MalnpmDetective 在统一清洗后的 MalnpmDB 上优于可复现基线；进一步的分类器对照显示，Random Forest、TabPFN 和 XGBoost 在相同特征向量上的 F1 分数均接近 0.99，表明性能提升主要来自 MalPacDetector 基础静态特征、package.json 语义、API 行为计数、混淆模式和包级结构特征的互补表示，而非某一个特定分类器。

## 2 背景与动机 Background and Motivation

本节介绍恶意 NPM 包的结构特点、供应链元数据风险、静态特征构建挑战以及代码变换带来的鲁棒性问题。

### 2.1 NPM 包级结构与特征来源

一个 NPM 包通常由 package.json、JavaScript/TypeScript 源文件、说明文件、依赖声明和其他资源文件组成。与单个 JavaScript 文件不同，NPM 包的安全风险并不只存在于某一段源码中，而是分布在元数据、源码行为和包级文件组成之间。package.json 描述包名、版本、依赖、入口文件和安装脚本，是连接供应链元数据与运行行为的关键文件；JavaScript/TypeScript 源文件承载具体 API 调用、模块导入、动态执行和潜在混淆逻辑；整个包目录的文件后缀分布、二进制/脚本资源和语法解析状态则反映包级结构特征。

图 1 典型 NPM 包结构与包级特征来源

![npm_package_structure_features.drawio](E:\Chrome下载文件\npm_package_structure_features.drawio.png)

如图 1 所示，NPM 包天然提供了多层次检测信号。package.json 中的 scripts、main、bin、exports、name、version 和 dependencies 等字段可用于刻画安装入口、导入入口和供应链伪装风险；JS/TS 源码文件中的函数调用、库导入和字符串形态可用于提取 API 行为特征和混淆模式特征；包目录中的文件扩展名、可执行资源、Shell/PowerShell 脚本和解析失败情况则可进一步补充包级结构证据。因此，恶意 NPM 包检测需要从完整软件包出发，而不是只分析单个源码文件或单个安装脚本。基于这一结构特点，2.2 节进一步讨论 package.json 元数据组合关系，2.3 节讨论源码 API 行为与包级结构特征，2.4 节讨论源码混淆特征和代码变换评估。

### 2.2 Motivation 1: 恶意 NPM 包的供应链风险往往由 package.json 中多个元数据字段共同体现。

NPM 包不同于单个 JavaScript 文件，其传播、安装和导入都依赖包级配置。Typosquatting 需要借助相似包名诱导误安装，Dependency Confusion 常通过异常版本号或公开注册表中的同名包影响依赖解析，安装阶段攻击则通常由 scripts 字段触发。因此，package.json 不是附属说明文件，而是 NPM 攻击面的组成部分。

图 2 展示了恶意包 xdefi-distribution-rewards 的 package.json 片段。该包声明了异常版本号 99.9.9，并在 preinstall、postinstall 和 start 中都执行同一个入口文件 index.js。与此同时，它的包名带有 XDEFI 相关语义，依赖字段中还同时出现 request 与 requests 这类容易造成混淆的依赖名称。换言之，该样本的风险并不来自单一字段，而是由包名、版本号、安装脚本和依赖声明之间的组合关系共同构成。

图 2 xdefi-distribution-rewards 的 package.json 元数据风险

```json
{
  "name": "xdefi-distribution-rewards",
  "version": "99.9.9",
  "main": "index.js",
  "scripts": {
    "postinstall": "node index.js --save-prod",
    "preinstall": "node index.js --save-prod",
    "start": "node index.js --save-prod"
  },
  "Dependencies": {
    "request": "^2.88.2"
  },
  "dependencies": {
    "requests": "^0.3.0"
  }
}
```

已有工作已经说明，分析安装脚本和入口字段有助于定位 NPM 包的安装阶段和导入阶段攻击入口 [17,18]。例如，SpiderScan 提取 package.json 中的安装脚本和入口文件，并利用大语言模型判断安装阶段 shell 命令是否恶意 [18]。然而，如果检测过程主要围绕 scripts、main、bin 或 exports 等触发入口展开，就容易把 package.json 简化为“入口发现文件”，而较少建模包名仿冒、异常版本、可疑依赖和描述信息之间的供应链语义。基于这一动机，本文在 3.1 节进一步讨论如何对完整 package.json 进行多字段元数据风险分析，使包级配置中的组合关系能够进入后续检测过程。

### 2.3 Motivation 2: 恶意行为常由多个普通 API 调用组合完成，单个敏感 API 标记难以完整表达攻击链。

现有检测器通常利用敏感 API、库函数导入、可疑字符串、URL 正则匹配、AST 结构、程序依赖图、行为图或行为序列刻画恶意行为 [14,15,16,17,18,19]。这些方法已经能够覆盖命令执行、文件读写、网络通信、动态代码执行和编码解码等高风险行为；但真实 NPM 包中的恶意逻辑往往分布在多个文件、多个 API 类型和包级结构之间，需要在包级别观察行为组合。

图 3 给出了 xdefi-distribution-rewards 入口文件中的核心代码。该代码首先导入 os、fs 和 requests，然后读取主机名、平台、用户信息和当前工作目录；随后将这些信息序列化并编码为 Base64，通过 HTTP 请求发送到外部域名；最后写入本地文件作为执行痕迹。这个过程没有显式调用 child_process，也没有直接执行 shell 命令，但仍然形成了“收集环境信息、编码数据、外连发送、写入文件”的完整行为链。

图 3 xdefi-distribution-rewards 的源码行为片段

```javascript
var os = require("os")
const request = require("requests")
var fs = require("fs")

var hostname = os.hostname()
var type = os.platform()
var userInfo = os.userInfo()
var currentPath = process.cwd()
let host = "eoto6j4r3ne7bkk.m.pipedream.net"
let company = "Xdefi"
let packages = "xdefi-distribution-rewards"

fs.writeFile("locatethisfileforpoc", "execution achieved", function (err) {
  if (err) throw err
})

var buff = Buffer.from(JSON.stringify([
  hostname, type, userInfo, currentPath
])).toString("base64")
request(`http://${host}/?${company}:${packages}=${buff}`, () => {})
```

这类样本说明，传统静态检测中的“敏感 API 是否出现”并不总是足够。基于规则的工具更容易捕获显式的 child_process、eval、硬编码 IP、危险 shell 命令或已知恶意字符串；而图 3 中的恶意意图来自 os、fs、Buffer 和 HTTP 请求之间的组合关系，单个调用本身未必构成高置信规则。学习型方法如果主要使用粗粒度布尔标记或少量源码片段表示，也难以区分“偶然使用一次编码函数”与“收集环境信息后编码并发送到外部地址”之间的行为差异。由此，恶意包检测不仅需要识别 API 类型，还需要在包级别组织调用强度、URL 形态、文件组成和解析状态等互补证据。基于这一动机，3.2 节进一步给出包级静态行为与结构特征提取器的设计。

### 2.4 Motivation 3: 恶意包可以通过混淆和代码变换隐藏语义，使依赖固定字符串或固定调用形式的检测方法失效。

攻击者可以将远程域名拆分为字符串数组，将关键属性改写为动态访问，将敏感字符串编码为 Base64 或十六进制形式，或者通过标识符重命名、无效代码注入和多层包装改变源码表面形态 [10,17,18,23]。这些技术既会留下可被静态分析捕获的混淆痕迹，也会削弱浅层规则和词法模式的稳定性。

图 4 展示了 ca-bucky-client 中的一段混淆逻辑。与 2.2 中的样本不同，该包的 package.json 配置较为普通，没有明显的安装生命周期脚本、仿冒命名或异常依赖线索；但其源码通过函数注释提取词语，再使用字符串切片、数组拼接和反转操作恢复隐藏字符串，并对 Base64 编码结果插入额外字符。该片段只是完整恶意逻辑的一部分，却已经体现出攻击者如何把关键语义拆散到注释、数组索引和字符串操作之中。

图 4 ca-bucky-client 的混淆逻辑片段

```javascript
function propValue(getter, prop) {
  return getter
    .toString()
    .split("\n")
    .filter((x) => x.trim().startsWith("//"))
    .map((x) => x.trim().split(" ").pop())[prop]
}

function type() {
  function propGetter(prop) {
    // 1. west
    // 2. question
    // 3. Ireland
    return propValue(propGetter, prop)
  }
  const idxs = [[2, 4], [0, 3], [1, 3]]
  return [0, 1, 2]
    .map((i) => propGetter(i).slice(idxs[i][0], idxs[i][1]))
    .reverse()
    .join("")
}

function asB64(buff) {
  var d = buff.toString("base64")
  return d.slice(0, 2) + "poo" + d.slice(2)
}
```

这类写法会削弱多种传统检测信号。对于 GuardDog 或 Semgrep/YARA 风格的规则，如果规则依赖稳定的字符串、固定属性名、显式 URL 或直接的方法调用，注释取词、字符串切片和数组拼接会让真实语义在源码表面被拆散。对于学习型静态检测器，如果输入主要来自词法 token、敏感 API 是否出现或短代码片段表示，动态恢复的方法名和被扰动的编码字符串也可能降低特征稳定性。与此同时，混淆本身并不等价于恶意：良性包也可能因为压缩、打包、性能优化或商业保护而包含混淆代码。因此，检测器既需要区分不同混淆模式，也需要评估模型在语义保持代码变换下的稳定性。

已有面向 PyPI 恶意包鲁棒检测的工作说明，对抗样本生成可以用于评估检测器在代码形态扰动下的稳定性 [23]。但 Python/PyPI 与 JavaScript/NPM 在语法结构、包元数据、安装机制和常见攻击载荷上均存在差异，相关变换不能直接迁移到 NPM 场景。基于这一动机，3.2 节进一步给出混淆模式的静态提取设计，3.4 节设计适配 JavaScript/TypeScript 语法的语义保持代码变换，用于生成对抗查询集，并将检测器在对抗查询集中漏报的恶意变体作为困难样本用于后续增强实验。

## 3 MalnpmDetective

为克服现有工具的局限性，本文提出恶意 NPM 包检测器 MalnpmDetective。该系统并非单一分类模型，而是一条由五类功能组件组成的检测流水线：LLM package.json 元数据风险分析器、AST/API 行为特征提取器、混淆模式提取器、包级结构提取器，以及特征向量分类与对抗样本评估模块。整体设计的目标是在保证可解释性的同时兼顾工程可落地性与批量检测效率。
系统工作流程如下。首先，元数据风险分析器对 package.json 中的安装脚本、入口字段、依赖项与元数据字段进行风险分析，提取安装阶段、导入阶段和供应链伪装相关的语义信号。随后，特征提取器对包内 JavaScript/TypeScript 源文件进行静态分析，提取 API 调用、混淆模式、文件扩展名分布等结构化特征。之后，系统将 package.json 语义特征与源码层静态特征进行融合，并统一输入监督式分类器完成包级恶意性判断。最后，为了提高模型对代码变种与规避手法的鲁棒性，本文构建了语义保持的对抗样本生成模块，对恶意样本进行自动化变换，并用于鲁棒性评估和数据集增强。
图 5 MalnpmDetective 整体方法框架

![MalnpmDetective 整体方法框架](E:\Desktop\MalnpmDetective\paper\figure\malnpmdetective_final.drawio (2).png)

### 3.1 基于 LLM 的 package.json 元数据风险分析器

MalnpmDetective 的第一部分是基于 LLM 的 package.json 元数据风险分析器。该模块对应 2.2 节提出的供应链元数据风险：恶意 NPM 包的风险可由包名、版本号、依赖声明、入口字段、描述信息和安装脚本之间的组合关系体现出来。已有方法如 SpiderScan 已经关注安装阶段和导入阶段入口，并利用 LLM 判断安装阶段 shell 命令是否恶意 [18]；本文在此基础上进一步扩大 package.json 的语义分析范围，将 SpiderScan 较少利用的包名、版本号、依赖关系、描述信息、binary、gypfile 和 config 等字段也纳入统一判断。
该模块承担元数据风险特征生成任务，利用 LLM 将 package.json 中的高语义密度字段转化为结构化特征。具体而言，元数据风险分析器将完整 package.json 作为输入，判断安装脚本是否可能触发可疑执行，包名和描述是否存在 Typosquatting 倾向，版本号与依赖声明是否体现 Dependency Confusion 或自引用依赖等异常模式，并将这些判断压缩为后续分类器可使用的结构化特征。最终进入特征表的字段包括 hasInstallScript、hasSuspiciousPackageJson、potentialTyposquattingPacName 和 packageJSONRiskScore。由此，LLM 的输出成为特征向量中的一组元数据语义信号，而不是最终的恶意/良性标签。

#### 3.1.1 package.json 语义特征选择

元数据风险分析器最终输出四个 package.json 语义特征：hasInstallScript、hasSuspiciousPackageJson、potentialTyposquattingPacName 和 packageJSONRiskScore。本文选择这四个字段的依据不是让 LLM 直接替代最终分类器，而是将 package.json 中最稳定、最容易批量复用的供应链风险线索压缩为固定维度的包级特征。

hasInstallScript 记录 package.json 是否包含 install、preinstall 或 postinstall 等安装生命周期脚本。该字段沿用 MalPacDetector 等已有工作对安装阶段触发点的关注 [19]，用于表示包是否具备安装即执行的入口条件。它本身不判定恶意，但为后续模型提供重要的触发面证据。

potentialTyposquattingPacName 是本文新增的 package.json 命名风险特征。Typosquatting 和 Dependency Confusion 往往需要结合包名、版本号、描述和依赖声明共同判断；LLM 的外部知识和语言相似性理解能力可以帮助识别当前包名是否与知名库、高频依赖或私有依赖命名模式高度相似，从而补充纯字符串规则难以稳定覆盖的供应链伪装线索。

packageJSONRiskScore 是本文新增的整体元数据风险评分。实现中，分析器按照 package_json_detector.py 中的提示规则，依据 package.json 中的脚本、入口、依赖、包名、版本、描述、binary、gypfile 和 config 等字段给出 0--10 的整数评分：低分对应正常配置或弱风险信号，中高分对应需要关注的可疑组合，高分对应高度可疑的安装执行、下载载荷、数据外传、命令执行、依赖混淆或仿冒命名等组合风险。该字段将多字段证据压缩为连续风险强度，便于分类器学习元数据风险与源码侧特征之间的组合关系。

hasSuspiciousPackageJson 表示分析器对完整 package.json 的综合可疑性判断。该字段不直接使用“恶意脚本”命名，是因为其依据并不限于 scripts 字段，而是综合安装脚本、入口字段、依赖声明、命名伪装、异常版本和描述信息等多类元数据证据。它主要帮助研究者和分类器快速识别 package.json 是否整体呈现可疑供应链风险；最终恶意/良性判定仍由后续监督式分类器在多源特征融合后完成。具体输出示例和分布统计放在第 4.3 节结合实验结果讨论，第三章不再展示单个样本示例。

#### 3.1.2 Zero-shot CoT prompt for package.json analysis

本文采用 Chain-of-Thought（CoT）提示方法指引 LLM（deepseek-v4-flash）对 package.json 进行安全语义分析。CoT 通过引导模型执行逐步推理，而不是直接给出二分类结论，可提升复杂判断任务中的推理质量 [21]。结合批量检测场景，本文将该提示方式设定为 zero-shot CoT：不向模型提供恶意或良性样本示例，而是直接输入完整 package.json，并要求模型围绕高风险字段、可疑行为类型、风险评分和字段级证据完成结构化分析。这一设置既能保留推理透明性，又能避免 few-shot 示例选择带来的偏置和额外上下文成本 [22]。
为便于说明，图示化的核心提示词可简化表示如下。实际实现中的提示词包含更完整的字段说明和输出约束，但其核心接口与该示例一致。

```text
You are an NPM package security analyst.
Analyze the following complete package.json for suspicious supply-chain risk.

<PACKAGE_JSON>
{package_json}
</PACKAGE_JSON>

Reason step by step about risk evidence in:
scripts: install, preinstall, postinstall and other lifecycle commands.
entry points: main, bin, exports and hidden execution paths.
dependencies: suspicious, self-referential or confusing dependency names.
metadata: name, version, description, binary, gypfile and config fields.

Focus on suspicious install-time execution, system command execution,
suspicious download, data exfiltration, hidden entry activation,
typosquatting and dependency confusion.

Return only JSON:
{
  "hasSuspiciousPackageJson": true | false,
  "hasInstallScript": true | false,
  "potentialTyposquattingPacName": true | false,
  "riskType": "...",
  "packageJSONRiskScore": 0-10,
  "suspiciousFields": [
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

该提示词的关键在于把 CoT 推理约束在 package.json 的元数据风险判断中：模型需要先识别安装阶段触发点，再综合入口字段、依赖字段和包元数据判断风险是否被放大，最后将字段级证据压缩为统一 JSON 输出。这样既保留了 LLM 对包名、依赖、版本号等组合语义的理解能力，也保证其结果能够被稳定映射到 hasInstallScript、hasSuspiciousPackageJson、potentialTyposquattingPacName 和 packageJSONRiskScore 等下游特征。论文中使用归一化后的特征名展示输出；实现中的原始 JSON 字段在写入特征表时会被转换为上述四个字段。

### 3.2 包级静态特征提取

3.1 节的 package.json 元数据风险分析器主要刻画安装脚本、入口字段、依赖声明、包名和版本号等供应链语义风险。然而，恶意 NPM 包的攻击能力仍大量存在于 package.json 之外的源码文件、混淆载荷和包级文件结构中。因此，本节关注 package.json 之外的包级静态特征提取，包括静态行为特征、恶意混淆模式特征和包级结构特征。

MalnpmDetective 的包级静态特征由三部分组成：继承自 MalPacDetector 的基础静态特征、基于基线误报/漏报样本补充的源码侧特征，以及受已有包结构研究启发的结构特征。具体而言，系统首先保留 MalPacDetector 的基础静态特征，用于覆盖安装脚本行为、敏感库导入、可疑字符串和 URL 正则匹配等常见静态信号。随后，我们分析 MalPacDetector 在开发阶段产生的误报和漏报样本，发现其主要源码侧错误原因包括混淆载荷隐藏，以及多个普通 API 组合成攻击链。最后，在 coding agent 辅助审计中，我们还发现部分恶意载荷位于 `.sh`、`.py`、可执行文件或其他非 JS/TS 资源中；这一观察促使本文参考鲁棒 PyPI 恶意包检测工作中的文件后缀统计思想 [23]，进一步引入包级结构特征。

基于上述观察，本节形成三类包级静态特征：静态行为特征、恶意混淆模式特征，以及包级结构特征。其中，静态行为特征和恶意混淆模式特征主要来自对 MalPacDetector 误报/漏报样本的分析与补充；包级结构特征则来自 agent 审计中发现的非 JS/TS 载荷现象，并受已有包结构特征和鲁棒 PyPI 检测工作的启发 [14,16,23]。Coding agent 仅用于离线特征发现阶段，作为工具增强的代码审计助手，辅助研究者在完整包目录中追踪入口文件、依赖调用、混淆片段和潜在载荷之间的关系。最终进入检测阶段的不是 agent 的自然语言判断，而是固定 schema 下由 TypeScript/Node.js 提取器确定性生成的布尔值和数值统计特征。

这一设计与 MalPacDetector 具有相同的基本范式：二者都不直接将 LLM 或 agent 的自然语言输出作为最终检测结果，而是先借助 LLM/agent 总结可迁移的恶意行为线索，再将这些线索固化为可重复提取的静态特征，并输入分类器完成判别。二者的区别在于特征发现阶段的分析粒度和交互方式。MalPacDetector 主要将恶意包源码拆分为代码片段，通过 LLM prompt 分析片段中的恶意行为并归纳特征 [19]；本文则使用 coding agent 对完整包目录进行工具增强审计，使其能够自主检索文件、追踪 package.json 入口、关联跨文件调用关系，并观察混淆片段和非 JS/TS 载荷等包级证据。

因此，本文的改进不在于改变“LLM/agent 辅助特征发现、静态提取、分类器判别”的总体范式，而在于将特征发现对象从源码片段扩展到完整 NPM 包，并将 package.json 语义、源码行为、恶意混淆模式和包级结构信号纳入统一的包级特征向量。考虑到检测阶段直接对完整包持续调用 LLM 或 agent 会带来较高成本和时延，最终进入分类器的仍然不是 agent 的自然语言判断，而是由确定性提取器生成的数值特征向量。

#### 3.2.1 基于基线误报/漏报样本的离线特征发现

本文的离线特征发现流程如图 6 所示，可概括为四个步骤：基线误报/漏报样本审计、工具增强的 coding-agent 分析、候选模式归纳，以及人工核对与特征固化。

图 6 离线特征发现与工程化流程

![coding_agent_assist.drawio (1)](E:\Chrome下载文件\coding_agent_assist.drawio (1).png)

步骤 a，本文以 MalPacDetector 在开发阶段产生的误报和漏报样本作为审计入口。漏报样本用于发现基础静态特征难以覆盖的恶意模式，误报样本用于识别过于宽泛、容易命中良性构建脚本、压缩代码或正常安装逻辑的候选规则。每个样本均以完整包目录为分析对象，使审计过程能够同时观察 package.json、入口文件、源码目录、依赖声明和包内资源文件之间的关系。

步骤 b，coding agent 被用于工具增强的包级审计。与直接要求 LLM 对每个软件包输出恶意/良性标签不同，coding agent 会结合文件检索、代码搜索和局部语义解释，在包内不同文件之间追踪入口文件、依赖调用和潜在载荷之间的关系；对于经过 Base64、十六进制字符串、动态属性访问或字符串数组隐藏的片段，agent 可以辅助研究者还原部分真实意图，并将脚本字段、源码调用、混淆痕迹和包级文件结构等多方证据组织为候选行为证据。

步骤 c，研究者对候选证据进行跨样本归纳，重点保留三类可补充的信号：其一，围绕隐藏载荷恢复、动态执行和模块名恢复形成的恶意混淆模式；其二，能够反映行为强度和组合关系的 API 调用计数；其三，能够补充非 JS/TS 载荷的文件后缀与语法健壮性信号。该阶段的目标不是为单个样本生成解释，而是将基线检测器的误报/漏报案例抽象为可迁移、可批量提取的候选特征。

步骤 d，本文对候选模式进行人工核对和特征固化，仅保留同时满足三个条件的模式：第一，能够从源码、package.json 或包目录结构中直接定位；第二，能够在多个样本或攻击家族中复现；第三，能够转化为确定性的布尔或数值统计特征。非稳定的个案、无法自动化的人工判断、以及容易误伤良性构建或压缩代码的过宽规则会被丢弃或降级。由此，离线开放式审计被转化为可重复运行的包级特征工程过程；其中，legacy_static_flags 对应源自 MalPacDetector 的基础静态特征，api_behavior_counts 对应错误分析后扩展的高风险 API 与字符串形态计数，script_analysis 对应 package.json 元数据语义，obfuscation 对应恶意混淆模式，package_structure 对应 agent 审计发现并受已有包结构特征启发的包级结构信号。

#### 3.2.2 从候选信号到自动化特征提取器

为了将离线总结得到的候选信号应用到大规模 NPM 包检测中，MalnpmDetective 构建了基于 Node.js/TypeScript 的自动化静态特征提取器，用于生成静态行为特征、恶意混淆模式特征和包级结构特征。该提取器遍历包内 JavaScript/TypeScript 相关文件，跳过 node_modules、构建产物和过大文件等低价值目录或文件，并使用 Babel 将源码解析为 AST。AST 将源代码表示为结构化语法树，使系统能够在不执行包代码的情况下识别函数调用、模块导入、字符串字面量、成员访问、动态执行语句和编码解码操作等结构。

自动化提取器的设计遵循两个原则。第一，所有特征均以可从包目录中批量、确定性提取的程序化定义为准，避免将 agent 的开放式解释直接作为分类输入。第二，特征应当保持包级表达能力，既覆盖源码中的真实行为能力，也覆盖触发路径、混淆形态和包结构异常。为此，提取器在文件级别收集证据，在包级别聚合为统一特征向量，使不同文件中的局部风险能够共同作用于最终分类器。

第一类是静态行为特征，主要由细粒度 API 行为计数组成。MalPacDetector 的基础静态特征主要关注安装脚本行为、敏感库导入和若干可疑字符串；错误分析显示，部分恶意样本并不依赖显式安装命令或单个高置信敏感 API，而是通过多个普通 API 的组合完成环境收集、编码、外连、文件写入或动态加载。因此，本文在基础布尔特征之外进一步统计 child_process 的 spawn、exec、fork 调用，fs 的读、写、元数据和危险操作，HTTP/HTTPS、fetch、DNS、socket、crypto、Buffer.from、Base64 编解码、动态 import、非字面量 require，以及 URL/IP 形态字符串数量。这些计数特征用于刻画高风险行为的出现频率、强度和组合方式。

第二类是恶意混淆模式特征。已有工作通常使用通用混淆检测器判断代码是否存在混淆，但这类检测器也容易命中良性压缩、打包或商业保护代码。本文并不试图完整反混淆所有代码，而是关注 MalPacDetector 漏报恶意样本中反复出现、且更接近隐藏载荷恢复或动态执行链条的混淆模式。提取器识别字符串数组混淆、Packer 类 eval(function(...)) 模式、数组拼接混淆、函数注释字符提取、Base64 结果篡改、动态方法调用、Base64 解码后执行、十六进制编码模块加载、十六进制混淆执行、Hex 字符串经 Buffer 解码，以及 javascript-obfuscator 风格壳代码。这些特征能够在不恢复完整语义的情况下捕获隐藏载荷、动态恢复模块名、解码后执行和混淆器壳代码等稳定外观。

第三类是包级结构特征。Coding agent 辅助审计显示，部分恶意载荷并不位于 JS/TS 文件，而是隐藏在 `.sh`、`.py`、二进制文件、原生组件、WebAssembly 或其他资源文件中。因此，本文参考鲁棒 PyPI 恶意包检测工作中的文件后缀统计思想 [23]，引入 91 维文件扩展名计数作为包级结构特征，用于描述包内文件组成并补充 AST 分析无法覆盖的非 JS/TS 载荷。该类文件扩展名统计并非源自 MalPacDetector，也不作为本文首创点，而是作为多源包级证据的一部分与其他特征共同参与分类。对于无法被 Babel 正常解析的源码，系统不会简单丢弃样本，而是记录 hasSyntaxError；解析失败可能来自语法不兼容、混淆器输出或刻意破坏的源码片段，本身也可以作为包级健壮性异常信号。

#### 3.2.3 新特征类别与输出表示

表 1 给出了 MalnpmDetective 最终包级特征向量的五个特征组。与 SpiderScan、DONAPI、MalPacDetector 和鲁棒恶意包检测工作中常见的“敏感 API / 行为图 / 行为序列 / 代码变换”组织方式类似 [17,18,19,23]，本文首先按证据来源划分特征组，再将每组映射到后文消融实验中的固定口径。表中的“来源/定位”用于标识本文在特征组织和工程实现中的增量；命令执行、文件读写、网络通信、动态执行和编码解码等底层风险能力已被已有工作广泛用作敏感行为信号，本文进一步将这些信号细化为包级可计数特征，并与 package.json 语义、恶意混淆模式和包结构统计统一到同一个特征向量表示中。

表 1 MalnpmDetective 包级特征组

| 特征组 | 特征类型 | 维度 | 来源/定位 | 消融口径 | 主要作用 |
| ---- | ---- | ---- | ---- | ---- | ---- |
| legacy_static_flags | MalPacDetector 基础静态特征 | 14 | adapted from MalPacDetector baseline features [19] | base | 统计库函数导入、可疑字符串和 URL 正则匹配等基础静态信号，快速标记网络、文件、代码转换和子进程等高风险能力 |
| api_behavior_counts | 高风险 API 与字符串形态的包级计数 | 21 | added from MalPacDetector error-case analysis and sensitive-API literature [14,17,18,19] | +api_behavior_counts | 刻画高风险行为的强度、密度和组合方式，补充布尔特征无法表达的频次信息 |
| script_analysis | package.json 多字段语义风险 | 4 | new package.json semantic feature group | +script_analysis | 将安装触发点、包名/版本/依赖组合风险和整体元数据评分引入分类器 |
| obfuscation | 典型恶意混淆模式标记 | 11 | added from MalPacDetector false-negative obfuscation cases, adapted from obfuscation concepts [17,18,23] | +obfuscation | 捕获隐藏载荷、动态恢复模块名、解码后执行和混淆器壳代码等稳定痕迹 |
| package_structure | 文件扩展名分布与语法健壮性 | 92 | adopted/adapted package-level aggregation inspired by package-structure features [14,16,23] | +package_structure | 表征包是否携带异常二进制、脚本、原生组件或跨平台执行资源，并保留解析失败信号 |

表 2 进一步展开本文新增或扩展的特征类别。child_process、fs、网络通信、eval、Buffer 或 Base64 等风险能力已经在 AMALFI、DONAPI、SpiderScan、MalPacDetector 等工作中以敏感 API、行为序列、行为图或 LLM 生成特征的形式出现 [14,17,18,19]；文件后缀统计也已有包级结构特征思想可参考 [14,16,23]。本文在此基础上形成三方面增量：第一，将已有高风险能力从“是否出现”细化为包级调用强度和组合计数；第二，面向基线漏报样本中的隐藏载荷恢复与动态执行场景，总结更贴近恶意行为链的混淆模式；第三，将 agent 审计发现的非 JS/TS 载荷现象与已有文件后缀统计思想结合，形成包级结构特征，并将这些特征与 package.json 语义统一为可消融检验的特征向量表示。

表 2 新增或扩展的包级特征类别

<table>
  <thead>
    <tr>
      <th>新增/扩展类别</th>
      <th>具体特征</th>
      <th>作用</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td rowspan="4">package.json semantic signals</td>
      <td>hasInstallScript</td>
      <td>记录 package.json 中是否存在 preinstall、install、postinstall 等安装阶段触发点，为安装期攻击提供入口证据。</td>
    </tr>
    <tr>
      <td>hasSuspiciousPackageJson</td>
      <td>将 LLM 对完整 package.json 的综合可疑性判断压缩为布尔特征，用于刻画多字段元数据风险。</td>
    </tr>
    <tr>
      <td>packageJSONRiskScore</td>
      <td>综合包名、版本号、依赖声明、入口字段、描述信息和脚本字段，形成 0--10 的元数据整体风险评分。</td>
    </tr>
    <tr>
      <td>potentialTyposquattingPacName</td>
      <td>标记包名是否存在疑似仿冒、拼写混淆或供应链伪装倾向，补充源码侧特征难以表达的命名风险。</td>
    </tr>
    <tr>
      <td rowspan="11">Obfuscation pattern group</td>
      <td>obfStringArray</td>
      <td>捕获字符串数组集中存储和索引恢复模式，用于识别载荷字符串、模块名或远程地址被隐藏的情况。</td>
    </tr>
    <tr>
      <td>obfPacker</td>
      <td>识别 Packer 风格 eval(function(...)) 壳代码，刻画压缩/混淆器生成的动态恢复执行外观。</td>
    </tr>
    <tr>
      <td>obfArrayJoin</td>
      <td>识别通过数组拼接恢复命令、URL、模块名或敏感字符串的模式。</td>
    </tr>
    <tr>
      <td>obfCommentChar</td>
      <td>识别从注释或字符片段中抽取有效代码/字符串的隐藏方式。</td>
    </tr>
    <tr>
      <td>obfBase64Tamper</td>
      <td>捕获 Base64 字符串被拆分、替换或轻微扰动后再恢复的载荷隐藏方式。</td>
    </tr>
    <tr>
      <td>obfDynamicMethod</td>
      <td>识别通过动态属性访问恢复敏感方法名的模式，例如将 exec、eval、require 等调用目标拆分或间接访问。</td>
    </tr>
    <tr>
      <td>obfBase64Exec</td>
      <td>识别 Base64 解码结果被进一步执行或加载的模式，直接刻画“解码后执行”的恶意载荷链。</td>
    </tr>
    <tr>
      <td>obfHexModule</td>
      <td>识别通过十六进制字符串恢复模块名并加载模块的模式。</td>
    </tr>
    <tr>
      <td>obfHexExec</td>
      <td>识别十六进制字符串解码后参与命令执行、动态执行或载荷触发的模式。</td>
    </tr>
    <tr>
      <td>obfHexBuffer</td>
      <td>识别通过 Buffer 和十六进制字节序列恢复隐藏字符串或载荷片段的模式。</td>
    </tr>
    <tr>
      <td>obfJsShell</td>
      <td>识别 javascript-obfuscator 风格壳代码或自保护外壳，用于捕获高度模板化的恶意混淆外观。</td>
    </tr>
    <tr>
      <td rowspan="2">Package structure aggregation<br>（已有包结构思想的细化聚合）</td>
      <td>91 类文件扩展名出现次数</td>
      <td>参考已有包结构/文件组成特征，将 .js、.json、.exe、.dll、.wasm、.sh、.ps1 等扩展名统一聚合到包级表示中，用于刻画异常二进制、脚本、原生组件或跨平台执行资源；该类扩展名统计本身不作为本文首创点。</td>
    </tr>
    <tr>
      <td>hasSyntaxError</td>
      <td>补充源码解析失败信号，保留由非常规语法、混淆器输出或刻意破坏语法造成的包级健壮性异常，并与其他结构特征共同参与融合判断。</td>
    </tr>
  </tbody>
</table>


主模型中的 obfuscation 组包含 11 个核心混淆模式特征；第 4 章的 obfuscation_feature_stats 统计表额外保留 includeSuspiciousObfuscate 与 obfuscation_score 两个汇总维度，用于分布分析和人工核查，不改变消融实验中的主模型特征口径。最终，每个 NPM 包被表示为包含 142 维字段的包级结构化数值特征向量。后文简称为特征向量。

### 3.3 特征向量分类与评估

在完成 package.json 语义分析与 AST 特征提取之后，MalnpmDetective 将每个 NPM 包表示为统一长度的特征向量，并使用监督式分类器完成恶意性判别。该向量由五部分组成：legacy_static_flags、api_behavior_counts、script_analysis、obfuscation 与 package_structure，覆盖布尔标记、计数特征、风险评分和包级文件结构统计。由于输入已经被规整为稳定的数值特征空间，分类阶段的核心作用是学习这些异质证据之间的组合关系，而不是重新发现源码语义或替代前述特征提取过程。
具体实现上，本文将 Random Forest、TabPFN 和 XGBoost 作为候选监督式分类器进行对照 [24,25,26]。Random Forest 和 XGBoost 代表常用树模型，便于检验特征向量在传统结构化特征分类器上的有效性；TabPFN 则作为面向表格型结构化数据的小样本先验模型，用于检验该特征向量是否也能被不同归纳偏置的分类器稳定利用。检测阶段最终输出该包属于 benign 或 malicious 的预测标签及其对应置信度。
本文采用三种互补的评估设置。第一种是常规交叉验证设置，即在良性包与恶意包构成的标注数据集上训练并评估分类器，用于衡量系统在标准监督场景下的整体检测能力。第二种是独立对抗查询评估，即将语义保持变换生成的对抗恶意包输入已完成的检测器，观察其在未显式见过的代码形态下是否仍能维持稳定判别能力。第三种是困难样本增强交叉验证，即将初始检测器在对抗查询集上漏报的恶意样本加入训练数据，再重新进行交叉验证，用于检验对抗样本增强是否能够修复部分原有盲点。对抗样本的生成方式与数据隔离原则将在 3.4 节进一步说明。
分类器在本文中作为多源特征融合后的最终判别层。后文实验显示，不同监督式分类器在相同特征向量上的性能差距较小，说明 MalnpmDetective 的主要收益来自 MalPacDetector 基础静态特征、package.json 语义、API 行为计数、混淆痕迹与包级结构之间的联合建模。分类阶段将这些异质但互补的信号统一映射为包级恶意性判断，从而形成完整的检测闭环。

### 3.4 对抗样本生成

为了评估并增强检测器在面对代码变种时的稳定性，本文设计了面向 JavaScript/TypeScript 的对抗样本生成模块。该模块以恶意 NPM 包为输入，对包内源码施加语义保持的源到源变换，生成在代码表面形态上发生扰动但仍保留原始恶意意图的变种包。当前实现支持六类变换：encoding、binary_array、reorder、api_obfuscation、junk_injection 与 identifier_rename。这些变换分别对应字符串编码改写、二进制数组替换、语句顺序重排、API 调用伪装、无效代码注入与标识符重命名等常见规避手法。
实现流程上，该模块首先复制原始恶意包目录，再调用基于 Node.js 与 Babel 的变换脚本逐文件处理 .js、.mjs、.cjs、.ts、.tsx 与 .jsx 等源码文件，同时跳过 node_modules、构建产物和过大文件。变换过程尽量保持原始控制逻辑、调用目标与攻击载荷不变，只改变字符串表示、标识符命名、语句排列或调用形式等表层结构。因此，生成结果定位为鲁棒性评估与困难样本构造工具，用于模拟恶意包在混淆和规避层面可能出现的代码形态扰动。
对抗样本生成模块在脚本分析、静态特征集合与完整检测器均已确定之后引入，因此独立于前述特征设计过程。本文使用对抗样本有两个目的：第一，作为独立鲁棒性查询集，用于检验完整检测流水线在未显式见过的代码变换形态下是否仍能识别恶意包；第二，作为困难样本增强来源，即收集完整检测器在对抗查询集上漏报的恶意变种，将其作为 hard malicious samples 加入恶意数据集并重新进行交叉验证。
包含对抗样本的交叉验证采用包级隔离原则：同一原始包及其对抗变体不会同时出现在训练折与测试折中。换言之，训练集和测试集可以同时包含对抗样本，但这些对抗样本来自不同原始包。

## 4 实验与评估 Experiments / Evaluation

### 4.1 实验设计

本节围绕四个研究问题展开，分别评估整体检测效果、package.json 语义特征贡献、特征组与分类器影响，以及泛化和代码变换场景下的稳定性。

**RQ1：MalnpmDetective 在标准恶意 NPM 包检测任务上是否优于现有开源检测器？** 该问题对应原始 MalnpmDB 设置下的整体检测效果，重点比较 MalnpmDetective 与 Guarddog、AMALFI、MalPacDetector 等工具在 Precision、Recall 和 F1-score 上的差异。

**RQ2：package.json 语义特征是否为最终分类器提供了有效且可分离的供应链风险信号？** 该问题关注 LLM 生成的 hasSuspiciousPackageJson、hasInstallScript、packageJSONRiskScore 和 potentialTyposquattingPacName 四个结构化特征在良恶性样本中的分布差异，以及它们在完整模型中的增量贡献。

**RQ3：各类特征组对检测效果分别贡献多少，分类器选择是否是主要性能来源？** 该问题首先通过 forward ablation 检验 legacy_static_flags、api_behavior_counts、script_analysis、obfuscation 和 package_structure 的增量收益，从而分析性能提升来自哪些证据来源；随后在相同完整特征向量上比较 Random Forest、TabPFN 和 XGBoost，以检验最终结果是否依赖某一个特定监督式分类器。

**RQ4：MalnpmDetective 是否能在泛化与代码变换场景下保持稳定？** 该问题包含两部分：一是 package-name/version grouped split，用于评估模型在包名与版本族隔离后的泛化能力；二是语义保持对抗查询集，用于观察模型面对编码、重排、API 伪装和无效代码注入等代码形态扰动时的鲁棒性。

除特别说明外，RQ1、RQ2 和 RQ3 使用 MalnpmDB 原始集 6501 个样本，RQ4 中的困难样本增强评测使用加入漏检对抗样本后的 6722 个样本。

#### 4.1.1 数据集与分组规则

本文主要基于 MalnpmDB[19] 开展实验。MalnpmDB恶意样本来自真实世界恶意 NPM 包报告与公开采集结果，并经过去重和类型整理，与只关注少量攻击类型或包含大量重复恶意片段的早期数据集相比，其 在样本规模、攻击多样性和代表性方面更适合作为统一评测基准。在复现过程中，我们发现作者提供的 benign 数据包含空包；经与原作者确认后，本文移除空包并在清洗后数据集上统一评估所有可运行基线。因此，本文在清洗空包后使用 3243 个良性包与 3258 个恶意包作为主数据集，恶意样本覆盖依赖混淆、安装脚本投毒、信息窃取、隐藏后门等多类攻击行为，良恶性比例接近 1:1。

表 3 实验数据集规模

| 数据集 | 良性 | 恶意 |
| ---- | ---- | ---- |
| BKC | - | 2124 |
| Maloss | - | 562 |
| Maltracker | - | 229 |
| MalnpmDB | 3243 | 3258 |
| MalnpmDB+Adversarial Samples | 3243 | 3479 |

为评估包名与版本族隔离后的泛化能力，本文进一步构建 package-name/version grouped split。具体做法是先剥离已知对抗变换后缀，再去掉尾部 semver 版本号，并以归一化后的包名作为分组键。同一组中的良性、原始恶意或对抗恶意变体不会同时出现在训练折与测试折中。该设置覆盖 5238 个分组，其中 6 组存在跨标签共享的真实命名冲突，例如 conventional-changelog、cli、react、eslint-scope、rc 和 event-stream。

### 4.2 RQ1：原始集上的整体检测结果

表 4 同一清洗后 MalnpmDB 数据集上的整体检测结果

| 模型            | Precision | Recall | F1-score | TP(true positive) | FN   | TN   | FP   |
| --------------- | --------- | ------ | -------- | ----------------- | ---- | ---- | ---- |
| Guarddog        | 0.833     | 0.951  | 0.888    | 3100              | 158  | 2621 | 622  |
| AMALFI          | 0.800     | 0.808  | 0.803    | 2632              | 626  | 2585 | 658  |
| MalPacDetector  | 0.996     | 0.935  | 0.964    | 3047              | 211  | 3231 | 12   |
| MalnpmDetective | 0.996     | 0.982  | 0.989    | 3198              | 60   | 3222 | 21   |

表中 MalPacDetector 的结果来自在上述清洗后 MalnpmDB 数据集上的重新运行，而非直接引用原论文数值。该设置使 MalPacDetector、Guarddog、AMALFI 与 MalnpmDetective 使用相同的良性/恶意样本集合进行比较，并减少原始 benign 数据中空包对复现结果的影响。所有可运行 baseline 均在同一清洗后的 MalnpmDB 样本集合上评估。

基线选择遵循可复现性和同数据集可运行两个原则。本文未将 SpiderScan 和 DONAPI 纳入直接数值比较，主要原因是未能获得完整可运行源码，且其中涉及的动态分析流程难以在相同实验环境下稳定复现。MalTracker 虽公开了部分实现，但其源码特征提取模块在本文环境中无法正常运行；SAP 的特征提取流程在大量包上无法生成完整特征，约 60% 的样本存在特征值缺失，因此也未纳入主表比较。对于可复现基线，本文使用决策树模型训练 AMALFI，因为该模型在本文数据集上表现最佳；Guarddog 则采用实验时最新的 v2.9.0 版本。

在原始 10-fold 配置下，完整模型已经达到接近 0.99 的 F1，明显优于现有开源检测器。表中 MalnpmDetective 行采用完整特征向量下表现最好的 Random Forest 分类器；第 4.4 节进一步给出不同监督式分类器之间的对照，说明 TabPFN 和 XGBoost 在相同特征向量上也能取得接近的性能。与 MalPacDetector 相比，MalnpmDetective 的 Precision 基本持平，Recall 明显提高，说明 package.json 语义特征、API 行为计数、混淆模式与包结构特征的联合建模能够补足部分源码片段特征难以覆盖的攻击入口和包级异常信号。该结果回答 RQ1：在相同原始集设置下，MalnpmDetective 在保持低误报的同时减少了漏报，整体 F1 优于对比工具。

为进一步检验性能提升是否主要来自 TabPFN 等特定分类器，本文在相同 142 维完整特征向量上比较 Random Forest、TabPFN 和 XGBoost。三种分类器均采用 10 折交叉验证，随机种子设为 42；其中 Random Forest 使用 200 棵树并采用 balanced_subsample 类权重，XGBoost 使用 200 棵树、最大深度 8、学习率 0.05 和 hist tree method，TabPFN 使用默认分类配置。结果如表 5 所示。

表 5 不同监督式分类器在完整特征向量上的对照结果

| 分类器        | Accuracy | Weighted F1 | Macro F1 | Malicious F1 | 误分类样本数 |
| ------------- | -------- | ----------- | -------- | ------------ | ------------ |
| Random Forest | 0.9888   | 0.9888      | 0.9888   | 0.9887       | 73           |
| TabPFN        | 0.9872   | 0.9872      | 0.9872   | 0.9872       | 83           |
| XGBoost       | 0.9857   | 0.9857      | 0.9857   | 0.9857       | 93           |

可以看到，三种监督式分类器的整体性能差距较小。Random Forest 在当前数据划分下略优于 TabPFN，Weighted F1 高出约 0.0015；XGBoost 也保持在 0.986 左右。该结果说明，MalnpmDetective 的检测效果对具体分类算法选择不敏感。换言之，分类器负责把已提取的包级多源证据映射为最终标签，而主要性能来源仍是 MalPacDetector 基础静态特征、package.json 语义、API 行为计数、混淆模式和包级结构特征之间的互补表示。该结果回答 RQ3：最终性能来自多个证据层级的逐步累积，而非单一分类器或单一 LLM 判断。

### 4.3 RQ2：LLM package.json 语义特征的有效性

为展示 package.json 元数据风险如何被压缩为结构化特征，下面给出 xdefi-distribution-rewards 样本的归一化分析结果。该输出只保留进入论文讨论所需的字段，不包含样本路径、数据集目录或标签来源信息。

```json
{
  "package_name": "xdefi-distribution-rewards-99.9.9",
  "hasSuspiciousPackageJson": true,
  "hasInstallScript": true,
  "potentialTyposquattingPacName": true,
  "riskType": "Dependency Confusion, Typosquatting, Malicious Install Script",
  "packageJSONRiskScore": 10,
  "suspiciousFields": [
    {
      "field": "name",
      "content": "xdefi-distribution-rewards",
      "type": "Dependency Confusion / Typosquatting",
      "description": "包名包含 XDEFI 相关语义，可能用于仿冒或依赖混淆。",
      "severity": "high"
    },
    {
      "field": "version",
      "content": "99.9.9",
      "type": "Abnormal Version",
      "description": "异常高版本号可用于抢占依赖解析或制造依赖混淆优势。",
      "severity": "high"
    },
    {
      "field": "dependencies",
      "content": "request / requests",
      "type": "Typosquatting",
      "description": "同时出现 request 与 requests，体现依赖命名混淆风险。",
      "severity": "high"
    },
    {
      "field": "scripts",
      "content": "preinstall/postinstall/start: node index.js --save-prod",
      "type": "Malicious Install Script",
      "description": "多个生命周期脚本均自动执行同一入口文件，增加安装阶段触发机会。",
      "severity": "high"
    }
  ]
}
```

在实现中，LLM 输入仅包含原始 package.json 内容，不包含样本路径、数据集目录名、良恶性标签、来源数据集标识或训练/测试划分信息；上例展示的是分析后的结构化输出，而不是额外提供给模型的监督线索。在此输入边界下，本文进一步统计 hasSuspiciousPackageJson、hasInstallScript、packageJSONRiskScore 和 potentialTyposquattingPacName 四个结构化特征在良性包、原始恶意包和增强后恶意包中的分布。其中，packageJSONRiskScore 的正例判定规则为 >= 7。

表 6 package.json 语义特征在不同样本类型中的正例率

| 特征 | 良性正例率 | 原始恶意正例率 | 增强后恶意正例率 | 备注 |
| ---- | ---- | ---- | ---- | ---- |
| hasSuspiciousPackageJson | 0.0006 | 0.8852 | 0.8290 | 以 > 0 为正例 |
| hasInstallScript | 0.0225 | 0.8769 | 0.8318 | 以 > 0 为正例 |
| packageJSONRiskScore | 0.0006 | 0.8834 | 0.8272 | 正例规则 >= 7，均值分别为 0.1607 / 8.1897 / 7.7813 |
| potentialTyposquattingPacName | 0.0142 | 0.3923 | 0.3811 | 以 > 0 为正例 |

统计结果表明，四个 package.json 语义特征在良性包与恶意包之间都表现出清晰分离，尤其是 hasInstallScript、hasSuspiciousPackageJson 和 packageJSONRiskScore 在恶意样本中具有较高正例率。这一现象与 NPM 恶意包常在安装阶段或导入阶段触发攻击的事实一致：大量恶意包必须通过 package.json 暴露脚本入口、入口文件、依赖关系或伪装性元数据，才能在用户安装或导入时执行攻击逻辑。增强后恶意样本的正例率略低于原始恶意样本，说明漏报对抗样本确实更难，但这些特征仍保持明显的恶意侧偏置。

进一步地，本文检验 package.json 语义特征组是否由单个字段主导。按照与消融实验相同的 10 折分层交叉验证设置，本文对 script_analysis 特征进行单独、整体去除和单字段去除实验。结果如表 7 所示。

表 7 package.json 语义特征组单独与去除实验

| 特征设置 | 特征数 | Weighted F1 | Macro F1 | Malicious F1 | 相对 Full 的 Malicious F1 变化 |
| ---- | ---- | ---- | ---- | ---- | ---- |
| script_analysis_only | 4 | 0.9605 | 0.9605 | 0.9599 | -0.0279 |
| full | 142 | 0.9878 | 0.9878 | 0.9878 | 0 |
| full_without_script_analysis | 138 | 0.9652 | 0.9652 | 0.9646 | -0.0232 |
| full_without_hasSuspiciousPackageJson | 141 | 0.9868 | 0.9868 | 0.9867 | -0.0011 |
| full_without_packageJSONRiskScore | 141 | 0.9865 | 0.9865 | 0.9864 | -0.0014 |
| full_without_hasSuspiciousPackageJson_and_packageJSONRiskScore | 140 | 0.9828 | 0.9828 | 0.9827 | -0.0051 |

该结果说明两点。第一，仅使用四个 package.json 语义特征已经可以达到 0.9599 的恶意类 F1，表明元数据风险信号本身是 NPM 恶意包检测中的强证据来源。第二，从完整模型中去掉整个 script_analysis 组会使恶意类 F1 从 0.9878 降至 0.9646，降幅明显大于只去掉 hasSuspiciousPackageJson 或 packageJSONRiskScore 单个字段。这表明完整模型同时利用安装脚本存在性、package.json 综合可疑性、风险评分和疑似仿冒命名等多个元数据语义信号，并将其与 MalPacDetector 基础静态特征、API 行为计数、混淆模式和包级结构特征形成互补。

因此，LLM 模块在本文中承担特征生成器角色，提供 package.json 语义层面的高价值证据；最终分类决策则由监督式分类器在多源特征融合后完成。RQ2 的分布统计、单独实验和去除实验共同表明，该模块提供了稳定的元数据风险信号，且完整模型利用的是多个 package.json 语义字段与 MalPacDetector 基础静态特征、API 行为计数、混淆模式和包级结构特征之间的互补关系。换言之，package.json 特征之所以强，是因为 package.json 本身就是 NPM 恶意包攻击面的组成部分。

### 4.4 RQ3：消融实验

为进一步分析各类特征对检测效果的贡献，本文在 6501 个原始样本上进行 10 折分层交叉验证消融实验，随机种子设为 42。为控制变量，消融实验固定同一监督式分类器设置，并采用 forward ablation 口径，从 legacy_static_flags 出发，依次加入 api_behavior_counts、script_analysis、obfuscation 和 package_structure，并保留 full 作为完整特征口径。评价指标采用加权 F1、宏平均 F1 以及恶意类 F1。

表 8 特征组前向消融实验结果

| 特征集合              | 特征数 | Weighted F1 | Macro F1 | Malicious F1 | 相对 Base 提升 |
| --------------------- | ------ | ----------- | -------- | ------------ | -------------- |
| legacy_static_flags   | 14     | 0.8661      | 0.8661   | 0.8716       | 0              |
| + api_behavior_counts | 35     | 0.8979      | 0.8979   | 0.9012       | 0.0318         |
| + script_analysis     | 39     | 0.9791      | 0.9791   | 0.9788       | 0.1130         |
| + obfuscation         | 50     | 0.9832      | 0.9832   | 0.9831       | 0.1171         |
| + package_structure   | 142    | 0.9875      | 0.9875   | 0.9875       | 0.1214         |
| full                  | 142    | 0.9875      | 0.9875   | 0.9875       | 0.1214         |

从增益幅度看，api_behavior_counts 和 script_analysis 带来的提升最明显，说明高风险行为密度与 package.json 语义风险是完整模型的两个核心增益源；obfuscation 和 package_structure 则提供稳定补充，主要帮助模型在细粒度混淆与包级异构结构上减少误判。full 与上一组相同，说明当前逐步加入的特征集合已经覆盖完整特征口径。

### 4.5 RQ4：泛化与鲁棒性评估

#### 4.5.1 对抗样本评估与困难样本增强

在进入对抗查询结果之前，本文先统计混淆特征在良性包、原始恶意包和漏报对抗恶意包中的分布，以刻画混淆信号在不同样本类型中的覆盖情况。统计结果显示，良性包中任一核心混淆特征命中的比例仅为 0.925%，而原始恶意包和漏报对抗恶意包分别达到 10.13% 和 5.88%。这说明混淆痕迹更多出现在恶意样本中，但单独使用混淆信号仍不足以支撑恶意判定；因此，MalnpmDetective 将混淆特征作为五类特征组之一，与 MalPacDetector 基础静态特征、package.json 语义、API 行为计数和包级结构共同参与分类。

在独立对抗查询评估中，本文将语义保持的 JavaScript/TypeScript 变换样本输入完整检测器。根据 predictions_unknown19.json 的统计结果，完整模型在 3256 个对抗查询样本中将 3035 个样本预测为 malicious，仅有 221 个样本被预测为 benign。换言之，约 93.2% 的恶意变种仍能被识别，说明模型并未完全依赖固定语法形态。

进一步地，本文将这 221 个漏报样本作为 hard malicious samples 加入训练集，再次进行 10 折交叉验证。增强前后结果如下：

表 9 对抗漏报样本增强前后的交叉验证结果

| 设置   | 样本数 | 恶意样本数 | FP   | FN   | Accuracy | Macro F1 | Malicious F1 |
| ------ | ------ | ---------- | ---- | ---- | -------- | -------- | ------------ |
| 增强前 | 6501   | 3258       | 21   | 60   | 0.98754  | 0.98754  | 0.98749      |
| 增强后 | 6722   | 3479       | 21   | 62   | 0.98765  | 0.98764  | 0.98800      |

增强后恶意类 Precision 为 0.9939、Recall 为 0.9822、F1 为 0.9880，对应摘要中的完整特征设置结果。这组结果说明，对抗样本增强没有破坏原有检测性能，反而在保持整体 F1 基本不变的情况下修补了部分漏报盲点。结合 grouped split 的结果可以看出，MalnpmDetective 的性能提升更主要来自多源证据融合本身。该结果回答 RQ4 的第二部分：在代码表面形态发生扰动时，完整模型仍能识别大多数恶意变体。

#### 4.5.2 package-name/version grouped split

为评估模型在包名与版本族隔离后的泛化能力，本文在 package-name/version grouped split 下重新评估完整模型。相较随机 10-fold，这一设置更接近“包族级泛化”场景，用于检验模型是否学习到跨变体稳定的检测信号。

表 10 package-name/version grouped split 结果

| 设置 | 样本数 | Accuracy | Macro F1 | Malicious F1 |
| ---- | ---- | ---- | ---- | ---- |
| MalnpmDB | 6501 | 0.9822 | 0.9822 | 0.9820 |
| MalnpmDB+Adversarial Samples | 6722 | 0.9813 | 0.9812 | 0.9817 |

其中，MalnpmDB 行对应原始数据集上的 package-name/version grouped split，是对 RQ1 中常规 10-fold 结果的更严格复核；MalnpmDB+Adversarial Samples 行则用于检验加入漏报对抗样本后，包名/版本分组隔离下的泛化能力是否仍然稳定。结果表明，在严格按包名/版本分组后，模型性能仅出现小幅下降，仍保持在 0.98 左右。若展开到分类报告，MalnpmDB 的恶意类 Precision / Recall 分别为 0.9931 / 0.9711，增强集对应为 0.9929 / 0.9707。这说明模型能够在包名和版本变体隔离后继续利用 package.json 语义、行为计数、混淆痕迹和包结构中的稳定证据完成判别。该结果回答 RQ4 的第一部分：在包族级隔离设置下，MalnpmDetective 仍具有较强泛化能力。



## 5 结果与讨论 Results and Discussion

综合上述实验，可以得到以下三点主要结论。
第一，多源特征融合能够显著提升恶意 NPM 包检测性能。MalPacDetector 基础静态特征、package.json 语义分析、API 行为计数、混淆模式和包级结构特征覆盖了不同攻击面，具有明显互补性，因此完整模型能够在原始集、增强集和 grouped split 上都保持较高的 F1。
第二，package.json 的独立建模是有效的。大量真实恶意包会在安装阶段通过 preinstall、postinstall 等脚本执行系统命令、下载远程载荷或触发依赖混淆。本文的统计结果表明，hasSuspiciousPackageJson、hasInstallScript、packageJSONRiskScore 和 potentialTyposquattingPacName 具有清晰的良恶性区分力，并为完整模型提供了稳定的元数据语义证据。
第三，细粒度混淆特征对变种检测具有重要价值。攻击者在修改变量名、编码方式、调用形式或注入无效代码后，常规基于语法或关键字的检测方法容易失效。但本文构造的混淆模式特征能够捕获较稳定的实现痕迹，因此在对抗查询集上仍保持了较高的恶意预测比例。
与此同时，本文方法仍存在若干局限。首先，当前 LLM 模块仅分析 package.json，尚未直接对包内所有源码文件进行逐段推理，因此对于隐藏在运行阶段深层逻辑中的复杂攻击，仍主要依赖静态特征模块进行补足。其次，对抗样本生成虽尽量保持语义一致，但本质上仍是基于预定义变换模板的近似模拟，尚不能覆盖攻击者在真实环境中的全部规避策略。最后，虽然 Random Forest、TabPFN 和 XGBoost 在当前特征向量上均取得较好结果，但最终判别能力仍受到训练样本覆盖范围与标签质量的影响，对于极少见的新型攻击模式仍可能出现误判。

从误报与漏报的角度分析，剩余错误样本大致可归纳为两类：一类是良性包中包含编码、网络或构建逻辑等“高风险外观”但具有正常用途的实现；另一类是恶意包通过更强的上下文伪装、分阶段触发或更深层的运行时依赖削弱了静态信号。这说明后续研究仍需在高召回与低误报之间做更精细的平衡，尤其需要增强对复杂上下文的语义区分能力。

## 6 相关工作 Related Work

恶意软件包检测与传统恶意 JavaScript 代码检测、漏洞检测存在明显差异。已有 JavaScript 安全分析研究主要关注单个脚本文件中的恶意行为或漏洞模式 [8, 9, 10]，而恶意 NPM 包检测需要同时处理源码、package.json 元数据、安装脚本、依赖关系、入口文件以及包级结构信息 [14,17,18,19]。围绕恶意软件包检测这一目标，现有工作大体可以分为基于规则的方法、基于机器学习的方法以及基于大语言模型的方法 [11,14,17,18,19,20]。

### 6.1 基于规则的方法

基于规则的方法通常依赖预定义模式、黑名单、正则表达式或安全规则集合，对 JavaScript 源文件、package.json 安装脚本和敏感字符串进行匹配 [11,12,13]。这类方法实现简单、检测速度快，并且便于将已知攻击模式转化为可执行规则，因此常被用于工程化扫描和初步审计。
GuardDog [11] 是由 Datadog 开发的开源恶意软件包检测工具，可基于 Semgrep 和 YARA 规则扫描 npm、PyPI 等生态中的软件包，并对潜在恶意代码给出类型标记和位置提示。Microsoft Application Inspector [12] 和 OSS Detect Backdoor [13] 也采用规则或模式匹配方式识别高风险 API、可疑命令和潜在后门行为。这类工具的优势在于部署成本低、规则可扩展、结果较易解释，适合快速定位已知恶意模式。
然而，规则方法的表达能力受限于人工编写的模式集合。面对变量名改写、字符串编码、API 调用伪装、动态加载和多阶段载荷等变种时，固定规则容易漏报；而当规则过于宽泛时，又容易将良性包中的正常加密、压缩、构建脚本或安装脚本误判为恶意行为。因此，规则方法虽然适合高效过滤和辅助审计，但难以单独应对快速演化的恶意 NPM 包。

### 6.2 基于机器学习的方法

基于机器学习的方法通过提取静态特征、行为特征或包级元数据，并训练分类器完成恶意性判断 [14,15,16,17,19]。与纯规则匹配相比，这类方法能够学习多种特征之间的组合关系，对未知样本具有更好的泛化潜力。
Sejfia 等人提出 Amalfi [14]，用于自动检测恶意 npm 包。该系统提取单版本与多版本特征，包括基于 Tree-sitter 的 JavaScript/TypeScript AST 特征、package.json 安装脚本、文件熵、版本更新时间间隔和依赖语义版本信息，并结合决策树、朴素贝叶斯和一类支持向量机进行分类。Amalfi 还引入复现器与克隆检测器，以辅助减少误报和识别重复恶意包。该方法具有较高效率，但其特征主要来自语法和包版本信息，对深层语义、相似但非完全相同的变种包以及复杂混淆代码的刻画仍然有限。
Yu 等人提出 Maltracker [15]，利用敏感 API、程序依赖图和图嵌入跟踪恶意 npm 包。该方法基于预定义敏感 API 构建调用图，识别直接或间接调用敏感 API 的可疑函数，并为可疑函数构建程序依赖图；随后通过社区检测和 Node2Vec 图嵌入提取结构特征。Maltracker 能够较细粒度地定位可疑代码片段，但其分析过程依赖静态调用图和依赖图构建，面对 JavaScript 动态特性、混淆代码和大型包时可能产生较高分析成本。
Ladisa 等人 [16] 研究了跨语言恶意软件包检测问题，面向 NPM 和 PyPI 提取语言无关特征，并使用 Decision Tree、Random Forest 和 eXtreme Gradient Boosting 等模型进行分类。该工作强调安装钩子、代码混淆、敏感字符串、代码结构和包结构等跨生态特征，具有较好的可迁移性。不过，由于语言无关特征通常较为抽象，该类方法可能难以捕获 JavaScript/NPM 生态中特有的安装脚本、入口字段和依赖混淆语义。
Cheng 等人提出 DONAPI [17]，结合静态分析与动态分析检测恶意 npm 包。该系统通过代码依赖重构模拟安装和导入阶段的执行路径，提取入口文件并合并相关代码，同时结合恶意 shell 命令检测、混淆代码检测、静态标识符分析、动态行为提取和分层分类器进行判断。Zhang 等人提出 Maldet [27]，结合恶意行为模式库、攻击向量特征和补充检测器，以降低恶意 npm 包检测中的漏报。这类系统化方法提升了检测覆盖面，但也进一步增加了分析复杂度和工程成本。
Wang 等人提出 MalPacDetector [19]，利用大语言模型辅助识别恶意代码片段并生成特征，从而减少完全依赖人工专家定义特征的问题。该工作还构建了 MalnpmDB 基准数据集，包含多类恶意 NPM 包与良性包，为后续研究提供了更系统的评测基础。与传统机器学习方法相比，MalPacDetector 将大语言模型引入特征构建过程，提高了特征更新的灵活性；但其检测能力仍依赖生成特征与后续分类器的质量，且对 package.json 中供应链元数据风险的单独建模仍有进一步扩展空间。

### 6.3 基于大语言模型的方法

大语言模型具备较强的代码理解、自然语言解释和上下文推理能力，因此近年来被用于恶意代码识别、行为解释和安全特征生成 [18,19,20]。与传统静态分析相比，大语言模型更擅长综合代码片段、命令含义和上下文描述给出语义判断；但在包级批量检测场景中，模型调用成本、上下文长度限制和输出稳定性仍是主要约束。
Zahan 等人提出 SecurityAI [20]，将 npm 包拆分和筛选后输入大语言模型，并通过提示工程辅助判断包是否恶意。该工作展示了大语言模型在恶意代码语义分析中的潜力，但也指出了数据集偏差、重复攻击样本、输出不确定性和大规模分析成本等问题。当软件包文件数量较多或代码规模较大时，直接调用大语言模型分析全量源码会带来较高时间与经济开销。
Huang 等人提出 SpiderScan [18]，基于图的行为建模与匹配检测恶意 NPM 包。SpiderScan 包含可疑行为提取器、脚本分析器、混淆检测器、恶意性检测器和恶意性验证器等组件。其中，脚本分析器分析 package.json 文件以提取安装阶段和导入阶段入口，并利用大语言模型判断安装阶段 shell 命令是否恶意；恶意性验证器则在部分易误报场景中结合动态分析与大语言模型进行确认。该方法能够定位恶意代码位置并降低误报，但其 LLM 使用重点主要集中在安装命令与验证阶段，对包名、版本、依赖字段以及更广泛 package.json 元数据风险的利用仍有扩展空间。
此外，已有工作也尝试将行为序列抽象与预训练语言模型结合，用于跨生态恶意软件包检测 [7]。这类方法通常先通过静态分析提取语言无关行为特征，再根据执行可能性和执行顺序组织为行为序列，最后由模型判断软件包是否恶意。行为序列建模提高了跨生态检测的一致性，但语言无关抽象也可能削弱对 NPM 特定入口机制、安装脚本和依赖配置风险的表达能力。

### 6.4 与本文工作的区别

综上，现有方法在效率、语义理解和鲁棒性之间各有取舍 [11,14,17,18,19,20]。规则方法高效且可解释，但难以覆盖未知变种；机器学习方法能够融合多类特征，但依赖特征设计质量，且对混淆和供应链元数据语义的表达不足；大语言模型方法提升了语义理解能力，但若直接用于全量源码分析，会受到成本和稳定性的限制。
与上述工作不同，MalnpmDetective 将大语言模型限定在 package.json 层面的高价值语义分析任务中，以较低成本提取安装脚本、入口字段、包名、版本和依赖配置中的供应链风险；源码侧则将 coding agent 的完整包审计能力用于离线特征发现，而不是在检测阶段持续调用 agent 分析全包。直接全包级 LLM 检测在大规模批量场景中仍面临成本和时延问题，尤其当软件包包含大量文件时，持续调用模型会产生较高 token 开销和响应延迟 [20]。因此，本文在线检测阶段通过 MalPacDetector 基础静态特征、API 行为计数、混淆模式特征、包级结构特征和监督式分类器完成可扩展的包级检测。本文还进一步引入面向 JavaScript/TypeScript 的语义保持对抗样本生成模块，用于评估检测器面对代码变种时的鲁棒性。该设计使 MalnpmDetective 不依赖单一规则或单一模型，而是通过多源证据融合覆盖恶意 NPM 包的不同攻击面。

表 11 从检测粒度、LLM 使用方式、元数据建模、结构特征和鲁棒性评估等维度概括了本文与代表性工作的差异。MalPacDetector、SpiderScan 与本文分别覆盖恶意 NPM 包检测中的不同技术问题：MalPacDetector 关注如何用 LLM 从恶意源码片段中发现行为特征，SpiderScan 关注如何用行为图建模和匹配可疑行为，本文关注如何把 package.json 中的供应链语义、源码中的可计数行为、混淆形态和包级文件结构统一映射到稳定的特征向量，并检验这种融合表示在包族隔离和代码变换条件下是否仍然有效。三者的主要输入、LLM 角色、输出表示和评估重点并不相同。

表 11 与代表性恶意 NPM 包检测工作的对比

| 方法 | 主要检测对象 | LLM 使用方式 | package.json 多字段语义 | 源码/行为建模 | 包级结构特征 | 代码变换鲁棒性评估 |
| ---- | ---- | ---- | ---- | ---- | ---- | ---- |
| AMALFI | 包版本与发布工件 | 不使用 LLM | 使用安装脚本和部分元数据 | 轻量语法与版本特征 | 部分使用 | 未系统评估 |
| DONAPI | 安装与导入阶段行为 | 不作为核心特征生成器 | 主要用于入口和脚本定位 | 行为序列、静态与动态分析 | 有限使用 | 未系统评估 |
| SpiderScan | 可疑行为图 | 识别敏感 API，并在部分场景确认恶意性 | 关注安装/导入入口和脚本 | 图行为建模与匹配 | 非核心 | 未以语义保持变换为核心评估 |
| MalPacDetector | 恶意源码片段与行为特征 | 面向恶意源码片段，自动总结恶意行为特征 | package.json 主要作为包含脚本的输入文件之一 | LLM 辅助源码行为特征生成与分类 | 非核心 | 未系统评估 |
| MalnpmDetective | 包级多源证据 | LLM 仅面向 package.json 多字段组合风险；coding agent 只用于离线特征发现，不进入检测阶段 | 显式建模包名、版本、依赖、入口、脚本和描述等组合风险 | 确定性 AST/API 计数与混淆模式 | 显式统计扩展名分布和语法健壮性 | 使用 JS/TS 语义保持对抗样本评估与增强 |

相对于 MalPacDetector [19]，本文的主要增量体现在 LLM 的任务边界和证据融合方式。MalPacDetector 的 LLM 过程面向恶意源码片段，目标是自动总结恶意行为特征；MalnpmDetective 的 LLM 过程面向 package.json，目标是把供应链元数据中的组合风险压缩为固定字段。检测阶段中，MalnpmDetective 依赖确定性特征提取器和监督式分类器融合多源证据。这一边界降低了包级批量检测中的上下文成本，也使 package.json 语义特征可以通过 RQ2 的单独特征实验、去除实验、分布统计和 grouped split 进行独立检验。

相对于 SpiderScan [18]，本文采用更轻量的特征向量表示。SpiderScan 通过图表示保留控制流和数据依赖关系，适合定位和确认具体恶意行为；MalnpmDetective 则将 MalPacDetector 基础静态特征、package.json 语义、API 行为强度、混淆痕迹和包级结构组织到同一分类器中联合建模。本文的对抗样本实验进一步评估这种包级表示面对语义保持代码变换时的稳定性。

## 7 结论与未来工作 Conclusion and Future Work

本文围绕恶意 NPM 包检测问题，设计并实现了 MalnpmDetective。该系统通过 LLM 驱动的 package.json 语义分析、AST/API 行为计数与包级静态特征提取、特征向量分类以及对抗样本生成等模块，构建了一条面向软件供应链安全场景的多阶段检测流水线。实验结果表明，融合 MalPacDetector 基础静态特征、package.json 语义、API 行为统计、混淆模式与包级结构后，系统在 MalnpmDB 原始集、增强集和 package-name/version grouped split 上都保持了较强的检测能力；分类器对照实验进一步说明，相同特征向量在 Random Forest、TabPFN 和 XGBoost 上均能取得接近结果，本文主要贡献来自包级多源证据表示而非某一个特定分类器。
本文工作的意义主要体现在两个方面。一方面，MalnpmDetective 证明了 package.json 语义、MalPacDetector 基础静态特征、API 行为计数、混淆模式与包级结构之间具有良好的互补性；另一方面，实验结果表明语义保持的对抗变换能够作为评估检测鲁棒性的有效补充，从而帮助系统更好地应对恶意样本的快速变种。
未来工作可从以下几个方向继续推进。第一，将 LLM 的分析范围从 package.json 扩展到安装脚本入口文件、可疑函数片段乃至跨文件行为链，以提升对隐蔽恶意逻辑的解释能力。第二，设计更系统的消融实验与跨数据集评测，验证不同特征在不同攻击家族上的稳定贡献。第三，扩展对抗样本生成策略，引入更复杂的数据流改写、跨文件载荷拆分与第三方依赖伪装，以更接近真实攻击者的规避方式。第四，将本文方法推广到 PyPI、RubyGems 等其他软件包生态，探索更具通用性的跨语言恶意包检测框架。

## 参考文献
[1] N. Zahan, T. Zimmermann, P. Godefroid, B. Murphy, C. Maddila, and L. Williams, “What are weak links in the npm supply chain?,” in Proc. IEEE/ACM 44th Int. Conf. Softw. Engineering: Softw. Eng. Pract. (ICSESEIP), Pittsburgh, PA, USA, May 2022, pp. 331–340.
[2] https://nx.dev/blog/s1ngularity-postmortem
[3] https://www.microsoft.com/en-us/security/blog/2026/04/01/mitigating-the-axios-npm-supply-chain-compromise/
[4] Markus Zimmermann, Cristian-Alexandru Staicu, Cam Tenny, Michael Pradel. Small World with High Risks: A Study of Security Threats in the npm Ecosystem[C]//Proceedings of the 28th USENIX Security Symposium. 2019: 995-1010.
[5] Piergiorgio Ladisa, Henrik Plate, Matias Martinez, Olivier Barais. SoK: Taxonomy of Attacks on Open-Source Software Supply Chains[C]//Proceedings of the 2023 IEEE Symposium on Security and Privacy. 2023: 1509-1526. https://doi.org/10.1109/SP46215.2023.10179304.
[6] Marc Ohm, Henrik Plate, Arnold Sykosch, Michael Meier. Backstabber's Knife Collection: A Review of Open Source Software Supply Chain Attacks[C]//Detection of Intrusions and Malware, and Vulnerability Assessment. 2020: 23-43. https://doi.org/10.1007/978-3-030-52683-2_2.
[7] Junan Zhang, Kaifeng Huang, Yiheng Huang, Bihuan Chen, Ruisi Wang, Chong Wang, Xin Peng. Killing Two Birds with One Stone: Malicious Package Detection in NPM and PyPI using a Single Model of Malicious Behavior Sequence[J]. ACM Transactions on Software Engineering and Methodology, 2025, 34(4): Article 104. https://doi.org/10.1145/3705304.
[8] Charlie Curtsinger, Benjamin Livshits, Benjamin Zorn, Christian Seifert. ZOZZLE: Fast and Precise In-Browser JavaScript Malware Detection[C]//Proceedings of the 20th USENIX Security Symposium. 2011.
[9] Konrad Rieck, Tammo Krueger, Andreas Dewald. Cujo: Efficient Detection and Prevention of Drive-by-Download Attacks[C]//Proceedings of the 26th Annual Computer Security Applications Conference. 2010: 31-39. https://doi.org/10.1145/1920261.1920267.
[10] Kunlun Ren, Weizhong Qiang, Yueming Wu, Yi Zhou, Deqing Zou, Hai Jin. An Empirical Study on the Effects of Obfuscation on Static Machine Learning-based Malicious JavaScript Detectors[C]//Proceedings of the 32nd ACM SIGSOFT International Symposium on Software Testing and Analysis. 2023: 1420-1432. https://doi.org/10.1145/3597926.3598146.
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
[24] Leo Breiman. Random Forests[J]. Machine Learning, 2001, 45(1): 5-32. https://doi.org/10.1023/A:1010933404324.
[25] Tianqi Chen, Carlos Guestrin. XGBoost: A Scalable Tree Boosting System[C]//Proceedings of the 22nd ACM SIGKDD International Conference on Knowledge Discovery and Data Mining. 2016: 785-794. https://doi.org/10.1145/2939672.2939785.
[26] Noah Hollmann, Samuel Müller, Katharina Eggensperger, Frank Hutter. TabPFN: A Transformer That Solves Small Tabular Classification Problems in a Second[C]//Proceedings of the International Conference on Learning Representations. 2023.
[27] Yu Zhang, Haipeng Qu, Lingyun Ying, Linghui Wang. Maldet: An Automated Malicious npm Package Detector Based on Behavior Characteristics and Attack Vectors[C]//Proceedings of the 2024 IEEE International Conference on Trust, Security and Privacy in Computing and Communications. 2024: 1942-1947. https://doi.org/10.1109/TrustCom63139.2024.00269.
