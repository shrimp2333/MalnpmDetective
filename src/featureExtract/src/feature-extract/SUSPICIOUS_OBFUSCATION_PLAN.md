# 可疑混淆检测方案（includeSuspiciousObfuscate）

## 一、问题分析

### 当前问题
- `includeObfuscatedCode` 检测所有混淆代码，包括良性的代码压缩
- 导致误报率增加，因为良性代码也经常使用混淆/压缩

### 解决方案
- 将 `includeObfuscatedCode` 改为 `includeSuspiciousObfuscate`
- **只检测恶意代码中常见的混淆模式**，排除良性代码压缩的特征

## 二、恶意代码 vs 良性代码的混淆特征对比

### 恶意代码中的混淆特征（需要检测）

1. **十六进制转义序列混淆** (`\x76\x6d` = "vm")
   - 特征：字符串中使用大量十六进制转义序列
   - 示例：`require('\x76\x6d')['\x72\x75\x6e\x49\x6e\x54\x68\x69\x73\x43\x6f\x6e\x74\x65\x78\x74']`
   - 良性代码：很少使用这种模式

2. **字符串数组混淆** (`_0xee82`, `_0xf9a0`)
   - 特征：`var _0xXXX = ['\x68\x74\x74\x70\x73', ...]` + `_0xXXX[0]`
   - 示例：`var _0xee82=['\x68\x74\x74\x70\x73','\x2E','\x6A\x6F\x69\x6E',...]`
   - 良性代码：webpack/terser 压缩通常不使用这种模式

3. **十六进制标识符** (`_0x18a315`, `_0xeb71`)
   - 特征：`_0x` 开头的十六进制标识符
   - 示例：`var _0x18a315=_0xeb71;`
   - 良性代码：webpack/terser 压缩通常使用短标识符（`a`, `b`, `c`），而不是 `_0x` 格式

4. **Packer 混淆** (`eval(function(p,a,c,k,e,d){...})`)
   - 特征：`eval()` + 函数参数模式 `p,a,c,k,e,d`
   - 示例：`eval(function(p,a,c,k,e,d){...})`
   - 良性代码：很少使用这种模式

5. **数组 reverse().join() 模式**
   - 特征：`array.reverse().join("")` 或 `array.join().reverse()`
   - 示例：`["x", "WI"].reverse().join("").toLowerCase()`
   - 良性代码：正常代码很少使用这种模式

6. **字符串拼接混淆 + 恶意行为**
   - 特征：`"regi" + "stry"` 拼接 + 结合网络/文件系统操作
   - 示例：`["npm", "config", "regi" + "stry"].join("_")`
   - 良性代码：字符串拼接本身是正常的，但结合恶意行为就是可疑的

7. **Base64/Hex 编码的字符串 + 动态执行**
   - 特征：`Buffer.from("hex_string", "hex").toString()` + `eval()` 或 `require()`
   - 示例：`require(Buffer.from("2e2f746573742f64617461", "hex").toString())`
   - 良性代码：编码本身是正常的，但结合动态执行就是可疑的

### 良性代码中的混淆特征（需要排除）

1. **Webpack/Terser 压缩**
   - 特征：短标识符（`a`, `b`, `c`），不是 `_0x` 格式
   - 特征：通常有 source map 或注释
   - 特征：变量名短但语义清晰（如 `require`, `module`, `exports`）

2. **生产环境代码压缩**
   - 特征：通常有 `/*!` 或 `//` 注释
   - 特征：文件名通常包含 `.min.js` 或 `.prod.js`
   - 特征：不会使用十六进制转义序列混淆字符串

3. **正常的代码压缩工具**
   - 特征：不会使用 Packer 混淆
   - 特征：不会使用数组 reverse().join() 模式
   - 特征：不会使用十六进制转义序列混淆字符串

## 三、可疑混淆检测规则（includeSuspiciousObfuscate）

### 规则1：十六进制转义序列混淆（高置信度）
```typescript
// 检测字符串中的十六进制转义序列
// 条件：连续3个以上十六进制转义序列，且密度 > 30%
const hasHexEscapeObfuscation = 
  features.metrics.maxConsecutiveHexEscapes > 3 && 
  features.metrics.hexEscapeDensity > 0.3 &&
  features.metrics.suspiciousHexEscapeContext > 0
```

### 规则2：字符串数组混淆（高置信度）
```typescript
// 检测字符串数组混淆模式
// 条件：检测到字符串数组变量 + 数组访问
const hasStringArrayObfuscation = features.metrics.stringArrayObfuscation
```

### 规则3：十六进制标识符混淆（中置信度）
```typescript
// 检测 _0x 开头的十六进制标识符
// 条件：混淆标识符数量 > 3（避免误报单个标识符）
const hasHexIdentifierObfuscation = 
  features.metrics.confusingIdentifierCount > 3 &&
  features.obfuscationTypes.includes('hex_identifier')
```

### 规则4：Packer 混淆（高置信度）
```typescript
// 检测 Packer 混淆模式
// 条件：检测到 Packer 模式，或 eval() + .split('|') 组合
const hasPackerPattern = features.metrics.packerPattern || 
                         (features.metrics.evalCallCount > 0 && 
                          features.metrics.splitPipeCount > 0)
```

### 规则5：数组 reverse().join() 模式（高置信度）
```typescript
// 检测数组 reverse().join() 模式
// 条件：检测到1次即可判定为可疑（正常代码很少使用）
const hasArrayReverseJoin = features.metrics.arrayReverseJoinCount > 0
```

### 规则6：字符串拼接混淆 + 恶意行为（中置信度）
```typescript
// 检测字符串拼接混淆 + 恶意行为
// 条件：字符串拼接 > 3 且 数组 join + 拼接 > 1 且 有网络/文件系统操作
const hasStringArrayCombination = 
  features.metrics.stringConcatenationCount > 3 && 
  features.metrics.arrayJoinWithConcatenation > 1 &&
  (hasNetworkRequest || hasFileSystemAccess || hasDynamicExecution)
```

### 规则7：Base64/Hex 编码 + 动态执行（高置信度）
```typescript
// 检测 Base64/Hex 编码 + 动态执行
// 条件：编码函数调用 > 2 且 eval() 调用 > 0
const hasEncodedDynamicExecution = 
  features.metrics.encodingFunctionCallCount > 2 && 
  features.metrics.evalCallCount > 0
```

### 规则8：eval() + 超长字符串 + 转义字符（高置信度）
```typescript
// 检测 eval() + 超长字符串 + 转义字符
// 条件：eval() 调用 + 超长字符串 + 转义字符密度 > 15%
const hasEvalWithObfuscation = 
  features.metrics.evalCallCount > 0 && 
  features.metrics.longStringCount > 0 && 
  features.metrics.escapeSequenceDensity > 0.15
```

### 规则9：十六进制转义序列 + 动态执行（高置信度）
```typescript
// 检测十六进制转义序列 + 动态执行
// 条件：可疑上下文中的十六进制转义序列 > 0 且 eval() 调用 > 0
const hasHexEscapeWithDynamicExecution = 
  features.metrics.suspiciousHexEscapeContext > 0 && 
  (features.metrics.evalCallCount > 0 || features.metrics.maxConsecutiveHexEscapes > 5)
```

## 四、排除良性混淆的规则

### 排除规则1：Webpack/Terser 压缩特征
```typescript
// 如果检测到 webpack/terser 压缩特征，降低权重
const isWebpackTerserCompression = 
  code.includes('webpack') || 
  code.includes('terser') || 
  code.includes('uglify') ||
  code.includes('/*!') ||  // 压缩工具通常保留版权注释
  code.includes('sourceMappingURL')  // source map

// 如果检测到这些特征，且没有其他可疑特征，则排除
if (isWebpackTerserCompression && !hasOtherSuspiciousFeatures) {
  return false
}
```

### 排除规则2：短标识符混淆（良性）
```typescript
// 如果只有短标识符混淆（`a`, `b`, `c`），且没有 _0x 标识符，则排除
const hasOnlyShortIdentifiers = 
  features.metrics.confusingIdentifierCount > 0 &&
  !features.obfuscationTypes.includes('hex_identifier') &&
  features.metrics.avgIdentifierLength < 2

if (hasOnlyShortIdentifiers && !hasOtherSuspiciousFeatures) {
  return false
}
```

### 排除规则3：生产环境代码压缩（良性）
```typescript
// 如果文件名包含 `.min.js` 或 `.prod.js`，且没有其他可疑特征，则降低权重
const isProductionBuild = 
  fileName.includes('.min.js') || 
  fileName.includes('.prod.js') ||
  fileName.includes('.bundle.js')

// 如果检测到这些特征，且没有其他可疑特征，则排除
if (isProductionBuild && !hasOtherSuspiciousFeatures) {
  return false
}
```

## 五、综合判断逻辑

```typescript
// 可疑混淆检测函数
function detectSuspiciousObfuscation(
  features: ObfuscationFeatures,
  code: string,
  fileName: string,
  hasNetworkRequest: boolean,
  hasFileSystemAccess: boolean,
  hasDynamicExecution: boolean
): boolean {
  // 排除良性混淆
  const isWebpackTerserCompression = 
    code.includes('webpack') || 
    code.includes('terser') || 
    code.includes('uglify') ||
    code.includes('/*!') ||
    code.includes('sourceMappingURL')
  
  const isProductionBuild = 
    fileName.includes('.min.js') || 
    fileName.includes('.prod.js') ||
    fileName.includes('.bundle.js')
  
  const hasOnlyShortIdentifiers = 
    features.metrics.confusingIdentifierCount > 0 &&
    !features.obfuscationTypes.includes('hex_identifier') &&
    features.metrics.avgIdentifierLength < 2
  
  // 如果只有良性混淆特征，且没有其他可疑特征，则排除
  if ((isWebpackTerserCompression || isProductionBuild || hasOnlyShortIdentifiers) && 
      !hasNetworkRequest && 
      !hasFileSystemAccess && 
      !hasDynamicExecution) {
    return false
  }
  
  // 检测可疑混淆规则
  const suspiciousRules = [
    // 规则1：十六进制转义序列混淆
    features.metrics.maxConsecutiveHexEscapes > 3 && 
    features.metrics.hexEscapeDensity > 0.3 &&
    features.metrics.suspiciousHexEscapeContext > 0,
    
    // 规则2：字符串数组混淆
    features.metrics.stringArrayObfuscation,
    
    // 规则3：十六进制标识符混淆（需要 > 3 个）
    features.metrics.confusingIdentifierCount > 3 &&
    features.obfuscationTypes.includes('hex_identifier'),
    
    // 规则4：Packer 混淆
    features.metrics.packerPattern || 
    (features.metrics.evalCallCount > 0 && features.metrics.splitPipeCount > 0),
    
    // 规则5：数组 reverse().join() 模式
    features.metrics.arrayReverseJoinCount > 0,
    
    // 规则6：字符串拼接混淆 + 恶意行为
    features.metrics.stringConcatenationCount > 3 && 
    features.metrics.arrayJoinWithConcatenation > 1 &&
    (hasNetworkRequest || hasFileSystemAccess || hasDynamicExecution),
    
    // 规则7：Base64/Hex 编码 + 动态执行
    features.metrics.encodingFunctionCallCount > 2 && 
    features.metrics.evalCallCount > 0,
    
    // 规则8：eval() + 超长字符串 + 转义字符
    features.metrics.evalCallCount > 0 && 
    features.metrics.longStringCount > 0 && 
    features.metrics.escapeSequenceDensity > 0.15,
    
    // 规则9：十六进制转义序列 + 动态执行
    features.metrics.suspiciousHexEscapeContext > 0 && 
    (features.metrics.evalCallCount > 0 || features.metrics.maxConsecutiveHexEscapes > 5)
  ]
  
  // 满足任一规则即判定为可疑混淆
  return suspiciousRules.some(rule => rule === true)
}
```

## 六、实施步骤

### 步骤1：修改 ObfuscationDetector.ts
- 添加 `detectSuspiciousObfuscation` 函数
- 修改 `detectObfuscation` 函数，添加 `isSuspiciousObfuscated` 字段

### 步骤2：修改 AST.ts
- 将 `includeObfuscatedCode` 改为 `includeSuspiciousObfuscate`
- 调用 `detectSuspiciousObfuscation` 函数，而不是直接使用 `isObfuscated`

### 步骤3：修改 PackageFeatureInfo.ts
- 将 `includeObfuscatedCode: boolean` 改为 `includeSuspiciousObfuscate: boolean`

### 步骤4：修改 index.ts
- 将 CSV 输出中的 `includeObfuscatedCode` 改为 `includeSuspiciousObfuscate`

### 步骤5：修改 PositionRecorder.ts
- 将 `includeObfuscatedCode: []` 改为 `includeSuspiciousObfuscate: []`

### 步骤6：测试和验证
- 测试恶意样本：确保能检测到可疑混淆
- 测试良性样本：确保不会误报良性代码压缩

## 七、预期效果

### 预期改进
1. **降低误报率**：排除良性代码压缩的混淆特征
2. **提高准确率**：只检测恶意代码中常见的混淆模式
3. **保持检测能力**：仍然能检测到恶意代码中的混淆

### 风险评估
- **风险1**：可能漏报一些使用良性混淆工具的恶意代码
  - **缓解措施**：结合其他特征（网络、文件系统、动态执行）进行综合判断
- **风险2**：排除规则可能过于严格
  - **缓解措施**：先实施基本规则，根据测试结果调整阈值

## 八、后续优化方向

1. **机器学习方法**：使用机器学习模型区分恶意和良性混淆
2. **上下文感知**：根据代码上下文（文件名、目录结构）调整检测策略
3. **动态阈值**：根据代码规模和复杂度动态调整阈值
4. **白名单机制**：建立已知良性混淆工具的白名单

