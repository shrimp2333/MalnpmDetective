/**
 * 可疑混淆代码检测器
 *
 * 只检测恶意代码中常见的混淆模式：
 * 1. 字符串数组混淆（字符数组拼接）
 * 2. Packer 混淆（eval(function(p,a,c,k,e,d){...}) 或保守条件下的 eval("...(function...decodeURI...)")）
 * 3. javascript-obfuscator 类整段壳（源码前缀扫描，见 scanJsObfuscatorShellPrefix）
 */

import traverse from '@babel/traverse'
import type { NodePath } from '@babel/traverse'
import * as t from '@babel/types'

export interface SuspiciousObfuscationFeatures {
  // 是否检测到可疑混淆
  isSuspiciousObfuscated: boolean
  // 混淆类型信息
  obfuscationTypes: string[]
  // 量化特征
  metrics: {
    // 字符串数组混淆检测
    stringArrayObfuscation: boolean       // 检测 _xxx = '...' + _xxx[0] 模式

    // Packer 混淆检测
    packerPattern: boolean                 // 检测到 Packer 模式
    evalCallCount: number                  // eval() 调用次数

    // 新增：数组拼接混淆检测
    arrayJoinObfuscation: boolean         // 检测 ["a","b"].join/reverse 模式
    arrayJoinComplexity: number           // 拼接复杂度计数

    // 新增：函数注释提取检测
    commentCharExtraction: boolean         // 从函数 toString 注释提取字符

    // 新增：Base64 篡改检测
    base64Tampering: boolean              // Base64 结果被篡改

    // 新增：动态方法调用检测
    dynamicMethodCall: boolean           // http[expr]() 等动态调用
    dynamicMethodTargets: string[]         // 检测到的目标模块名

    // 新增：Base64 解码后执行检测
    base64DecodeThenExecute: boolean     // Base64 解码结果直接用于执行
    base64DecodedVars: string[]           // 被追踪的 Base64 解码变量名

    // 新增：Hex 编码模块加载检测（方案 B）
    hexEncodedModuleLoading: boolean     // Hex 编码加载敏感模块（如 require('\x76\x6d')）
    hexEncodedModuleNames: string[]       // 检测到的 hex 编码模块名

    // 新增：Hex 混淆的动态代码执行（方案 B）
    hexObfuscatedExecution: boolean       // Hex 字符串 + 动态属性访问 + 函数调用
    hexObfuscatedPatterns: string[]        // 检测到的具体模式

    // 新增：纯 Hex 字符串 Buffer 解码检测（选项 A）
    hexStringBufferDecode: boolean        // 纯 hex 字符串 + Buffer.from(x, "hex") 解码
    hexDecodedNetworkTargets: string[]      // 解码后用于网络的目标

    // 新增：javascript-obfuscator 类「整段壳」前缀启发式（无 eval+Packer 时补漏）
    jsObfuscatorShell: boolean
    jsObfuscatorShellOxIdCount: number
    jsObfuscatorShellHexLitCount: number
    jsObfuscatorShellBracketFromCharCodeCount: number
    jsObfuscatorShellDecodePipeline: boolean
  }
}

/** 静态 eval 实参可还原为单一字符串时取出（不含拼接、插值） */
function getStaticStringFromEvalArgument (expr: t.Expression): string | null {
  if (t.isStringLiteral(expr)) return expr.value
  if (t.isTemplateLiteral(expr) && expr.expressions.length === 0 && expr.quasis.length === 1) {
    const q = expr.quasis[0].value
    if (q.cooked != null) return q.cooked
    return q.raw
  }
  return null
}

/**
 * eval("...") / eval(`...`) 超长源码字符串载荷（运行时解开，AST 中无法看到内层函数体）。
 * 多条件与/或，避免 eval('1+1')、短片段等良性用法。
 */
function isSuspiciousEvalStringPayload (payload: string): boolean {
  const MIN_LEN = 2048
  if (payload.length < MIN_LEN) return false

  const hasExecutableChunk =
    payload.includes('(function') ||
    payload.includes('function(') ||
    /(?:^|[^\w$.])function\s*[\w$]*\s*\(/.test(payload)
  if (!hasExecutableChunk) return false

  const hasDecode =
    payload.includes('decodeURI') ||
    payload.includes('decodeURIComponent')
  const hasCharCode =
    payload.includes('charCodeAt') ||
    payload.includes('fromCharCode')
  const urlEncodedTokens = (payload.match(/%[0-9A-Fa-f]{2}/g) ?? []).length
  const hasOctalObfuscation = /\b0o[0-7]+\b/i.test(payload)
  const hexLiteralCount = (payload.match(/\b0x[0-9a-f]{2,}\b/gi) ?? []).length

  if (hasDecode && (hasCharCode || urlEncodedTokens >= 16 || hexLiteralCount >= 12)) {
    return true
  }
  if (hasOctalObfuscation && hexLiteralCount >= 8 && hasCharCode) {
    return true
  }
  if (urlEncodedTokens >= 40 && hasCharCode) {
    return true
  }
  return false
}

/** 供 AST 侧与 Packer 检测共用：首参为静态字符串且满足可疑载荷启发式 */
export function expressionIsSuspiciousEvalStringPayload (expr: t.Expression): boolean {
  const s = getStaticStringFromEvalArgument(expr)
  if (s == null) return false
  return isSuspiciousEvalStringPayload(s)
}

/**
 * 检测 AST 中的可疑混淆代码
 *
 * 检测恶意代码中常见的混淆模式：
 * 1. 字符串数组混淆（字符数组拼接）：var _xxx = '...' + _xxx[0]
 * 2. Packer 混淆：eval(function(p,a,c,k,e,d){...})；或 eval 首参为静态超长混淆字符串载荷（见 expressionIsSuspiciousEvalStringPayload）
 * 3. 数组拼接混淆：["a","b"].reverse().join("") / ["a","b"].join("")
 * 4. 函数注释提取：func.toString().split().filter(//).map()
 * 5. Base64 篡改：buff.toString("base64").slice() + "xxx" + slice()
 * 6. 动态方法调用：http[expr]() / https[fnName]()
 * 7. Base64 解码后执行：var x = Buffer.from("...", "base64").toString(); spawn(x, ...)
 * 8. Hex 编码模块加载：require('\x76\x6d')（加载 vm 等敏感模块）
 * 9. Hex 混淆的动态执行：require('\x76\x6d')['\x72\x75...'](...)
 * 10. 纯 Hex 字符串 Buffer 解码："636f70..." + Buffer.from(x, "hex") 用于网络请求
 * 11. javascript-obfuscator 类整段壳：源码前缀上 _0x 密度 + 十六进制字面量等（需传入 sourceCode）
 *
 * @param ast AST 节点
 * @param sourceCode 原始源码（可选）。传入时在前缀窗口上做 js-obfuscator 壳检测，与 AST 互为补充。
 * @returns 可疑混淆特征
 */
export function detectSuspiciousObfuscation(ast: t.Node, sourceCode?: string): SuspiciousObfuscationFeatures {
  const features: SuspiciousObfuscationFeatures = {
    isSuspiciousObfuscated: false,
    obfuscationTypes: [],
    metrics: {
      stringArrayObfuscation: false,
      packerPattern: false,
      evalCallCount: 0,
      arrayJoinObfuscation: false,
      arrayJoinComplexity: 0,
      commentCharExtraction: false,
      base64Tampering: false,
      dynamicMethodCall: false,
      dynamicMethodTargets: [],
      base64DecodeThenExecute: false,
      base64DecodedVars: [],
      hexEncodedModuleLoading: false,
      hexEncodedModuleNames: [],
      hexObfuscatedExecution: false,
      hexObfuscatedPatterns: [],
      hexStringBufferDecode: false,
      hexDecodedNetworkTargets: [],
      jsObfuscatorShell: false,
      jsObfuscatorShellOxIdCount: 0,
      jsObfuscatorShellHexLitCount: 0,
      jsObfuscatorShellBracketFromCharCodeCount: 0,
      jsObfuscatorShellDecodePipeline: false
    }
  }
  
  // 用于跟踪字符串数组变量
  const stringArrayVars: Set<string> = new Set()
  
  // 辅助函数：根据 init 值判断是否为字符串数组变量并加入 set
  function addStringArrayVarIfMatch(varName: string, init: t.Expression | null | undefined) {
    if (!init || !/^_[a-zA-Z0-9]+$/.test(varName)) return
    // 排除 webpack/rollup 生成的变量名模式（如 _0x123abc）以减少误报
    if (/^_0x[a-f0-9]+$/i.test(varName)) return
    if (t.isStringLiteral(init)) {
      if (init.value.length > 20) stringArrayVars.add(varName)
    } else if (t.isArrayExpression(init)) {
      const elements = init.elements
      if (elements.length >= 3) {
        const allStrings = elements.every(el => el && t.isStringLiteral(el))
        if (allStrings) {
          // 新增：检查平均元素长度，排除合法的常量定义（如 ['drawline', 'drawopenpath']）
          // 恶意混淆通常使用短片段（如 ["s","p","a","w","n"]），平均长度 < 3
          // 合法代码使用完整单词，平均长度 > 5
          const stringElements = elements as t.StringLiteral[]
          const avgLen = stringElements.reduce((sum, el) => sum + el.value.length, 0) / stringElements.length
          if (avgLen < 5) {
            stringArrayVars.add(varName)
          }
        }
      }
    }
  }

  // 第一遍：收集所有字符串数组变量（避免遍历顺序导致漏检）
  traverse(ast, {
    // 模式1: var/let/const _xxx = '...' 或 _xxx = ["a","b",...]
    VariableDeclarator(path: NodePath<t.VariableDeclarator>) {
      if (!t.isIdentifier(path.node.id)) return
      addStringArrayVarIfMatch(path.node.id.name, path.node.init)
    },
    // 模式2: _xxx = '...' 或 _xxx = ["a","b",...]（全局赋值，无 var/let/const，github-jquery-widgets 等常用）
    AssignmentExpression(path: NodePath<t.AssignmentExpression>) {
      if (path.node.operator !== '=') return
      if (!t.isIdentifier(path.node.left)) return
      addStringArrayVarIfMatch(path.node.left.name, path.node.right)
    }
  })

  // 第二遍：检测字符串数组访问及 Packer 混淆
  traverse(ast, {
    // 检测字符串数组访问: _xxx[0] 或 _xxx["0"]
    MemberExpression(path: NodePath<t.MemberExpression>) {
      if (!t.isIdentifier(path.node.object)) return
      const varName = path.node.object.name
      if (!stringArrayVars.has(varName)) return

      const prop = path.node.property
      // 支持 NumericLiteral (_xxx[0]) 和 StringLiteral (_xxx["0"])
      const isNumericIndex = t.isNumericLiteral(prop) ||
        (t.isStringLiteral(prop) && /^\d+$/.test(prop.value))
      if (isNumericIndex) {
        features.metrics.stringArrayObfuscation = true
        if (!features.obfuscationTypes.includes('string_array')) {
          features.obfuscationTypes.push('string_array')
        }
      }
    },
    
    // 检测 Packer 混淆：eval(function(p,a,c,k,e,d){...}) 或 eval((function(p,a,c,k,e,d){...})(...))
    // 注意：不再计入普通 eval 调用次数，只检测 Packer 模式以减少误报
    CallExpression(path: NodePath<t.CallExpression>) {
      // 检测 eval() 调用
      if (t.isIdentifier(path.node.callee)) {
        const funcName = path.node.callee.name.toLowerCase()

        if (funcName === 'eval') {
          // 只检测 Packer 模式，不再计入普通 eval 调用
          // 模式1: eval(function(p,a,c,k,e,d){...})
          // 模式2: eval((function(p,a,c,k,e,d){...})('...'))  ← IIFE，Packer 常用写法
          if (path.node.arguments.length > 0) {
            const firstArg = path.node.arguments[0]
            let funcNode: t.FunctionExpression | t.ArrowFunctionExpression | null = null
            if (t.isFunctionExpression(firstArg) || t.isArrowFunctionExpression(firstArg)) {
              funcNode = firstArg
            } else if (t.isCallExpression(firstArg) &&
                       (t.isFunctionExpression(firstArg.callee) || t.isArrowFunctionExpression(firstArg.callee))) {
              // IIFE: (function(p,a,c,k,e,d){...})(...) 作为 eval 的第一个参数
              funcNode = firstArg.callee as t.FunctionExpression | t.ArrowFunctionExpression
            }
            if (funcNode) {
              const params = funcNode.params
              // 检测 Packer 参数模式：p,a,c,k,e,d 或类似（4-6个参数）
              if (params.length >= 4 && params.length <= 6) {
                const paramNames = params
                  .map(p => t.isIdentifier(p) ? p.name : '')
                  .filter(name => name.length > 0)
                  .join(',')

                // Packer 典型参数：p,a,c,k,e,d 或 p,a,c,k,e
                // 检查是否包含 Packer 的典型参数名
                const packerParamPattern = /^[p,a,c,k,e,d]+$/
                const paramChars = paramNames.replace(/,/g, '')
                if (packerParamPattern.test(paramChars) ||
                    (paramNames.includes('p') && paramNames.includes('a') && paramNames.includes('c'))) {
                  features.metrics.packerPattern = true
                  if (!features.obfuscationTypes.includes('packer')) {
                    features.obfuscationTypes.push('packer')
                  }
                }
              }
            }
            if (
              !features.metrics.packerPattern &&
              t.isExpression(firstArg) &&
              expressionIsSuspiciousEvalStringPayload(firstArg)
            ) {
              features.metrics.packerPattern = true
              if (!features.obfuscationTypes.includes('eval_string_payload')) {
                features.obfuscationTypes.push('eval_string_payload')
              }
            }
          }
        }
      }
    }
  })
  
  // 第三遍：检测新型混淆模式
  // 用于跟踪可能的 Base64 篡改链
  const base64Vars = new Set<string>()  // 存储被赋值为 Base64 结果的变量名
  let hasBase64TamperingPattern = false

  traverse(ast, {
    // 1. 数组拼接混淆检测：["str"].join() 或 ["str"].reverse().join()
    CallExpression(path: NodePath<t.CallExpression>) {
      const { callee } = path.node
      if (!t.isMemberExpression(callee)) return

      // 检测 .join()
      if (t.isIdentifier(callee.property, { name: "join" })) {
        const obj = callee.object
        let isObfuscatedJoin = false

        // 辅助函数：检查数组元素的平均长度（用于区分恶意混淆 vs 合法代码）
        function checkObfuscatedArrayElements(arr: t.ArrayExpression): boolean {
          // 快速路径：如果数组太大，跳过详细检查以避免性能问题
          if (arr.elements.length > 1000) {
            // 大数组通常是合法代码（如 webpack 打包），视为非混淆
            return false
          }
          const stringElements = arr.elements.filter(el => el && t.isStringLiteral(el)) as t.StringLiteral[]
          if (stringElements.length === 0) return false
          // 防止除以零
          if (stringElements.length === 0) return false
          const avgLen = stringElements.reduce((sum, el) => sum + el.value.length, 0) / stringElements.length
          // 平均长度 < 5 视为混淆（如 ["s","p","a","w","n"]）
          // 平均长度 >= 5 视为合法（如 ['drawline', 'drawopenpath'] 或长文本）
          return avgLen < 5
        }

        // 模式A: 直接字符串数组 .join()
        // 阈值 >= 5 元素，且平均元素长度 < 5（排除 plotly.js 的合法长文本数组）
        if (t.isArrayExpression(obj) &&
            obj.elements.length >= 5 &&
            obj.elements.every(el => el === null || t.isStringLiteral(el)) &&
            checkObfuscatedArrayElements(obj)) {
          isObfuscatedJoin = true
          features.metrics.arrayJoinComplexity += obj.elements.length
        }

        // 模式B: .reverse().join() (ca-bucky-client 主要模式)
        // 同样检查平均元素长度
        if (t.isCallExpression(obj) &&
            t.isMemberExpression(obj.callee) &&
            t.isIdentifier(obj.callee.property, { name: "reverse" })) {
          const arr = obj.callee.object
          if (t.isArrayExpression(arr) &&
              arr.elements.length >= 5 &&
              arr.elements.every(el => el === null || t.isStringLiteral(el)) &&
              checkObfuscatedArrayElements(arr)) {
            isObfuscatedJoin = true
            features.metrics.arrayJoinComplexity += arr.elements.length * 2 // reverse 增加复杂度
          }
        }

        // 模式C: ["a","b"].reverse().join("").toLowerCase() 等链式调用
        // 同样检查平均元素长度
        if (t.isCallExpression(obj)) {
          const innerCallee = obj.callee
          if (t.isMemberExpression(innerCallee) &&
              t.isIdentifier(innerCallee.property, { name: "reverse" })) {
            const arr = innerCallee.object
            if (t.isArrayExpression(arr) &&
                arr.elements.length >= 5 &&
                checkObfuscatedArrayElements(arr)) {
              isObfuscatedJoin = true
              features.metrics.arrayJoinComplexity += arr.elements.length * 2
            }
          }
        }

        if (isObfuscatedJoin && !features.metrics.arrayJoinObfuscation) {
          features.metrics.arrayJoinObfuscation = true
          if (!features.obfuscationTypes.includes('array_join_obfuscation')) {
            features.obfuscationTypes.push('array_join_obfuscation')
          }
        }
      }

      // 2. 动态方法调用检测：http[expr]() 或 https[fnName]()
      // 也包括一般对象的动态方法调用 obj[method]()
      if (callee.computed) {
        const obj = callee.object
        if (t.isIdentifier(obj)) {
          const targetModules = ['http', 'https', 'request', 'axios', 'fetch']
          if (targetModules.includes(obj.name)) {
            features.metrics.dynamicMethodCall = true
            if (!features.metrics.dynamicMethodTargets.includes(obj.name)) {
              features.metrics.dynamicMethodTargets.push(obj.name)
            }
            if (!features.obfuscationTypes.includes('dynamic_method_call')) {
              features.obfuscationTypes.push('dynamic_method_call')
            }
          }
        }
      }

      // 3. 函数注释字符提取检测
      // 模式：xxx.toString().split().filter(x => x.includes("//")).map()
      if (isCommentCharExtractionPattern(path.node)) {
        features.metrics.commentCharExtraction = true
        if (!features.obfuscationTypes.includes('comment_char_extraction')) {
          features.obfuscationTypes.push('comment_char_extraction')
        }
      }

      // 4. 检测 Base64 转换并追踪变量
      // 模式：xxx.toString("base64")
      if (t.isIdentifier(callee.property, { name: "toString" }) &&
          path.node.arguments.length === 1 &&
          t.isStringLiteral(path.node.arguments[0], { value: "base64" })) {
        // 检查是否是赋值给变量
        const parent = path.parent
        if (t.isVariableDeclarator(parent) && t.isIdentifier(parent.id)) {
          base64Vars.add(parent.id.name)
        } else if (t.isAssignmentExpression(parent) && t.isIdentifier(parent.left)) {
          base64Vars.add(parent.left.name)
        }
      }

      // 5. 检测 Base64 篡改模式：变量.slice() 参与 + 运算
      // 模式：d.slice(0, 2) + "poo" + d.slice(2)
      if (t.isIdentifier(callee.property, { name: "slice" })) {
        const obj = callee.object
        if (t.isIdentifier(obj) && base64Vars.has(obj.name)) {
          // 检查是否作为 + 运算的操作数
          const parent = path.parent
          if (t.isBinaryExpression(parent) && parent.operator === "+") {
            hasBase64TamperingPattern = true
          }
          // 链式调用：d.slice().slice() 或 d.slice() + ...
          if (t.isCallExpression(parent) || t.isBinaryExpression(parent)) {
            hasBase64TamperingPattern = true
          }
        }
      }
    }
  })

  // 设置 Base64 篡改检测结果
  if (hasBase64TamperingPattern && base64Vars.size > 0) {
    features.metrics.base64Tampering = true
    if (!features.obfuscationTypes.includes('base64_tampering')) {
      features.obfuscationTypes.push('base64_tampering')
    }
  }

  // 第四遍：检测 Base64 解码后执行
  // 检测模式：var x = Buffer.from("...", 'base64').toString(); spawn(x, ...)
  let hasBase64DecodeThenExecute = false
  const base64DecodedVars = new Set<string>()  // 存储 Base64 解码后的变量名

  // 先收集 Base64 解码变量：var x = Buffer.from("...", "base64").toString()
  traverse(ast, {
    VariableDeclarator(path: NodePath<t.VariableDeclarator>) {
      if (!t.isIdentifier(path.node.id)) return

      const init = path.node.init
      if (!init || !t.isCallExpression(init)) return

      // 检查是否是 Buffer.from("...", "base64").toString() 模式
      if (isBufferFromBase64ToString(init)) {
        base64DecodedVars.add(path.node.id.name)
      }
    },
    AssignmentExpression(path: NodePath<t.AssignmentExpression>) {
      if (path.node.operator !== '=') return
      if (!t.isIdentifier(path.node.left)) return

      const right = path.node.right
      if (!t.isCallExpression(right)) return

      // 检查是否是 Buffer.from("...", "base64").toString() 模式
      if (isBufferFromBase64ToString(right)) {
        base64DecodedVars.add(path.node.left.name)
      }
    }
  })

  // 收集 Base64 解码变量名到特征中
  base64DecodedVars.forEach(varName => {
    features.metrics.base64DecodedVars.push(varName)
  })

  // 合并 base64Vars（篡改检测用的）和 base64DecodedVars（解码执行用的）
  const allBase64Vars = new Set(Array.from(base64Vars).concat(Array.from(base64DecodedVars)))

  traverse(ast, {
    // 检测 Base64 解码变量是否用于执行
    CallExpression(path: NodePath<t.CallExpression>) {
      const { callee } = path.node

      // 检查是否是 child_process 的执行函数
      let isExecutionFunction = false

      // 模式1: spawn/exec/execSync 直接调用
      if (t.isIdentifier(callee)) {
        const execFunctions = ['spawn', 'exec', 'execSync', 'fork', 'execFile']
        if (execFunctions.includes(callee.name)) {
          isExecutionFunction = true
        }
      }

      // 模式2: child_process.spawn() 成员调用
      if (t.isMemberExpression(callee) && t.isIdentifier(callee.property)) {
        const execFunctions = ['spawn', 'exec', 'execSync', 'fork', 'execFile']
        if (execFunctions.includes(callee.property.name)) {
          isExecutionFunction = true
        }
      }

      // 模式3: require('child_process').spawn() 等
      if (t.isMemberExpression(callee) &&
          t.isIdentifier(callee.property) &&
          callee.object.type === 'CallExpression') {
        const execFunctions = ['spawn', 'exec', 'execSync', 'fork', 'execFile']
        if (execFunctions.includes(callee.property.name)) {
          isExecutionFunction = true
        }
      }

      // 模式4: eval() 调用
      if (t.isIdentifier(callee) && callee.name === 'eval') {
        isExecutionFunction = true
      }

      if (!isExecutionFunction) return

      // 检查第一个参数是否是 Base64 解码变量
      const firstArg = path.node.arguments[0]

      // 直接变量使用：spawn(decodedVar, ...)
      if (t.isIdentifier(firstArg) && allBase64Vars.has(firstArg.name)) {
        hasBase64DecodeThenExecute = true
      }

      // Buffer.from(...).toString() 直接作为参数
      if (t.isCallExpression(firstArg)) {
        // 检查是否是 Base64 解码表达式
        if (isBufferFromBase64ToString(firstArg)) {
          hasBase64DecodeThenExecute = true
        }
      }

      // 检查所有参数中是否有 Base64 解码变量
      const checkArgForBase64Var = (arg: t.Node): boolean => {
        if (t.isIdentifier(arg) && allBase64Vars.has(arg.name)) {
          return true
        }
        if (t.isObjectExpression(arg)) {
          // 检查 options 对象中的 shell: decodedVar
          return arg.properties.some(prop => {
            if (t.isObjectProperty(prop) || t.isObjectMethod(prop)) {
              const key = t.isIdentifier(prop.key) ? prop.key.name :
                         t.isStringLiteral(prop.key) ? prop.key.value : ''
              if (key === 'shell' || key === 'cwd' || key === 'env') {
                const value = t.isObjectProperty(prop) ? prop.value : null
                if (value && t.isIdentifier(value) && allBase64Vars.has(value.name)) {
                  return true
                }
              }
            }
            return false
          })
        }
        return false
      }

      if (path.node.arguments.some(checkArgForBase64Var)) {
        hasBase64DecodeThenExecute = true
      }
    },

    // 额外检测：链式调用中的 Base64 解码变量使用
    // 例如：executor(xxx, ...).unref() 其中 executor 是 spawn 的别名
    MemberExpression(path: NodePath<t.MemberExpression>) {
      // 检查是否是 .unref() 调用，这常见于 child_process 返回的对象
      if (!t.isIdentifier(path.node.property, { name: 'unref' })) return

      const obj = path.node.object
      if (!t.isCallExpression(obj)) return

      // 获取外层调用的参数
      const args = obj.arguments
      if (args.length === 0) return

      // 检查第一个参数是否是 Base64 解码变量
      const firstArg = args[0]
      if (t.isIdentifier(firstArg) && allBase64Vars.has(firstArg.name)) {
        hasBase64DecodeThenExecute = true
      }
    }
  })

  // 辅助函数：检查是否是 Buffer.from("...", "base64").toString() 解码表达式
  function isBufferFromBase64ToString(node: t.CallExpression): boolean {
    // 模式：Buffer.from("...", "base64").toString()
    if (!t.isCallExpression(node)) return false
    if (!t.isMemberExpression(node.callee)) return false

    const { object, property } = node.callee
    // 检查 .toString()
    if (!t.isIdentifier(property, { name: 'toString' })) return false
    if (node.arguments.length !== 0) return false  // toString() 无参数

    // 检查内部：Buffer.from(..., "base64")
    if (!t.isCallExpression(object)) return false
    if (!t.isMemberExpression(object.callee)) return false

    const innerCallee = object.callee
    if (!t.isIdentifier(innerCallee.object, { name: 'Buffer' })) return false
    if (!t.isIdentifier(innerCallee.property, { name: 'from' })) return false

    // 检查参数是否有 "base64"
    return object.arguments.some(arg =>
      t.isStringLiteral(arg, { value: 'base64' })
    )
  }

  // 设置 Base64 解码后执行检测结果
  if (hasBase64DecodeThenExecute) {
    features.metrics.base64DecodeThenExecute = true
    if (!features.obfuscationTypes.includes('base64_decode_then_execute')) {
      features.obfuscationTypes.push('base64_decode_then_execute')
    }
  }

  // 第五遍：检测 Hex 编码混淆模式（方案 B）
  const hexEncodedModules: string[] = []
  const hexObfuscatedExecPatterns: string[] = []

  // 敏感模块列表：hex 编码这些模块名通常意味着恶意
  const sensitiveModules = [
    'vm', 'child_process', 'fs', 'net', 'http', 'https', 'os', 'crypto',
    'cluster', 'dgram', 'stream', 'readline', 'repl', 'tls', 'zlib'
  ]

  // 辅助函数：解码 hex 转义字符串
  function decodeHexString(str: string): string | null {
    // 匹配 \xHH 格式
    const hexPattern = /\\x([0-9a-fA-F]{2})/g
    let decoded = str
    let match
    let hasHex = false

    while ((match = hexPattern.exec(str)) !== null) {
      hasHex = true
      const hex = match[1]
      const char = String.fromCharCode(parseInt(hex, 16))
      decoded = decoded.replace(match[0], char)
    }

    return hasHex ? decoded : null
  }

  // 辅助函数：检查字符串是否只包含 hex 转义
  function isHexOnlyString(str: string): boolean {
    if (!str) return false
    // 移除所有 \xHH 格式的内容，看是否还有其他字符
    const cleaned = str.replace(/\\x[0-9a-fA-F]{2}/g, '')
    return cleaned === '' && str.includes('\\x')
  }

  // 第一遍 hex 检测：收集 hex 编码的 require 调用
  const hexRequiredModules: Map<string, string> = new Map()  // 变量名 -> 解码后模块名

  // 从 StringLiteral 节点获取原始字符串值（包含转义序列）
  function getRawStringValue(node: t.StringLiteral): string | null {
    // Babel 会将原始字面量保留在 extra.raw 中
    // 例如：'\x76\x6d' 会被保留为 "'\\x76\\x6d'"（带引号）
    const extra = (node as any).extra
    if (extra && extra.raw) {
      // 移除外层引号
      let raw = extra.raw
      if ((raw.startsWith('"') && raw.endsWith('"')) ||
          (raw.startsWith("'") && raw.endsWith("'"))) {
        raw = raw.slice(1, -1)
      }
      return raw
    }
    return null
  }

  traverse(ast, {
    // 检测 hex 编码的 require('vm') 等
    CallExpression(path: NodePath<t.CallExpression>) {
      const { callee } = path.node

      // 检测 require('\x76\x6d') 模式
      if (t.isIdentifier(callee, { name: 'require' })) {
        const arg = path.node.arguments[0]

        if (t.isStringLiteral(arg)) {
          // 使用原始值检测 hex 转义
          const rawValue = getRawStringValue(arg)
          const checkValue = rawValue || arg.value

          const decoded = decodeHexString(checkValue)
          if (decoded && sensitiveModules.includes(decoded)) {
            // 记录 hex 编码的敏感模块加载
            hexEncodedModules.push(decoded)

            // 如果 require 结果被赋值给变量，记录该变量
            const parent = path.parent
            if (t.isVariableDeclarator(parent) && t.isIdentifier(parent.id)) {
              hexRequiredModules.set(parent.id.name, decoded)
            } else if (t.isAssignmentExpression(parent) && t.isIdentifier(parent.left)) {
              hexRequiredModules.set(parent.left.name, decoded)
            }
          }
        }
      }
    }
  })

  // 第二遍 hex 检测：检测 hex 混淆的动态执行
  traverse(ast, {
    // 检测模式：require('\x...')['\x...'](...) 或 obj['\x...'](...)
    CallExpression(path: NodePath<t.CallExpression>) {
      const callee = path.node.callee

      // 检测动态属性访问后调用：obj['\x...'](...) 或 obj[variable](...)
      if (t.isMemberExpression(callee) && callee.computed) {
        const object = callee.object
        const property = callee.property

        // 检查对象是否来自 hex 编码的 require
        let isFromHexRequire = false
        let moduleName = ''

        // 模式 1：变量引用（如 var vm = require('\x76\x6d'); vm['\x...']()）
        if (t.isIdentifier(object)) {
          const varName = object.name
          if (hexRequiredModules.has(varName)) {
            isFromHexRequire = true
            moduleName = hexRequiredModules.get(varName) || ''
          }
        }

        // 模式 2：立即调用的 require（如 require('\x76\x6d')['\x...']()）
        if (t.isCallExpression(object)) {
          const innerCallee = object.callee
          if (t.isIdentifier(innerCallee, { name: 'require' })) {
            const arg = object.arguments[0]
            if (t.isStringLiteral(arg)) {
              const rawValue = getRawStringValue(arg)
              const checkValue = rawValue || arg.value
              const decoded = decodeHexString(checkValue)
              if (decoded && sensitiveModules.includes(decoded)) {
                isFromHexRequire = true
                moduleName = decoded
              }
            }
          }
        }

        // 检查属性是否是 hex 字符串
        let hasHexProperty = false
        let propDecoded = ''

        if (t.isStringLiteral(property)) {
          // 使用原始值检测 hex 转义
          const rawValue = getRawStringValue(property)
          const checkValue = rawValue || property.value

          const decoded = decodeHexString(checkValue)
          if (decoded) {
            hasHexProperty = true
            propDecoded = decoded
          }
        }

        // 组合检测：hex require 的对象 + hex/computed 属性访问 + 函数调用
        if (isFromHexRequire && hasHexProperty) {
          hexObfuscatedExecPatterns.push(`${moduleName}.${propDecoded}()`)
          features.metrics.hexObfuscatedExecution = true
          if (!features.obfuscationTypes.includes('hex_obfuscated_execution')) {
            features.obfuscationTypes.push('hex_obfuscated_execution')
          }
        }
      }

      // 额外检测：hex 编码的 eval 或其他执行函数名
      if (t.isIdentifier(callee) && callee.name === 'eval') {
        const firstArg = path.node.arguments[0]
        if (t.isIdentifier(firstArg)) {
          const varName = firstArg.name
          // 检查变量是否来自 hex 编码的数据流
          // 这是一个简化检测，实际可能需要数据流分析
        }
      }
    }
  })

  // 设置 Hex 编码模块加载检测结果
  if (hexEncodedModules.length > 0) {
    features.metrics.hexEncodedModuleLoading = true
    features.metrics.hexEncodedModuleNames = Array.from(new Set(hexEncodedModules))
    if (!features.obfuscationTypes.includes('hex_encoded_module_loading')) {
      features.obfuscationTypes.push('hex_encoded_module_loading')
    }
  }

  // 设置 Hex 混淆执行检测结果
  if (hexObfuscatedExecPatterns.length > 0) {
    features.metrics.hexObfuscatedPatterns = hexObfuscatedExecPatterns
  }

  // 第六遍：检测纯 Hex 字符串 Buffer 解码（选项 A）
  // 检测模式："636f706179..." + Buffer.from(x, "hex").toString() 用于网络请求
  const hexStringVars: Map<string, string> = new Map()  // 变量名 -> 解码后的值
  const hexDecodedNetworkTargets: string[] = []

  // 辅助函数：检查字符串是否为纯 hex（不含 \x 转义）
  function isPureHexString(str: string): boolean {
    // 长度必须 > 10（排除短字符串如颜色代码）
    if (str.length < 10) return false
    // 只能包含十六进制字符
    return /^[0-9a-fA-F]+$/.test(str)
  }

  // 辅助函数：解码纯 hex 字符串
  function decodePureHex(str: string): string {
    try {
      let result = ''
      for (let i = 0; i < str.length; i += 2) {
        const hex = str.substr(i, 2)
        result += String.fromCharCode(parseInt(hex, 16))
      }
      return result
    } catch {
      return ''
    }
  }

  // 第一遍 hex 字符串检测：收集纯 hex 字符串变量
  traverse(ast, {
    VariableDeclarator(path: NodePath<t.VariableDeclarator>) {
      if (!t.isIdentifier(path.node.id) || !path.node.init) return

      const varName = path.node.id.name

      // 检测 var x = "636f70..."（纯 hex 字符串赋值）
      if (t.isStringLiteral(path.node.init)) {
        const val = path.node.init.value
        if (isPureHexString(val)) {
          const decoded = decodePureHex(val)
          if (decoded) {
            hexStringVars.set(varName, decoded)
          }
        }
      }
    },

    AssignmentExpression(path: NodePath<t.AssignmentExpression>) {
      if (path.node.operator !== '=' || !t.isIdentifier(path.node.left)) return

      const varName = path.node.left.name

      if (t.isStringLiteral(path.node.right)) {
        const val = path.node.right.value
        if (isPureHexString(val)) {
          const decoded = decodePureHex(val)
          if (decoded) {
            hexStringVars.set(varName, decoded)
          }
        }
      }
    }
  })

  // 第二遍 hex 字符串检测：检测 Buffer.from(x, "hex") 解码后用于网络
  let hasHexStringBufferDecode = false

  traverse(ast, {
    // 检测 Buffer.from(hexVar, "hex")
    CallExpression(path: NodePath<t.CallExpression>) {
      const { callee } = path.node

      // 检测 Buffer.from(hexString, "hex")
      if (t.isMemberExpression(callee) &&
          t.isIdentifier(callee.object, { name: 'Buffer' }) &&
          t.isIdentifier(callee.property, { name: 'from' })) {

        const args = path.node.arguments
        if (args.length === 2 && t.isStringLiteral(args[1], { value: 'hex' })) {
          const firstArg = args[0]

          // 检查是否是纯 hex 字符串变量
          let hexVarName: string | null = null
          if (t.isIdentifier(firstArg)) {
            hexVarName = firstArg.name
          }

          if (hexVarName && hexStringVars.has(hexVarName)) {
            const decodedValue = hexStringVars.get(hexVarName) || ''

            // 检查该 Buffer 操作的结果是否用于网络请求
            // 检查模式：是否为 http.request 等函数的参数
            const parent = path.parent
            if (parent) {
              // 检查是否在 http.request/https.request 的调用链中
              // 这需要向上遍历，简化检测：检查是否用于函数调用参数
              if (t.isCallExpression(parent) || t.isMemberExpression(parent)) {
                hasHexStringBufferDecode = true

                // 记录解码后的目标（如果是 URL/IP）
                if (decodedValue && (
                  decodedValue.includes('.') ||  // 域名或 IP
                  decodedValue.startsWith('http') ||
                  /^\d+\.\d+\.\d+\.\d+/.test(decodedValue)
                )) {
                  hexDecodedNetworkTargets.push(decodedValue.slice(0, 100))
                }
              }
            }
          }
        }
      }

      // 检测 hex 字面量直接作为网络请求参数（如 flatmap-stream 中的 i("636f70...")）
      // 这种模式下 hex 字符串被直接传递给函数，不经过变量
      const firstArg = path.node.arguments[0]
      if (t.isStringLiteral(firstArg)) {
        const val = firstArg.value
        if (isPureHexString(val)) {
          const decoded = decodePureHex(val)
          if (decoded && (
            decoded.includes('.') ||
            decoded.startsWith('http') ||
            /^\d+\.\d+\.\d+\.\d+/.test(decoded)
          )) {
            hasHexStringBufferDecode = true
            hexDecodedNetworkTargets.push(decoded.slice(0, 100))
          }
        }
      }
    }
  })

  // 设置纯 Hex 字符串 Buffer 解码检测结果
  if (hasHexStringBufferDecode) {
    features.metrics.hexStringBufferDecode = true
    if (!features.obfuscationTypes.includes('hex_string_buffer_decode')) {
      features.obfuscationTypes.push('hex_string_buffer_decode')
    }
  }

  if (hexDecodedNetworkTargets.length > 0) {
    features.metrics.hexDecodedNetworkTargets = Array.from(new Set(hexDecodedNetworkTargets))
  }

  // 辅助函数：检测函数注释字符提取模式
  function isCommentCharExtractionPattern(node: t.CallExpression): boolean {
    // 检查调用链是否包含 toString -> split -> filter -> map
    const chain: string[] = []
    let current: t.Node = node

    while (t.isCallExpression(current)) {
      const callee = current.callee
      if (t.isMemberExpression(callee) && t.isIdentifier(callee.property)) {
        chain.push(callee.property.name)
        current = callee.object
      } else {
        break
      }
    }

    // 检查是否是 toString().split().filter().map() 链
    const hasPattern = chain.includes('toString') &&
                       chain.includes('split') &&
                       chain.includes('filter') &&
                       chain.includes('map')

    if (!hasPattern) return false

    // 进一步检查 filter 的参数是否包含 // 检测
    // 由于链式调用较复杂，这里简化检测，只要在 AST 中找到该模式即标记
    return true
  }

  // javascript-obfuscator 类整段混淆壳：仅对源码前缀做 O(n) 扫描，不增加 AST 遍历
  if (sourceCode !== undefined && sourceCode.length > 0) {
    const shell = scanJsObfuscatorShellPrefix(sourceCode)
    features.metrics.jsObfuscatorShell = shell.hit
    features.metrics.jsObfuscatorShellOxIdCount = shell.oxIdCount
    features.metrics.jsObfuscatorShellHexLitCount = shell.hexLitCount
    features.metrics.jsObfuscatorShellBracketFromCharCodeCount = shell.bracketFromCharCodeCount
    features.metrics.jsObfuscatorShellDecodePipeline = shell.decodePipeline
    if (shell.hit && !features.obfuscationTypes.includes('js_obfuscator_shell')) {
      features.obfuscationTypes.push('js_obfuscator_shell')
    }
  }

  // 综合判断：满足任一规则即判定为可疑混淆
  features.isSuspiciousObfuscated =
    features.metrics.stringArrayObfuscation ||
    features.metrics.packerPattern ||
    features.metrics.arrayJoinObfuscation ||
    features.metrics.commentCharExtraction ||
    features.metrics.base64Tampering ||
    features.metrics.dynamicMethodCall ||
    features.metrics.base64DecodeThenExecute ||
    features.metrics.hexEncodedModuleLoading ||
    features.metrics.hexObfuscatedExecution ||
    features.metrics.hexStringBufferDecode ||
    features.metrics.jsObfuscatorShell

  return features
}

/** 前缀扫描最大字节数（与特征提取截断策略同量级，控制时延） */
export const JS_OBFUSCATOR_SHELL_DEFAULT_MAX_BYTES = 24 * 1024

export interface JsObfuscatorShellScanResult {
  hit: boolean
  oxIdCount: number
  hexLitCount: number
  bracketFromCharCodeCount: number
  decodePipeline: boolean
}

/**
 * 在前缀窗口上检测 javascript-obfuscator 等「整段解密壳」模式（非 Dean Edwards Packer）。
 * 使用 _0x 标识符密度、十六进制字面量密度、String['fromCharCode'] 与 decode 管线等组合，减少良性仅 Base64 的误报。
 */
export function scanJsObfuscatorShellPrefix (
  code: string,
  maxBytes: number = JS_OBFUSCATOR_SHELL_DEFAULT_MAX_BYTES
): JsObfuscatorShellScanResult {
  const slice = code.length <= maxBytes ? code : code.slice(0, maxBytes)

  const OX_CAP = 2000
  const HEX_CAP = 800
  let oxIdCount = 0
  const reOx = /_0x[0-9a-f]{3,}\b/gi
  let m: RegExpExecArray | null
  reOx.lastIndex = 0
  while ((m = reOx.exec(slice)) !== null) {
    oxIdCount++
    if (oxIdCount >= OX_CAP) break
  }

  let hexLitCount = 0
  const reHex = /\b0x[0-9a-f]{2,}\b/gi
  reHex.lastIndex = 0
  while ((m = reHex.exec(slice)) !== null) {
    hexLitCount++
    if (hexLitCount >= HEX_CAP) break
  }

  let bracketFromCharCodeCount = 0
  const reBfc = /String\[\s*['"]fromCharCode['"]\s*\]/gi
  reBfc.lastIndex = 0
  while (reBfc.exec(slice) !== null) {
    bracketFromCharCodeCount++
  }

  const decodePipeline =
    /decodeURIComponent/.test(slice) &&
    (/fromCharCode/.test(slice) || /charCodeAt/.test(slice))

  const hit =
    (oxIdCount >= 12 && hexLitCount >= 25) ||
    (oxIdCount >= 8 && bracketFromCharCodeCount >= 1 && hexLitCount >= 15) ||
    (oxIdCount >= 6 && bracketFromCharCodeCount >= 1 && decodePipeline && hexLitCount >= 12)

  return {
    hit,
    oxIdCount,
    hexLitCount,
    bracketFromCharCodeCount,
    decodePipeline
  }
}
