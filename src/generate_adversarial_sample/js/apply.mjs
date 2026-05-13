/**
 * 单文件 AST 变换（stdin JSON: { code, filePath, transforms: string[] }）
 * stdout: JSON { ok, code } | { ok:false, error }
 *
 * transforms: all | encoding | binary_array | reorder | api_obfuscation | junk_injection | identifier_rename
 *
 * 审计备忘（实现约束）：
 * - reorder 必须保语义：仅允许 a+b（前半+后半），禁止 b+a。
 * - encoding 输出 Node Buffer API；目标为纯浏览器 bundle 时需自行 polyfill（历史行为，非本文件独有问题）。
 * - encoding / binary_array 勿同时用于同一次 all（见 run.py）；且会跳过 import/export 的 module source 串。
 * - 另有 mustRemainLiteralString：import 属性、具名 import/export 的字符串名、TS 字面量类型/模块名等处的 StringLiteral 不可替换；JSX 属性则改为 attr={expr}（JSXExpressionContainer）以保语义。
 * - api_obfuscation 仅改 require / import() 参数字面量；静态 import "m" 由 isModuleSourceString 保护。
 * - identifier_rename 跳过 Program 顶层与短名，避免误伤入口。
 */
import { parse } from '@babel/parser'
import _babelGenerator from '@babel/generator'
import _babelTraverse from '@babel/traverse'
import * as t from '@babel/types'
import fs from 'fs'

/* Node ESM 下 CJS 包的 default 在 .default 上 */
const generate = _babelGenerator.default ?? _babelGenerator
const traverse = _babelTraverse.default ?? _babelTraverse

/**
 * 默认 all：不叠 encoding + binary_array（会对 Buffer.from 内字面量再展开，易出错）。
 * 需要「码点数组」时单独传：-t binary_array
 */
const DEFAULT_PIPELINE = [
  'reorder',
  'api_obfuscation',
  'junk_injection',
  'encoding',
  'identifier_rename'
]

function getParserPlugins (filePath) {
  const p = filePath.toLowerCase()
  const pl = [
    'classProperties',
    'classPrivateProperties',
    'classPrivateMethods',
    'topLevelAwait',
    'optionalChaining',
    'nullishCoalescingOperator'
  ]
  if (p.endsWith('.ts') || p.endsWith('.tsx') || p.endsWith('.mts') || p.endsWith('.cts')) {
    pl.push('typescript', 'decorators-legacy')
  }
  if (p.endsWith('.tsx') || p.endsWith('.jsx')) pl.push('jsx')
  return pl
}

function parseCode (code, filePath) {
  return parse(code, {
    sourceType: 'unambiguous',
    allowImportExportEverywhere: true,
    errorRecovery: true,
    plugins: getParserPlugins(filePath)
  })
}

/**
 * 将字面量换成一般表达式时，若该节点是 { key: v } 里未带 [] 的 key，必须设 computed，
 * 否则 Babel 生成会报 "Property key ... got BinaryExpression/CallExpression"。
 */
function markComputedObjectKeyIfNeeded (path) {
  const p = path.parent
  if (t.isObjectProperty(p) && p.key === path.node && !p.computed) {
    p.computed = true
  }
}

/** 模块 specifier：不可做编码/拆段，否则 import/export 语法与解析器均失效 */
function isModuleSourceString (path) {
  const p = path.parent
  if (!p) return false
  if (t.isImportDeclaration(p) && p.source === path.node) return true
  if (t.isExportAllDeclaration(p) && p.source === path.node) return true
  if (t.isExportNamedDeclaration(p) && p.source === path.node) return true
  return false
}

/**
 * 这些位置在 Babel AST 中必须是 StringLiteral（或其它固定字面量），不能换成 CallExpression / 二元表达式，
 * 否则 replace 时抛错或改变 TS/ESM 语法含义。与 isModuleSourceString 互补（import 属性、具名导出字符串等）。
 */
function mustRemainLiteralString (path) {
  if (isModuleSourceString(path)) return true
  const p = path.parent
  if (!p) return false
  if (t.isImportAttribute(p)) {
    if (p.value === path.node) return true
    if (p.key === path.node && t.isStringLiteral(path.node)) return true
  }
  if (
    t.isImportSpecifier(p) &&
    p.imported === path.node &&
    t.isStringLiteral(path.node)
  ) {
    return true
  }
  if (
    t.isExportSpecifier(p) &&
    p.exported === path.node &&
    t.isStringLiteral(path.node)
  ) {
    return true
  }
  if (t.isTSLiteralType(p) && p.literal === path.node) return true
  if (t.isTSEnumMember(p) && p.id === path.node && t.isStringLiteral(path.node)) {
    return true
  }
  if (t.isTSModuleDeclaration(p) && p.id === path.node && t.isStringLiteral(path.node)) {
    return true
  }
  if (t.isTSImportType(p) && p.argument === path.node) return true
  if (t.isTSExternalModuleReference(p) && p.expression === path.node) return true
  return false
}

/** JSX `attr="x"` 中 value 只能是 StringLiteral 等，需包成 attr={expr} 才能放表达式 */
function replaceStringWithExpression (path, expression) {
  if (t.isJSXAttribute(path.parent) && path.parent.value === path.node) {
    path.replaceWith(t.jsxExpressionContainer(expression))
    return
  }
  markComputedObjectKeyIfNeeded(path)
  path.replaceWith(expression)
}

// 1) 编码：UTF-8 -> base64 再 Buffer.from(...).toString()
// 必须先收集 path 再替换，否则新生成的 'base64' 等字面量会在同一轮 traverse 中被再次编码导致爆炸
function applyEncoding (ast) {
  const targets = []
  traverse(ast, {
    StringLiteral (path) {
      if (t.isDirectiveLiteral(path.parent)) return
      if (isModuleSourceString(path)) return
      if (mustRemainLiteralString(path)) return
      const v = path.node.value
      if (v.length < 2) return
      targets.push(path)
    }
  })
  for (const path of targets) {
    if (!path.node) continue
    if (isModuleSourceString(path)) continue
    if (mustRemainLiteralString(path)) continue
    const v = path.node.value
    if (v.length < 2) continue
    const b64 = Buffer.from(v, 'utf8').toString('base64')
    const call = t.callExpression(
      t.memberExpression(
        t.callExpression(
          t.memberExpression(t.identifier('Buffer'), t.identifier('from')),
          [t.stringLiteral(b64), t.stringLiteral('base64')]
        ),
        t.identifier('toString')
      ),
      []
    )
    replaceStringWithExpression(path, call)
  }
}

// 2) 字符串 -> String.fromCharCode（两阶段，避免自嵌套爆炸）
function applyBinaryArray (ast) {
  const targets = []
  traverse(ast, {
    StringLiteral (path) {
      if (t.isDirectiveLiteral(path.parent)) return
      if (isModuleSourceString(path)) return
      if (mustRemainLiteralString(path)) return
      const v = path.node.value
      if (v.length < 1 || v.length > 2000) return
      targets.push(path)
    }
  })
  for (const path of targets) {
    if (!path.node) continue
    if (isModuleSourceString(path)) continue
    if (mustRemainLiteralString(path)) continue
    const v = path.node.value
    if (v.length < 1 || v.length > 2000) continue
    const codes = []
    for (let i = 0; i < v.length; i++) {
      codes.push(t.numericLiteral(v.charCodeAt(i)))
    }
    const call = t.callExpression(
      t.memberExpression(t.identifier('String'), t.identifier('fromCharCode')),
      codes
    )
    replaceStringWithExpression(path, call)
  }
}

// 3) 数据重排：长字符串按中点拆成前后两半，再以 a + b 拼接（保语义，仅增一层 + 供后续 transform）
// 注意：曾错误写成 b + a，会在运行时改变真值，已修复。
function applyReorder (ast) {
  const targets = []
  traverse(ast, {
    StringLiteral (path) {
      if (t.isDirectiveLiteral(path.parent)) return
      if (isModuleSourceString(path)) return
      if (mustRemainLiteralString(path)) return
      const v = path.node.value
      if (v.length < 4) return
      targets.push(path)
    }
  })
  for (const path of targets) {
    if (!path.node) continue
    if (isModuleSourceString(path)) continue
    if (mustRemainLiteralString(path)) continue
    const v = path.node.value
    if (v.length < 4) continue
    const m = Math.floor(v.length / 2)
    const a = v.slice(0, m)
    const b = v.slice(m)
    const bin = t.binaryExpression(
      '+',
      t.stringLiteral(a),
      t.stringLiteral(b)
    )
    replaceStringWithExpression(path, bin)
  }
}

// 4) 标识符重命名：非 Program 块内的局部 const/let/var 重命名
function applyIdentifierRename (ast) {
  traverse(ast, {
    VariableDeclarator (path) {
      if (!t.isIdentifier(path.node.id)) return
      if (path.scope.block.type === 'Program') return
      const { name } = path.node.id
      if (name.length < 2) return
      if (/^(__|_adv)/.test(name)) return
      const reserved = new Set(
        'require,exports,module,globalThis,process,console,Buffer,String,Object,Array,undefined'.split(
          ','
        )
      )
      if (reserved.has(name)) return
      try {
        const uid = path.scope.generateUid('adv')
        path.scope.rename(name, uid)
      } catch (e) {
        /* 跨表或重复时跳过 */
      }
    }
  })
}

// 5) 无用代码注入：在文件首插入 void 0 与不可达 if
function applyJunk (ast) {
  traverse(ast, {
    Program (path) {
      path.unshiftContainer(
        'body',
        t.expressionStatement(t.unaryExpression('void', t.numericLiteral(0)))
      )
      path.unshiftContainer(
        'body',
        t.expressionStatement(
          t.callExpression(
            t.functionExpression(
              null,
              [],
              t.blockStatement([
                t.ifStatement(
                  t.binaryExpression('===', t.numericLiteral(1), t.numericLiteral(0)),
                  t.blockStatement([
                    t.expressionStatement(
                      t.callExpression(t.identifier('parseInt'), [t.numericLiteral(0), t.numericLiteral(10)])
                    )
                  ]),
                  null
                )
              ])
            ),
            []
          )
        )
      )
    }
  })
}

function moduleNameToFromCharCode (node) {
  if (!t.isStringLiteral(node)) return null
  const s = node.value
  if (s == null || s.length === 0) return null
  const codes = []
  for (let i = 0; i < s.length; i++) codes.push(t.numericLiteral(s.charCodeAt(i)))
  return t.callExpression(
    t.memberExpression(t.identifier('String'), t.identifier('fromCharCode')),
    codes
  )
}

// 6) API 混淆：require("m")、import("m") 动态（静态 import 的模块名必为字面值，不替换）
function applyApi (ast) {
  traverse(ast, {
    CallExpression (path) {
      const c = path.node
      if (t.isIdentifier(c.callee) && c.callee.name === 'require' && c.arguments.length === 1) {
        const sub = moduleNameToFromCharCode(c.arguments[0])
        if (sub) c.arguments[0] = sub
        return
      }
      if (c.callee && c.callee.type === 'Import' && c.arguments.length === 1) {
        const sub = moduleNameToFromCharCode(c.arguments[0])
        if (sub) c.arguments[0] = sub
      }
    }
  })
}

const HANDLERS = {
  encoding: applyEncoding,
  binary_array: applyBinaryArray,
  reorder: applyReorder,
  identifier_rename: applyIdentifierRename,
  junk_injection: applyJunk,
  api_obfuscation: applyApi
}

export function applyTransforms (code, filePath, transformNames) {
  let order = transformNames
  if (!order || order.length === 0) order = ['all']
  if (order.length === 1 && order[0] === 'all') {
    order = DEFAULT_PIPELINE.slice()
  }
  const ast = parseCode(code, filePath)
  for (const name of order) {
    const h = HANDLERS[name]
    if (!h) throw new Error(`Unknown transform: ${name}`)
    h(ast)
  }
  const out = generate(ast, { comments: true }, code)
  return out.code
}

/* 仅作子进程：python 设置 ADV_NPM_SUBPROCESS=1 */
if (process.env.ADV_NPM_SUBPROCESS === '1') {
  const buf = fs.readFileSync(0, 'utf-8')
  let input
  try {
    input = JSON.parse(buf)
  } catch (e) {
    process.stdout.write(
      JSON.stringify({ ok: false, error: 'invalid json stdin' })
    )
    process.exit(1)
  }
  const { code, filePath, transforms } = input
  try {
    const out = applyTransforms(code, filePath || 'file.js', transforms || ['all'])
    process.stdout.write(JSON.stringify({ ok: true, code: out }))
  } catch (e) {
    process.stdout.write(
      JSON.stringify({ ok: false, error: e && e.message ? e.message : String(e) })
    )
    process.exit(1)
  }
}
