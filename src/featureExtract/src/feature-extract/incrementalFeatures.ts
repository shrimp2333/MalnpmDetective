/**
 * 最小增量特征：与 PyPI SoA 思路对齐的计数型特征（child_process / fs / 网络 / 编码 / 动态调用等）
 */
import traverse, { type Visitor } from '@babel/traverse'
import * as t from '@babel/types'
import { type PackageFeatureInfo } from './PackageFeatureInfo'

const CHILD_SPAWN = new Set(['spawn', 'spawnSync'])
const CHILD_EXEC = new Set(['exec', 'execSync', 'execFile', 'execFileSync'])
const CHILD_FORK = new Set(['fork'])

const FS_READ = new Set([
  'readFile', 'readFileSync', 'createReadStream', 'read', 'readSync',
  'readdir', 'readdirSync', 'opendir', 'opendirSync'
])
const FS_WRITE = new Set([
  'writeFile', 'writeFileSync', 'appendFile', 'appendFileSync',
  'createWriteStream', 'write', 'writeSync', 'copyFile', 'copyFileSync'
])
const FS_META = new Set([
  'stat', 'statSync', 'lstat', 'lstatSync', 'fstat', 'access', 'accessSync',
  'existsSync', 'realpath', 'realpathSync', 'mkdtemp', 'mkdtempSync'
])
const FS_DANGER = new Set([
  'chmod', 'chmodSync', 'chown', 'chownSync', 'unlink', 'unlinkSync',
  'rm', 'rmSync', 'rmdir', 'rmdirSync', 'mkdir', 'mkdirSync', 'rename', 'renameSync'
])

function categorizeFsMethod (name: string): 'read' | 'write' | 'meta' | 'danger' | null {
  if (FS_READ.has(name)) return 'read'
  if (FS_WRITE.has(name)) return 'write'
  if (FS_META.has(name)) return 'meta'
  if (FS_DANGER.has(name)) return 'danger'
  return null
}

function categorizeChildMethod (name: string): 'spawn' | 'exec' | 'fork' | 'other' {
  if (CHILD_SPAWN.has(name)) return 'spawn'
  if (CHILD_EXEC.has(name)) return 'exec'
  if (CHILD_FORK.has(name)) return 'fork'
  return 'other'
}

/** 与 MemberExpression 分支一致的 http(s) 计入 countNetHttpHttps 的方法名 */
const HTTP_HTTPS_COUNT_METHODS = new Set([
  'request', 'get', 'createServer', 'Agent', 'globalAgent'
])

const CRYPTO_METHODS = new Set([
  'createHash', 'createHmac', 'pbkdf2', 'pbkdf2Sync', 'randomBytes', 'randomFill', 'scrypt', 'scryptSync'
])

interface ModuleBindings {
  childProcess: Set<string>
  childMethodKind: Map<string, 'spawn' | 'exec' | 'fork' | 'other'>
  fs: Set<string>
  fsMethodKind: Map<string, 'read' | 'write' | 'meta' | 'danger'>
  http: Set<string>
  https: Set<string>
  dns: Set<string>
  net: Set<string>
  tls: Set<string>
  crypto: Set<string>
  /** require('http'|'https').method 赋给局部变量后，以 Identifier 直接调用 */
  httpHttpsCalleeAliases: Set<string>
  dnsCalleeAliases: Set<string>
  netSocketCalleeAliases: Set<string>
  cryptoCalleeAliases: Set<string>
}

function emptyBindings (): ModuleBindings {
  return {
    childProcess: new Set(),
    childMethodKind: new Map(),
    fs: new Set(),
    fsMethodKind: new Map(),
    http: new Set(),
    https: new Set(),
    dns: new Set(),
    net: new Set(),
    tls: new Set(),
    crypto: new Set(),
    httpHttpsCalleeAliases: new Set(),
    dnsCalleeAliases: new Set(),
    netSocketCalleeAliases: new Set(),
    cryptoCalleeAliases: new Set()
  }
}

function isRequireModule (expr: t.Expression | t.V8IntrinsicIdentifier | t.TSTypeAssertion, moduleName: string): boolean {
  if (!t.isCallExpression(expr)) return false
  if (!t.isIdentifier(expr.callee) || expr.callee.name !== 'require') return false
  if (expr.arguments.length !== 1 || !t.isStringLiteral(expr.arguments[0])) return false
  return expr.arguments[0].value === moduleName
}

function addDestructuringFromRequire (objectPattern: t.ObjectPattern, mod: string, b: ModuleBindings): void {
  for (const prop of objectPattern.properties) {
    if (!t.isObjectProperty(prop) || prop.computed) continue
    const key = t.isIdentifier(prop.key) ? prop.key.name : t.isStringLiteral(prop.key) ? prop.key.value : null
    if (!key) continue
    const val = prop.value
    const localName = t.isIdentifier(val) ? val.name : null
    if (!localName) continue
    if (mod === 'child_process') {
      b.childMethodKind.set(localName, categorizeChildMethod(key))
    }
    if (mod === 'fs' || mod === 'fs/promises') {
      const cat = categorizeFsMethod(key)
      if (cat) b.fsMethodKind.set(localName, cat)
    }
  }
}

function collectBindings (ast: t.Node): ModuleBindings {
  const b = emptyBindings()

  traverse(ast, {
    VariableDeclarator (path) {
      const init = path.node.init
      if (!init) return

      // var x = require('…').method — init 为 MemberExpression，仅 require 整模块时才会登记的那套会漏掉别名调用
      if (
        t.isIdentifier(path.node.id) &&
        t.isMemberExpression(init) &&
        !init.computed &&
        t.isIdentifier(init.property) &&
        t.isCallExpression(init.object)
      ) {
        const req = init.object
        const prop = init.property.name
        const local = path.node.id.name
        if (isRequireModule(req, 'child_process')) {
          b.childMethodKind.set(local, categorizeChildMethod(prop))
        } else if (isRequireModule(req, 'fs') || isRequireModule(req, 'fs/promises')) {
          const cat = categorizeFsMethod(prop)
          if (cat) b.fsMethodKind.set(local, cat)
        } else if (isRequireModule(req, 'http') || isRequireModule(req, 'https')) {
          if (HTTP_HTTPS_COUNT_METHODS.has(prop)) b.httpHttpsCalleeAliases.add(local)
        } else if (isRequireModule(req, 'dns')) {
          b.dnsCalleeAliases.add(local)
        } else if (isRequireModule(req, 'net') || isRequireModule(req, 'tls')) {
          b.netSocketCalleeAliases.add(local)
        } else if (isRequireModule(req, 'crypto') && CRYPTO_METHODS.has(prop)) {
          b.cryptoCalleeAliases.add(local)
        }
      }

      if (!t.isCallExpression(init)) return
      if (!t.isIdentifier(init.callee) || init.callee.name !== 'require') return
      if (init.arguments.length !== 1 || !t.isStringLiteral(init.arguments[0])) return
      const mod = init.arguments[0].value

      if (t.isIdentifier(path.node.id)) {
        const name = path.node.id.name
        if (mod === 'child_process') b.childProcess.add(name)
        if (mod === 'fs' || mod === 'fs/promises') b.fs.add(name)
        if (mod === 'http') b.http.add(name)
        if (mod === 'https') b.https.add(name)
        if (mod === 'dns') b.dns.add(name)
        if (mod === 'net') b.net.add(name)
        if (mod === 'tls') b.tls.add(name)
        if (mod === 'crypto') b.crypto.add(name)
      } else if (t.isObjectPattern(path.node.id)) {
        if (mod === 'child_process' || mod === 'fs' || mod === 'fs/promises') {
          addDestructuringFromRequire(path.node.id, mod, b)
        }
      }
    },
    ImportDeclaration (path) {
      const src = path.node.source.value
      for (const spec of path.node.specifiers) {
        if (t.isImportDefaultSpecifier(spec)) {
          const local = spec.local.name
          if (src === 'child_process') b.childProcess.add(local)
          if (src === 'fs' || src === 'fs/promises') b.fs.add(local)
          if (src === 'http') b.http.add(local)
          if (src === 'https') b.https.add(local)
          if (src === 'dns') b.dns.add(local)
          if (src === 'net') b.net.add(local)
          if (src === 'tls') b.tls.add(local)
          if (src === 'crypto') b.crypto.add(local)
        }
        if (t.isImportNamespaceSpecifier(spec)) {
          const local = spec.local.name
          if (src === 'fs' || src === 'fs/promises') b.fs.add(local)
          if (src === 'crypto') b.crypto.add(local)
          if (src === 'http') b.http.add(local)
          if (src === 'https') b.https.add(local)
          if (src === 'dns') b.dns.add(local)
          if (src === 'net') b.net.add(local)
          if (src === 'tls') b.tls.add(local)
          if (src === 'child_process') b.childProcess.add(local)
        }
        if (t.isImportSpecifier(spec)) {
          let imported: string
          if (t.isIdentifier(spec.imported)) {
            imported = spec.imported.name
          } else if (t.isStringLiteral(spec.imported)) {
            imported = spec.imported.value
          } else {
            continue
          }
          const local = spec.local.name
          if (src === 'fs' || src === 'fs/promises') {
            const cat = categorizeFsMethod(imported)
            if (cat) b.fsMethodKind.set(local, cat)
          }
          if (src === 'child_process') {
            b.childMethodKind.set(local, categorizeChildMethod(imported))
          }
        }
      }
    }
  })

  return b
}

function incChildProcess (featureSet: PackageFeatureInfo, kind: 'spawn' | 'exec' | 'fork' | 'other'): void {
  switch (kind) {
    case 'spawn':
      featureSet.countChildProcessSpawn++
      break
    case 'exec':
      featureSet.countChildProcessExec++
      break
    case 'fork':
      featureSet.countChildProcessFork++
      break
    default:
      featureSet.countChildProcessOther++
  }
}

function incFs (featureSet: PackageFeatureInfo, cat: 'read' | 'write' | 'meta' | 'danger'): void {
  switch (cat) {
    case 'read':
      featureSet.countFsRead++
      break
    case 'write':
      featureSet.countFsWrite++
      break
    case 'meta':
      featureSet.countFsMeta++
      break
    case 'danger':
      featureSet.countFsDanger++
      break
  }
}

/**
 * 在 AST 上累加增量计数（parse 成功后调用）
 */
export function applyIncrementalFeaturesAst (ast: t.Node, featureSet: PackageFeatureInfo): void {
  const bindings = collectBindings(ast)

  traverse(ast, {
    /**
     * 动态 import() 在 AST 中为 ImportExpression。
     * @babel/traverse@7.20.x 不支持顶层 visitor 键 `ImportExpression`（会直接 throw），
     * 因此用 enter + isImportExpression 计数。
     */
    enter (path) {
      // Babel 运行时 AST 含 ImportExpression；@babel/types@7.20 的 Node 联合类型未包含该字面量
      if ((path.node as unknown as { type: string }).type === 'ImportExpression') {
        featureSet.countDynamicImport++
      }
    },

    CallExpression (path) {
      const callee = path.node.callee

      if (t.isIdentifier(callee) && callee.name === 'require' && path.node.arguments.length > 0) {
        if (!t.isStringLiteral(path.node.arguments[0])) {
          featureSet.countRequireNonLiteral++
        }
      }

      if (t.isIdentifier(callee)) {
        const n = callee.name
        if (n === 'eval') {
          featureSet.countEvalLike++
        }
        if (n === 'fetch') {
          featureSet.countNetFetch++
        }
        if (n === 'btoa' || n === 'atob') {
          featureSet.countBase64AtobBtoa++
        }
        if (n === 'encodeURIComponent' || n === 'decodeURIComponent' || n === 'encodeURI' || n === 'decodeURI') {
          featureSet.countStringEncoding++
        }

        const ck = bindings.childMethodKind.get(n)
        if (ck) incChildProcess(featureSet, ck)
        const fk = bindings.fsMethodKind.get(n)
        if (fk) incFs(featureSet, fk)
        if (bindings.httpHttpsCalleeAliases.has(n)) featureSet.countNetHttpHttps++
        if (bindings.dnsCalleeAliases.has(n)) featureSet.countNetDns++
        if (bindings.netSocketCalleeAliases.has(n)) featureSet.countNetSocket++
        if (bindings.cryptoCalleeAliases.has(n)) featureSet.countCryptoHash++
      }

      if (t.isIdentifier(callee) && callee.name === 'Function') {
        featureSet.countEvalLike++
      }

      // 检测 TypeScript 编译后的模式: (0, module.method)(...)
      // 例如: (0, child_process_1.exec)(`${__dirname}/lib.exe`, () => 1)
      if (t.isSequenceExpression(callee) && callee.expressions.length >= 2) {
        const lastExpr = callee.expressions[callee.expressions.length - 1]
        if (t.isMemberExpression(lastExpr) && !lastExpr.computed && t.isIdentifier(lastExpr.property)) {
          const methodName = lastExpr.property.name
          const obj = lastExpr.object
          if (t.isIdentifier(obj)) {
            const objName = obj.name
            // 检查是否是 child_process 的方法调用
            if (bindings.childProcess.has(objName)) {
              incChildProcess(featureSet, categorizeChildMethod(methodName))
            }
            // 检查是否是 fs 的方法调用
            if (bindings.fs.has(objName)) {
              const cat = categorizeFsMethod(methodName)
              if (cat) incFs(featureSet, cat)
            }
            // 检查是否是 http/https 的方法调用
            if (bindings.http.has(objName) || bindings.https.has(objName)) {
              if (HTTP_HTTPS_COUNT_METHODS.has(methodName)) {
                featureSet.countNetHttpHttps++
              }
            }
            // 检查是否是 dns 的方法调用
            if (bindings.dns.has(objName)) {
              featureSet.countNetDns++
            }
            // 检查是否是 net/tls 的方法调用
            if (bindings.net.has(objName) || bindings.tls.has(objName)) {
              featureSet.countNetSocket++
            }
            // 检查是否是 crypto 的方法调用
            if (bindings.crypto.has(objName) && CRYPTO_METHODS.has(methodName)) {
              featureSet.countCryptoHash++
            }
          }
        }
      }

      if (!t.isMemberExpression(callee) || callee.computed) return
      if (!t.isIdentifier(callee.property)) return
      const method = callee.property.name
      const obj = callee.object

      if (t.isCallExpression(obj) && isRequireModule(obj, 'child_process')) {
        incChildProcess(featureSet, categorizeChildMethod(method))
      }

      if (t.isCallExpression(obj) && t.isIdentifier(obj.callee) && obj.callee.name === 'require') {
        if (obj.arguments.length === 1 && t.isStringLiteral(obj.arguments[0])) {
          const mod = obj.arguments[0].value
          if (mod === 'fs' || mod === 'fs/promises') {
            const cat = categorizeFsMethod(method)
            if (cat) incFs(featureSet, cat)
          }
          if (mod === 'crypto' && CRYPTO_METHODS.has(method)) {
            featureSet.countCryptoHash++
          }
          if (mod === 'dns') featureSet.countNetDns++
          if (mod === 'net' || mod === 'tls') featureSet.countNetSocket++
          if (mod === 'http' || mod === 'https') featureSet.countNetHttpHttps++
        }
      }

      if (t.isIdentifier(obj)) {
        const on = obj.name
        if (bindings.childProcess.has(on)) {
          incChildProcess(featureSet, categorizeChildMethod(method))
        }
        if (bindings.fs.has(on)) {
          const cat = categorizeFsMethod(method)
          if (cat) incFs(featureSet, cat)
        }
        if (bindings.http.has(on) || bindings.https.has(on)) {
          if (HTTP_HTTPS_COUNT_METHODS.has(method)) {
            featureSet.countNetHttpHttps++
          }
        }
        if (bindings.dns.has(on)) {
          featureSet.countNetDns++
        }
        if (bindings.net.has(on) || bindings.tls.has(on)) {
          featureSet.countNetSocket++
        }
        if (bindings.crypto.has(on) && CRYPTO_METHODS.has(method)) {
          featureSet.countCryptoHash++
        }
      }

      if (t.isIdentifier(obj) && obj.name === 'Buffer' && method === 'from') {
        featureSet.countBufferFrom++
      }
    },

    NewExpression (path) {
      if (t.isIdentifier(path.node.callee) && path.node.callee.name === 'Function') {
        featureSet.countEvalLike++
      }
    }
  } as Visitor<t.Node>)
}

/** 全文统计 URL / IP 出现次数 */
export function countUrlAndIpInJsCode (code: string, featureSet: PackageFeatureInfo): void {
  const urlRe = /\bhttps?:\/\/[^\s"'`<>]+/gi
  let m: RegExpExecArray | null
  while ((m = urlRe.exec(code)) !== null) {
    featureSet.countUrlLikeStrings++
  }
  const ipRe = /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g
  while ((m = ipRe.exec(code)) !== null) {
    featureSet.countIpLikeStrings++
  }
}
