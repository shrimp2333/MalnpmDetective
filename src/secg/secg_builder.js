#!/usr/bin/env node
/**
 * SECG (Sensitive Evidence Call Graph) 图构建器
 * MalnpmDetective 阶段 3: 为一个 NPM 包构建敏感证据调用图.
 *
 * 基本表示沿用参数化数据流调用图 (PDCG-RuleDetector, JKSU-CIS 2026,
 * https://doi.org/10.1007/s44443-026-01121-7  Section 3 & 4.2), 并新增:
 *   1. 单文件图构建 (Babel AST + BFS)
 *      节点 6 类: FILE / FUNCTION_DEF / ANONYMOUS_FUNCTION / CALL / ARGUMENT / PARAM
 *      边   7 类: defines / calls / has_arg / has_param / resolves_to_def /
 *                 chained_call / callback
 *   2. 生命周期脚本桥接: preinstall/install/postinstall 中的 shell 命令 →
 *      child_process.spawn 等价调用, 合成虚拟源文件 __lifecycle__/<hook>.js
 *   3. 模块别名解析 (require var → module) 与 TypeScript 规范化
 *      (__importDefault/__importStar 解包)
 *   4. 包级聚合: 全部文件子图 + 跨文件同名函数解析 (resolves_to_def)
 *
 * 敏感标记不在此文件: 建图产物交由 mark_features.py 按 rules.json 标记.
 *
 * 用法:
 *   node secg_builder.js --package <解压包目录> --output <包级图.json>
 *   node secg_builder.js --file <单个js文件> --output <图.json>
 *   node secg_builder.js --input <解压包根目录> --outdir <图输出目录> [--limit N]
 *
 * 输出 JSON:
 *   { pkg, files, aliases, nodes: [{id, type, label, file}], edges: [{src, dst, type}] }
 *
 * 依赖: @babel/parser; 通过 NODE_PATH 指向 featureExtract/node_modules
 */

const fs = require('fs');
const path = require('path');
const parser = require('@babel/parser');

// ================= 常量 =================
const HOOK_KEYS = ['preinstall', 'install', 'postinstall'];
const MAX_FILES = 80;
const MAX_FILE_BYTES = 500 * 1024;
const MAX_LABEL = 160;
const JS_RE = /\.(js|mjs|cjs|jsx)$/i;

// ================= 工具 =================
function cut(s, n = MAX_LABEL) {
  s = String(s);
  return s.length > n ? s.slice(0, n) + '…' : s;
}

/** CalleeName: 调用被者的规范文本名 (论文: require("os")→require; a.b.c()→a.b.c) */
function calleeName(callee) {
  if (!callee) return { name: '<unknown>', chainedFrom: null };
  if (callee.type === 'Identifier') return { name: callee.name, chainedFrom: null };
  if (callee.type === 'MemberExpression') {
    const prop = callee.property && (callee.property.name || callee.property.value);
    // 链式调用: object 本身是一个 CallExpression → chained_call
    if (callee.object && callee.object.type === 'CallExpression') {
      return { name: String(prop || '<expr>'), chainedFrom: callee.object };
    }
    // 普通成员链: a.b.c()
    const parts = [];
    let cur = callee;
    while (cur && cur.type === 'MemberExpression') {
      parts.unshift(String(cur.property && (cur.property.name || cur.property.value) || '?'));
      cur = cur.object;
    }
    if (cur && cur.type === 'Identifier') parts.unshift(cur.name);
    return { name: parts.join('.'), chainedFrom: null };
  }
  if (callee.type === 'FunctionExpression' || callee.type === 'ArrowFunctionExpression')
    return { name: '<anonymous>', chainedFrom: null };
  return { name: '<expr>', chainedFrom: null };
}

/** 生命周期脚本 → 多条 shell 命令 (按 && || ; & 换行 分割) */
function splitShellCommands(script) {
  return String(script)
    .split(/&&|\|\||;|&|\n/g)
    .map(s => s.trim())
    .filter(s => s.length > 0);
}

/** shell 命令 → 合成 JS 源码行: child_process.spawn(prog, [args]) */
function commandToSpawnLine(cmd) {
  const tokens = cmd.match(/(?:[^\s"']+|"[^"]*"|'[^']*')+/g) || [];
  if (!tokens.length) return null;
  const prog = tokens[0];
  const args = tokens.slice(1).map(t => t.replace(/^["']|["']$/g, ''));
  const argArr = args.map(a => `'${a.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`).join(', ');
  return `require("child_process").spawn('${prog.replace(/'/g, "\\'")}'${args.length ? `, [${argArr}]` : ''});`;
}

/** 生命周期脚本 → 虚拟翻译源文件内容 (Section 4.1.2) */
function translateLifecycleScripts(pkgJson) {
  const files = [];
  if (!pkgJson || typeof pkgJson !== 'object') return files;
  const scripts = pkgJson.scripts || {};
  for (const hook of HOOK_KEYS) {
    if (!scripts[hook]) continue;
    const lines = splitShellCommands(scripts[hook])
      .map(commandToSpawnLine).filter(Boolean);
    if (!lines.length) continue;
    files.push({
      name: `__lifecycle__/${hook}.js`,
      code: `// auto-translated from package.json scripts["${hook}"] (Section 4.1.2)\n` +
            lines.join('\n'),
    });
  }
  return files;
}

// ================= 单文件 PDCG (Algorithm 1) =================
/**
 * @param {string} fileName  文件标识 (用于节点 id)
 * @param {string} jsCode    源码
 * @param {Graph}  g         包级图 (累积)
 */
function buildFilePDCG(fileName, jsCode, g) {
  const fileId = `FILE:${fileName}`;
  g.addNode(fileId, 'FILE', fileName);

  let ast;
  try {
    ast = parser.parse(jsCode, {
      sourceType: 'unambiguous',
      allowReturnOutsideFunction: true,
      errorRecovery: true,
      plugins: ['jsx', 'typescript', 'dynamicImport'],
    });
  } catch (e) {
    g.addNote(fileName, `parse-failed: ${e.message.slice(0, 80)}`);
    return;
  }

  // 作用域栈语义: 每个语义节点的 "parent" 是其词法宿主
  // (FILE / FUNCTION_DEF / ANONYMOUS_FUNCTION / ARGUMENT)
  const queue = [];
  for (const stmt of ast.program.body || []) queue.push({ n: stmt, parent: fileId });
  const functionDefs = Object.create(null);   // 名字 → 节点 id (无原型, 防 toString 等污染)
  const deferredResolves = []; // {callId, calleeName} 聚合阶段统一解析跨文件
  const chainTargets = new Map(); // CallExpression AST 节点 → 已建 CALL 节点 id (链式调用连接用)
  const deferredChains = [];      // {outer, inner(ast)}  外层 CALL → 内层 CALL

  /** 敏感节点创建 helper */
  const mkNode = (id, type, label) => g.addNode(id, type, cut(label));

  let guard = 0;
  while (queue.length) {
    if (++guard > 200000) { g.addNote(fileName, 'traversal-guard-hit'); break; }
    const { n, parent } = queue.shift();
    if (!n || typeof n.type !== 'string') continue;

    // ---- container 节点: 不建图节点, 子节点继承 parent 下沉 ----
    const isContainer = !(
      n.type === 'FunctionDeclaration' ||
      n.type === 'FunctionExpression' ||
      n.type === 'ArrowFunctionExpression' ||
      n.type === 'CallExpression'
    );
    if (isContainer) {
      // require 别名记录 (供敏感标记解析): const cp = require('child_process')
      // 2026-09-28: 兼容 TS 编译产物 __importDefault/__importStar(require('mod')) 包裹
      if (n.type === 'VariableDeclaration' && Array.isArray(n.declarations)) {
        const TS_HELPERS = /^(?:__)?_?import(?:Default|Star)$/;
        for (const dcl of n.declarations) {
          if (!dcl || !dcl.id || !dcl.init) continue;
          let mod = null, propChain = [];
          let init = dcl.init;
          while (init && init.type === 'MemberExpression') {
            if (init.property && (init.property.name || init.property.value))
              propChain.unshift(String(init.property.name || init.property.value));
            init = init.object;
          }
          if (init && init.type === 'CallExpression') {
            let callee = init.callee, args = init.arguments;
            let cn = callee && callee.type === 'Identifier' ? callee.name
                   : (callee && callee.type === 'MemberExpression'
                      ? String(callee.property && (callee.property.name || callee.property.value) || '') : null);
            // helper 包裹一层: __importDefault(require('https')) / tslib_1.__importStar(...)
            if (cn && TS_HELPERS.test(cn) && args && args[0] &&
                args[0].type === 'CallExpression') {
              init = args[0];
              callee = init.callee; args = init.arguments;
              cn = callee && callee.type === 'Identifier' ? callee.name : null;
            }
            if (cn === 'require' && args && args[0] && args[0].type === 'StringLiteral') {
              mod = args[0].value;
            }
          }
          if (mod) {
            const base = propChain.length ? `${mod}.${propChain.join('.')}` : mod;
            if (dcl.id.type === 'Identifier') {
              (g.aliases[fileName] ||= {})[dcl.id.name] = base;
            } else if (dcl.id.type === 'ObjectPattern') {
              for (const pr of dcl.id.properties || []) {
                const key = pr.key && (pr.key.name || pr.key.value);
                if (key) (g.aliases[fileName] ||= {})[key] = `${base}.${key}`;
              }
            }
          }
        }
      }
      // container 的核心子节点继续以相同 parent 下沉
      const kids = [];
      for (const key of ['body', 'expression', 'test', 'consequent', 'alternate',
                         'argument', 'init', 'object', 'right', 'left', 'callee',
                         'declarations', 'discriminant', 'tag', 'quasi',
                         'block', 'handler', 'finalizer', 'argument2']) {
        if (n[key]) kids.push(n[key]);
      }
      if (n.expressions) kids.push(...n.expressions);           // SequenceExpression
      if (n.properties) kids.push(...n.properties);             // ObjectExpression
      if (n.elements) kids.push(...n.elements.filter(Boolean)); // ArrayExpression
      if (n.arguments) kids.push(...n.arguments);               // NewExpression 参数也下钻
      for (const k of kids) {
        if (Array.isArray(k)) {
          for (const kk of k) if (kk) queue.push({ n: kk, parent });
        } else if (k) {
          queue.push({ n: k, parent });
        }
      }
      continue;
    }

    // ---- FunctionDeclaration → FUNCTION_DEF ----
    if (n.type === 'FunctionDeclaration') {
      const name = n.id && n.id.name ? n.id.name : '<anonymous>';
      const id = `FD:${fileName}:${name}`;
      mkNode(id, 'FUNCTION_DEF', name);
      g.addEdge(parent, id, 'defines');
      if (!(name in functionDefs)) functionDefs[name] = id;
      // PARAM 节点
      for (const p of n.params || []) {
        const pname = p.type === 'Identifier' ? p.name
                    : p.type === 'RestElement' && p.argument ? `...${p.argument.name || '?'}`
                    : p.type === 'ObjectPattern' ? '{destructured}' : '?';
        const pid = `${id}:param:${pname}`;
        mkNode(pid, 'PARAM', pname);
        g.addEdge(id, pid, 'has_param');
      }
      if (n.body) queue.push({ n: n.body, parent: id });
      continue;
    }

    // ---- FunctionExpression / ArrowFunctionExpression → ANONYMOUS_FUNCTION ----
    if (n.type === 'FunctionExpression' || n.type === 'ArrowFunctionExpression') {
      const id = g.newNodeId('ANON');
      mkNode(id, 'ANONYMOUS_FUNCTION', '(anonymous)');
      g.addEdge(parent, id, 'callback');
      if (n.body) queue.push({ n: n.body, parent: id });
      continue;
    }

    // ---- CallExpression → CALL + ARGUMENT ----
    if (n.type === 'CallExpression') {
      const { name, chainedFrom } = calleeName(n.callee);
      const id = g.newNodeId('CALL');
      mkNode(id, 'CALL', name);
      g.addEdge(parent, id, 'calls');
      chainTargets.set(n, id);
      if (name in functionDefs) g.addEdge(id, functionDefs[name], 'resolves_to_def');
      else deferredResolves.push({ callId: id, calleeName: name });

      // 链式调用: 内层调用显式入队 (否则 callee 分支不展开, 内层 CALL 缺失)
      if (chainedFrom) {
        queue.push({ n: chainedFrom, parent: id });
        // require("mod").method() 属于导入即调用, 不算方法链 (论文 Fig 3 中 require 为独立 CALL)
        const innerName = chainedFrom.callee && chainedFrom.callee.type === 'Identifier'
          ? chainedFrom.callee.name : null;
        if (innerName !== 'require') deferredChains.push({ outer: id, inner: chainedFrom });
      }

      // ARGUMENT 节点: 每个参数显式建模 (has_arg), 参数文本作为 label
      (n.arguments || []).forEach((a, i) => {
        let text = a.start != null && a.end != null && srcSlice
          ? srcSlice(a.start, a.end) : `<arg${i}>`;
        text = text.replace(/^(['"`])(.*)\1$/s, '$2');   // 去掉对称外层引号
        const aid = `${id}:arg${i}`;
        mkNode(aid, 'ARGUMENT', text);
        g.addEdge(id, aid, 'has_arg');
        // 参数内部结构继续展开 (call within an argument 模式)
        queue.push({ n: a, parent: aid });
      });
      continue;
    }

    // ---- 其它: 理论上不会到达 (container 已拦截) ----
    for (const key of ['body', 'expression', 'argument']) {
      if (n[key]) queue.push({ n: n[key], parent });
    }
  }

  // ---- deferred: 链式调用 (按执行顺序: 内层先执行 → 内层指向外层) ----
  for (const { outer, inner } of deferredChains) {
    const innerId = chainTargets.get(inner);
    if (innerId) g.addEdge(innerId, outer, 'chained_call');
  }

  // ---- deferred: 跨文件同名函数解析 (包级聚合语义) ----
  for (const { callId, calleeName: cn } of deferredResolves) {
    if (functionDefs[cn]) g.addEdge(callId, functionDefs[cn], 'resolves_to_def');
  }
  g.registerDefs(functionDefs);
}

/** 默认人类可读 (indent=1); --compact 时单行省 token */
function stringify(g, compact) {
  return JSON.stringify(g.toJSON(), null, compact ? 0 : 1);
}

// ================= Graph 结构 =================
class Graph {
  constructor(pkg) {
    this.pkg = pkg;
    this.nodes = [];
    this.edges = [];
    this.notes = [];
    this._seenN = new Set();
    this._seenE = new Set();
    this._counter = {};
    this._globalDefs = Object.create(null);   // 聚合阶段: 全局函数定义表 (无原型)
    this.aliases = {};                        // per-file require 别名: {file: {var: module}}
  }
  newNodeId(prefix) {
    this._counter[prefix] = (this._counter[prefix] || 0) + 1;
    return `${prefix}@${this._counter[prefix]}`;
  }
  addNode(id, type, label) {
    if (this._seenN.has(id)) return;
    this._seenN.add(id);
    this.nodes.push({ id, type, label: String(label ?? '') });
  }
  addEdge(src, dst, type) {
    if (!this._seenN.has(src) || !this._seenN.has(dst)) return;
    const k = `${src}|${dst}|${type}`;
    if (this._seenE.has(k)) return;
    this._seenE.add(k);
    this.edges.push({ src, dst, type });
  }
  addNote(file, text) { this.notes.push({ file, text }); }
  registerDefs(defs) {
    for (const [name, id] of Object.entries(defs)) {
      if (!(name in this._globalDefs)) this._globalDefs[name] = id;
    }
  }
  /** 聚合后统一做跨文件 resolves_to_def */
  resolveCrossFile() {
    let added = 0;
    for (const e of [...this.edges]) {
      if (e.type !== 'calls') continue;
      const callNode = this.nodes.find(n => n.id === e.dst);
      if (!callNode) continue;
      const name = callNode.label;
      const defId = this._globalDefs[name];
      if (defId && !this._seenE.has(`${e.dst}|${defId}|resolves_to_def`)) {
        this.edges.push({ src: e.dst, dst: defId, type: 'resolves_to_def' });
        this._seenE.add(`${e.dst}|${defId}|resolves_to_def`);
        added++;
      }
    }
    return added;
  }
  toJSON() {
    return { pkg: this.pkg, files: this.fileList || [], nodes: this.nodes, edges: this.edges, aliases: this.aliases, notes: this.notes };
  }
}

// ================= 单文件入口的 helper =================
// srcSlice: CallExpression 参数文本截取需要原始源码, 通过模块级变量传递
let srcSlice = null;
function withSource(code, fn) {
  const prev = srcSlice;
  srcSlice = (s, e) => code.slice(s, e);
  try { return fn(); } finally { srcSlice = prev; }
}

// ================= 包级构建 =================
function listJsFiles(pkgDir) {
  const out = [];
  (function walk(d, depth) {
    if (depth > 8 || out.length >= MAX_FILES) return;
    let list;
    try { list = fs.readdirSync(d); } catch (e) { return; }
    for (const name of list) {
      if (name === 'node_modules' || name.startsWith('.')) continue;
      const full = path.join(d, name);
      let st; try { st = fs.statSync(full); } catch (e) { continue; }
      if (st.isDirectory()) walk(full, depth + 1);
      else if (JS_RE.test(name) && st.size > 0 && st.size <= MAX_FILE_BYTES) {
        out.push(full);
        if (out.length >= MAX_FILES) return;
      }
    }
  })(pkgDir, 0);
  return out;
}

function buildPackagePDCG(pkgDir) {
  const pkg = path.basename(pkgDir);
  const g = new Graph(pkg);
  g.fileList = [];

  // 1) package.json + lifecycle 翻译 (Section 4.1.2)
  let pkgJson = null;
  for (const c of [path.join(pkgDir, 'package', 'package.json'), path.join(pkgDir, 'package.json')]) {
    if (fs.existsSync(c)) { try { pkgJson = JSON.parse(fs.readFileSync(c, 'utf8')); } catch (e) {} break; }
  }
  const synthetic = translateLifecycleScripts(pkgJson);

  // 2) 收集 JS 文件 + 合成文件
  const jobs = [];
  for (const f of listJsFiles(pkgDir)) {
    jobs.push({ name: path.relative(pkgDir, f).replace(/\\/g, '/'), code: fs.readFileSync(f, 'utf8') });
  }
  for (const s of synthetic) jobs.push(s);
  g.fileList = jobs.map(j => j.name);

  // 3) 逐文件构建 (每文件独立 srcSlice 上下文)
  const perFileDefs = [];
  for (const job of jobs) {
    withSource(job.code, () => buildFilePDCG(job.name, job.code, g));
  }

  // 4) 跨文件同名函数解析 (包级聚合, Section 3: aggregated into a global package-level PDCG)
  g.resolveCrossFile();
  return g;
}

// ================= CLI =================
function main() {
  const argv = process.argv.slice(2);
  const get = (k) => { const i = argv.indexOf(k); return i >= 0 ? argv[i + 1] : null; };

  if (get('--file')) {
    const f = get('--file');
    const code = fs.readFileSync(f, 'utf8');
    const g = new Graph(path.basename(f));
    g.fileList = [path.basename(f)];
    withSource(code, () => buildFilePDCG(path.basename(f), code, g));
    g.resolveCrossFile();
    const out = get('--output') || 'pdcg.json';
    fs.writeFileSync(out, stringify(g, argv.includes('--compact')));
    console.log(`nodes=${g.nodes.length} edges=${g.edges.length} -> ${out}`);
    return;
  }

  if (get('--package')) {
    const pkgDir = get('--package');
    const out = get('--output') || 'pdcg_package.json';
    const g = buildPackagePDCG(pkgDir);
    fs.writeFileSync(out, stringify(g, argv.includes('--compact')));
    const byType = {};
    for (const n of g.nodes) byType[n.type] = (byType[n.type] || 0) + 1;
    console.log(`nodes=${g.nodes.length} (${JSON.stringify(byType)}) edges=${g.edges.length} -> ${out}`);
    return;
  }

  if (get('--input')) {
    const input = get('--input');
    const outdir = get('--outdir') || 'graphs';
    const limit = get('--limit') ? parseInt(get('--limit'), 10) : null;
    fs.mkdirSync(outdir, { recursive: true });
    const pkgs = fs.readdirSync(input).filter(n => fs.statSync(path.join(input, n)).isDirectory());
    const todo = limit ? pkgs.slice(0, limit) : pkgs;
    const compact = argv.includes('--compact');
    let ok = 0, fail = 0; const t0 = Date.now();
    for (const name of todo) {
      const out = path.join(outdir, `${name}.pdcg.json`);
      if (fs.existsSync(out)) { ok++; continue; }
      try {
        const g = buildPackagePDCG(path.join(input, name));
        fs.writeFileSync(out, stringify(g, compact));
        ok++;
      } catch (e) {
        fail++;
        if (fail <= 3) console.error(`[fail] ${name}: ${e.message}`);
      }
      if (ok % 100 === 0) console.error(`[progress] ${ok}/${todo.length} fail=${fail} rate=${(ok / ((Date.now() - t0) / 1000)).toFixed(1)}/s`);
    }
    console.error(`[done] ok=${ok} fail=${fail} elapsed=${((Date.now() - t0) / 1000).toFixed(0)}s`);
    return;
  }

  console.error('usage: node pdcg_builder.js (--package <dir> --output <json> | --file <js> --output <json> | --input <dir> --outdir <dir> [--limit N])');
  process.exit(1);
}

main();
