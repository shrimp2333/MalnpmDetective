#!/usr/bin/env node
/**
 * LPEG (Lifecycle-Proof Evidence Graph) pilot 构建器
 *
 * 每个包输出一个 <pkg>.graph.json:
 *   nodes: [{id, type, label}]   types: package|hook|entry|file|api|sink
 *   edges: [{src, dst, type}]    types: declares|contains|imports|calls|flows|strings|triggers
 *
 * 用法: node lpeg_builder.js --input <解压包根目录> --output <图输出目录> [--limit N]
 * 依赖: @babel/parser + @babel/traverse (通过 NODE_PATH 指向 featureExtract/node_modules)
 */

const fs = require('fs');
const path = require('path');
const parser = require('@babel/parser');
const traverse = require('@babel/traverse').default;

// ---------- 敏感 API 归类 ----------
const MODULE_CLASS = {
  'http': 'NET', 'https': 'NET', 'net': 'NET', 'dns': 'NET', 'dgram': 'NET',
  'axios': 'NET', 'node-fetch': 'NET', 'got': 'NET', 'request': 'NET',
  'undici': 'NET', 'superagent': 'NET', 'xmlhttprequest': 'NET',
  'child_process': 'PROC',
  'fs': 'FS', 'fs/promises': 'FS', 'graceful-fs': 'FS',
  'vm': 'DYN', 'eval': 'DYN',
  'crypto': 'ENC', 'buffer': 'ENC',
  'process': 'ENV', 'os': 'ENV',
  'node-gyp': 'BUILD', 'edge-js': 'DYN', 'ffi-napi': 'DYN', 'ref-napi': 'DYN',
};
const CALLEE_CLASS = {
  'exec': 'PROC', 'execSync': 'PROC', 'spawn': 'PROC', 'spawnSync': 'PROC',
  'execFile': 'PROC', 'execFileSync': 'PROC',
  'eval': 'DYN', 'Function': 'DYN',
  'readFileSync': 'FS', 'writeFileSync': 'FS', 'appendFileSync': 'FS',
  'unlinkSync': 'FS', 'createWriteStream': 'FS', 'createReadStream': 'FS',
  'request': 'NET', 'get': 'NET', 'post': 'NET',
};
const URL_RE = /\bhttps?:\/\/[^\s'"`)\]}]+/i;
const IP_RE = /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/;
const SENSITIVE_TLD_RE = /https?:\/\/[a-z0-9.-]+\.(xyz|top|click|link|ru|su|tk|ml|ga|cf|gq|pw|cc|ws|info|buzz|icu|monster|lol)\b/i;
const HOOK_KEYS = ['preinstall', 'install', 'postinstall', 'prepare', 'prepublish', 'prepack', 'postpack'];
const MAX_FILES = 60, MAX_FILE_BYTES = 400 * 1024;

function classifyCallee(callee) {
  if (!callee) return null;
  if (callee.type === 'Identifier' && CALLEE_CLASS[callee.name]) return CALLEE_CLASS[callee.name];
  if (callee.type === 'MemberExpression') {
    const o = callee.object, p = callee.property;
    const on = o.type === 'Identifier' ? o.name : null;
    if (on && CALLEE_CLASS[p.name]) return CALLEE_CLASS[p.name];
    if (on === 'require' && p.name) return null;
    if (o.type === 'MemberExpression' && o.object.name === 'child_process') return 'PROC';
    if (on === 'Buffer' && ['from'].includes(p.name)) return 'ENC';
    if (on === 'process' && p.name === 'binding') return 'DYN';
    if (on && (on === 'http' || on === 'https' || on === 'net' || on === 'dns' || on === 'axios')) return 'NET';
  }
  return null;
}

function collectStrings(args, acc) {
  for (const a of args || []) {
    if (a.type === 'StringLiteral' || a.type === 'TemplateElement') {
      const v = a.type === 'StringLiteral' ? a.value : a.value && a.value.cooked;
      if (v) acc.push(v);
    } else if (a.type === 'BinaryExpression' && a.operator === '+') {
      collectStrings([a.left, a.right], acc);
    } else if (a.type === 'TemplateLiteral') {
      for (const e of a.quasis) if (e.value.cooked) acc.push(e.value.cooked);
    } else if (a.type === 'ArrayExpression') {
      collectStrings(a.elements, acc);
    } else if (a.type === 'CallExpression') {
      collectStrings(a.arguments, acc);
    }
  }
}

function buildGraphForPackage(pkgDir) {
  const nodes = [], edges = [], seenN = new Set(), seenE = new Set();
  const addN = (id, type, label) => {
    if (seenN.has(id)) return;
    seenN.add(id); nodes.push({ id, type, label: String(label).slice(0, 120) });
  };
  const addE = (src, dst, type) => {
    const k = src + '|' + dst + '|' + type;
    if (seenE.has(k)) return;
    seenE.add(k); edges.push({ src, dst, type });
  };

  const pkgId = 'PKG';
  addN(pkgId, 'package', path.basename(pkgDir));

  // ---- package.json: hook/entry 节点 ----
  let pkgJson = null;
  const pjPath = path.join(pkgDir, 'package', 'package.json');
  const pjPathFlat = path.join(pkgDir, 'package.json');
  for (const c of [pjPath, pjPathFlat]) {
    if (fs.existsSync(c)) { try { pkgJson = JSON.parse(fs.readFileSync(c, 'utf8')); } catch (e) {} break; }
  }
  const scriptTexts = [];
  if (pkgJson) {
    for (const [k, v] of Object.entries(pkgJson.scripts || {})) {
      if (HOOK_KEYS.includes(k)) {
        const id = `hook:${k}`; addN(id, 'hook', `${k}=${v}`); addE(pkgId, id, 'declares');
        scriptTexts.push(String(v));
      }
    }
    const entries = [];
    if (pkgJson.main) entries.push(pkgJson.main);
    if (typeof pkgJson.bin === 'string') entries.push(pkgJson.bin);
    else if (pkgJson.bin && typeof pkgJson.bin === 'object') entries.push(...Object.values(pkgJson.bin));
    for (const e of entries) {
      const id = `entry:${e}`; addN(id, 'entry', e); addE(pkgId, id, 'declares');
    }
  }

  // ---- 遍历 JS/TS 文件 ----
  const jsFiles = [];
  (function walk(d, depth) {
    if (depth > 6 || jsFiles.length >= MAX_FILES) return;
    let list;
    try { list = fs.readdirSync(d); } catch (e) { return; }
    for (const name of list) {
      if (name === 'node_modules' || name.startsWith('.')) continue;
      const full = path.join(d, name);
      let st; try { st = fs.statSync(full); } catch (e) { continue; }
      if (st.isDirectory()) walk(full, depth + 1);
      else if (/\.(js|mjs|cjs|jsx|ts|tsx)$/i.test(name) && st.size <= MAX_FILE_BYTES) {
        jsFiles.push(full);
        if (jsFiles.length >= MAX_FILES) return;
      }
    }
  })(pkgDir, 0);

  const rel = (f) => path.relative(pkgDir, f).replace(/\\/g, '/');
  const fileId = (f) => `file:${rel(f)}`;

  for (const f of jsFiles) {
    const fid = fileId(f);
    addN(fid, 'file', rel(f));
    addE(pkgId, fid, 'contains');

    // hook/entry 脚本字符串引用文件名 → triggers
    const base = path.basename(f);
    for (const st of scriptTexts) {
      if (st.includes(base)) { addE(`hook:${HOOK_KEYS.find(k => scriptTexts.indexOf(st) >= 0) || 'postinstall'}`, fid, 'triggers'); break; }
    }

    let ast = null;
    try {
      ast = parser.parse(fs.readFileSync(f, 'utf8'), {
        sourceType: 'unambiguous', allowReturnOutsideFunction: true,
        errorRecovery: true, plugins: ['jsx', 'typescript', 'dynamicImport'],
      });
    } catch (e) { continue; }

    const localImports = [];
    traverse(ast, {
      'CallExpression|NewExpression'(p) {
        const node = p.node;
        // require/import 模块
        if (node.type === 'CallExpression' && node.callee.type === 'Identifier' &&
            node.callee.name === 'require' && node.arguments[0] &&
            node.arguments[0].type === 'StringLiteral') {
          const mod = node.arguments[0].value;
          const cls = MODULE_CLASS[mod] || (mod && mod.includes('child_process') ? 'PROC' : null);
          if (cls) {
            const id = `api:${cls}`; addN(id, 'api', cls); addE(fid, id, 'calls');
          }
          if (mod.startsWith('./') || mod.startsWith('../')) localImports.push({ mod, node });
          return;
        }
        const cls = classifyCallee(node.callee);
        if (cls) {
          const id = `api:${cls}`; addN(id, 'api', cls); addE(fid, id, 'calls');
          // 参数中的字符串 → sink + flows
          const strs = [];
          collectStrings(node.arguments, strs);
          for (const s of strs) {
            if (URL_RE.test(s) || IP_RE.test(s)) {
              const label = (s.match(URL_RE) || s.match(IP_RE) || [s])[0].slice(0, 90);
              const id = `sink:${label}`;
              addN(id, 'sink', label); addE(fid, id, 'flows');
            }
          }
        }
      },
      StringLiteral(p) {
        const s = p.node.value;
        if (typeof s === 'string' && s.length < 300 && (URL_RE.test(s) || SENSITIVE_TLD_RE.test(s))) {
          const label = (s.match(URL_RE) || s)[0].slice(0, 90);
          const id = `sink:${label}`; addN(id, 'sink', label); addE(fid, id, 'strings');
        }
      },
      ImportDeclaration(p) {
        const src = p.node.source && p.node.source.value;
        if (typeof src === 'string') {
          const cls = MODULE_CLASS[src];
          if (cls) { const id = `api:${cls}`; addN(id, 'api', cls); addE(fid, id, 'calls'); }
          if (src.startsWith('./') || src.startsWith('../')) localImports.push({ mod: src, node: p.node });
        }
      },
      MemberExpression(p) {
        const o = p.node.object;
        if (o && o.type === 'Identifier' && o.name === 'process' &&
            p.node.property.name === 'env') {
          const id = 'api:ENV'; addN(id, 'api', 'ENV'); addE(fid, id, 'calls');
        }
      },
    });

    // 本地相对导入 → imports 边 (file→file, 解析相对路径)
    for (const { mod } of localImports) {
      let target = path.resolve(path.dirname(f), mod);
      for (const cand of [target, `${target}.js`, `${target}.ts`, `${target}.mjs`,
                          path.join(target, 'index.js'), path.join(target, 'index.ts')]) {
        if (fs.existsSync(cand) && fs.statSync(cand).isFile() && cand.startsWith(pkgDir)) {
          const tid = fileId(cand); addN(tid, 'file', rel(cand)); addE(fid, tid, 'imports');
          break;
        }
      }
    }
  }
  return { pkg: path.basename(pkgDir), nodes, edges };
}

// ---------- main ----------
function main() {
  const argv = process.argv.slice(2);
  const get = (k) => { const i = argv.indexOf(k); return i >= 0 ? argv[i + 1] : null; };
  const input = get('--input'), output = get('--output');
  const limit = get('--limit') ? parseInt(get('--limit'), 10) : null;
  if (!input || !output) { console.error('usage: --input <dir> --output <dir> [--limit N]'); process.exit(1); }
  fs.mkdirSync(output, { recursive: true });

  const pkgs = fs.readdirSync(input).filter(n => {
    const p = path.join(input, n);
    return fs.statSync(p).isDirectory();
  });
  const todo = limit ? pkgs.slice(0, limit) : pkgs;
  let ok = 0, fail = 0, t0 = Date.now();
  for (const name of todo) {
    const outPath = path.join(output, `${name}.graph.json`);
    if (fs.existsSync(outPath)) { ok++; continue; }
    try {
      const g = buildGraphForPackage(path.join(input, name));
      fs.writeFileSync(outPath, JSON.stringify(g));
      ok++;
    } catch (e) {
      fail++;
      if (fail <= 3) console.error(`[fail] ${name}: ${e.message}`);
    }
    if (ok % 100 === 0) {
      const rate = ok / ((Date.now() - t0) / 1000);
      console.error(`[progress] ${ok}/${todo.length} fail=${fail} rate=${rate.toFixed(1)} pkg/s`);
    }
  }
  console.error(`[done] ok=${ok} fail=${fail} elapsed=${((Date.now() - t0) / 1000).toFixed(0)}s`);
}

main();
