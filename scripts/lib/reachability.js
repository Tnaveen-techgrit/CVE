// Static reachability: which packages does the code import, and which of their
// functions does it call? Uses a real JavaScript parser (acorn), not text search,
// so comments and strings that mention a package do not count as usage.
const fs = require('fs');
const path = require('path');
const acorn = require('acorn');
const walk = require('acorn-walk');
const { builtinModules } = require('module');

const { transform } = require('sucrase');

const BUILTINS = new Set(builtinModules);
const JS = new Set(['.js', '.cjs', '.mjs', '.jsx']);
const TS = new Set(['.ts', '.cts', '.mts', '.tsx']);
// Source we cannot parse. Their presence means "not imported" can no longer be trusted.
const UNSUPPORTED = new Set(['.vue', '.svelte']);
const SKIP_DIRS = new Set(['node_modules', 'dist', 'build', 'coverage', 'out', 'report']);

function listFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (SKIP_DIRS.has(entry.name) || entry.name.startsWith('.')) continue;
    const full = path.join(dir, entry.name);
    const ext = path.extname(entry.name);
    if (entry.isDirectory()) out.push(...listFiles(full));
    else if (entry.name.endsWith('.d.ts')) continue;
    else if (JS.has(ext) || TS.has(ext) || UNSUPPORTED.has(ext)) out.push(full);
  }
  return out.sort();
}

// TypeScript / TSX / JSX -> plain JavaScript. Sucrase keeps line numbers unchanged,
// so file:line evidence still points at the original source. Imports are left as
// they are, and JSX becomes React.createElement(...) without adding imports.
function toJavaScript(code, file) {
  const ext = path.extname(file);
  if (UNSUPPORTED.has(ext)) throw new Error(`${ext} files are not supported by the parser`);
  const hasJsx = ext === '.tsx' || ext === '.jsx' || (JS.has(ext) && /<\/|\/>/.test(code));
  const transforms = [...(TS.has(ext) ? ['typescript'] : []), ...(hasJsx ? ['jsx'] : [])];
  if (!transforms.length) return code;
  return transform(code, { transforms, jsxRuntime: 'classic', disableESTransforms: true, production: true, filePath: file }).code;
}

function parse(code) {
  const opts = { ecmaVersion: 'latest', locations: true, allowHashBang: true, allowReturnOutsideFunction: true };
  try {
    return acorn.parse(code, { ...opts, sourceType: 'module' });
  } catch (_) {
    return acorn.parse(code, { ...opts, sourceType: 'script' });
  }
}

// 'lodash/template' -> { name: 'lodash', sub: 'template' }; relative paths and builtins -> null
function packageOf(spec) {
  if (typeof spec !== 'string' || spec.startsWith('.') || spec.startsWith('/') || spec.startsWith('node:')) return null;
  const parts = spec.split('/');
  const name = spec.startsWith('@') ? parts.slice(0, 2).join('/') : parts[0];
  if (BUILTINS.has(name)) return null;
  const rest = parts.slice(spec.startsWith('@') ? 2 : 1).join('/');
  return { name, sub: rest || null };
}

function isRequire(node) {
  return node && node.type === 'CallExpression' && node.callee.type === 'Identifier'
    && node.callee.name === 'require' && node.arguments.length === 1;
}

function literalString(node) {
  if (!node) return undefined;
  if (node.type === 'Literal' && typeof node.value === 'string') return node.value;
  if (node.type === 'TemplateLiteral' && node.expressions.length === 0) return node.quasis[0].value.cooked;
  return undefined;
}

function propName(node, computed) {
  if (!computed && node.type === 'Identifier') return node.name;
  return literalString(node) || null;
}

// `original` is the file as written (before TypeScript/JSX conversion). Line numbers
// are identical, so snippets are taken from it to show the developer's own code.
function analyzeSource(code, file, original = code) {
  const ast = parse(code);
  const lines = original.split(/\r?\n/);
  const snippet = (n) => (lines[n.loc.start.line - 1] || '').trim().slice(0, 140);
  // The call plus two lines either side, for showing in the report.
  const context = (n) => {
    const at = n.loc.start.line;
    const start = Math.max(1, at - 2);
    const end = Math.min(lines.length, at + 2);
    return { start, at, lines: lines.slice(start - 1, end).map((l) => l.replace(/\s+$/, '')) };
  };
  const bindings = new Map(); // local name -> { pkg, member }
  const imports = [];
  const usages = [];
  const unknown = [];

  const addImport = (pkg, node) => imports.push({ pkg, file, line: node.loc.start.line, code: snippet(node), context: context(node) });

  // Pass 1: imports and the local names they are bound to.
  walk.simple(ast, {
    CallExpression(n) {
      if (!isRequire(n)) return;
      const spec = literalString(n.arguments[0]);
      if (spec === undefined) {
        unknown.push({ file, line: n.loc.start.line, reason: 'dynamic require() with a computed module name', code: snippet(n) });
        return;
      }
      const p = packageOf(spec);
      if (p) addImport(p.name, n);
    },
    ImportExpression(n) {
      const spec = literalString(n.source);
      if (spec === undefined) {
        unknown.push({ file, line: n.loc.start.line, reason: 'dynamic import() with a computed module name', code: snippet(n) });
        return;
      }
      const p = packageOf(spec);
      if (p) addImport(p.name, n);
    },
    ImportDeclaration(n) {
      const p = packageOf(n.source.value);
      if (!p) return;
      addImport(p.name, n);
      for (const s of n.specifiers) {
        if (s.type === 'ImportSpecifier') {
          const imported = s.imported.name || s.imported.value;
          bindings.set(s.local.name, { pkg: p.name, member: p.sub ? p.sub : imported });
        } else {
          bindings.set(s.local.name, { pkg: p.name, member: p.sub });
        }
      }
    },
    VariableDeclarator(n) {
      let init = n.init;
      let member = null;
      // const t = require('lodash').template
      if (init && init.type === 'MemberExpression' && isRequire(init.object)) {
        member = propName(init.property, init.computed);
        init = init.object;
      }
      if (!isRequire(init)) return;
      const p = packageOf(literalString(init.arguments[0]));
      if (!p) return;
      const base = member || p.sub;
      if (n.id.type === 'Identifier') {
        bindings.set(n.id.name, { pkg: p.name, member: base });
      } else if (n.id.type === 'ObjectPattern' && !base) {
        // const { template, verify: check } = require('pkg')
        for (const prop of n.id.properties) {
          if (prop.type !== 'Property') continue;
          const key = propName(prop.key, prop.computed);
          const local = prop.value.type === 'AssignmentPattern' ? prop.value.left : prop.value;
          if (key && local.type === 'Identifier') bindings.set(local.name, { pkg: p.name, member: key });
        }
      }
    },
  });

  // Pass 2: calls into those packages.
  walk.simple(ast, {
    CallExpression(n) {
      const c = n.callee;
      let hit = null;
      if (c.type === 'Identifier' && bindings.has(c.name)) {
        const b = bindings.get(c.name);
        hit = { pkg: b.pkg, symbol: b.member || '<call>' };
      } else if (c.type === 'MemberExpression' && c.object.type === 'Identifier' && bindings.has(c.object.name)) {
        const b = bindings.get(c.object.name);
        const name = propName(c.property, c.computed);
        // `_.template()` -> template. For a named export used as a namespace,
        // e.g. `const { marked } = require('marked'); marked.parse()`, the called
        // method is what matters -> parse (the binding is kept in `via`).
        if (name) hit = { pkg: b.pkg, symbol: name, ...(b.member ? { via: b.member } : {}) };
      } else if (isRequire(c)) {
        const p = packageOf(literalString(c.arguments[0]));
        if (p) hit = { pkg: p.name, symbol: p.sub || '<call>' };
      } else if (c.type === 'MemberExpression' && isRequire(c.object)) {
        const p = packageOf(literalString(c.object.arguments[0]));
        const name = propName(c.property, c.computed);
        if (p && name) hit = { pkg: p.name, symbol: name };
      }
      if (hit) usages.push({ ...hit, file, line: n.loc.start.line, code: snippet(n), context: context(n) });
    },
  });

  return { imports, usages, unknown };
}

function analyzeDirectory(srcDir, root) {
  const files = listFiles(srcDir);
  const result = { files: [], imports: [], usages: [], unknown: [], parseErrors: [] };
  for (const full of files) {
    const rel = path.relative(root, full).split(path.sep).join('/');
    result.files.push(rel);
    try {
      const original = fs.readFileSync(full, 'utf8');
      const r = analyzeSource(toJavaScript(original, full), rel, original);
      result.imports.push(...r.imports);
      result.usages.push(...r.usages);
      result.unknown.push(...r.unknown);
    } catch (err) {
      result.parseErrors.push({ file: rel, error: err.message });
    }
  }
  return result;
}

module.exports = { analyzeSource, analyzeDirectory, packageOf };
