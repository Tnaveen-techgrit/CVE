const test = require('node:test');
const assert = require('node:assert');
const { analyzeSource, packageOf } = require('../scripts/lib/reachability');

const calls = (code) => analyzeSource(code, 'x.js').usages.map((u) => `${u.pkg}:${u.symbol}`).sort();

test('namespace require + member call', () => {
  assert.deepStrictEqual(calls("const _ = require('lodash'); _.template('x');"), ['lodash:template']);
});

test('destructured require, with rename', () => {
  assert.deepStrictEqual(calls("const { template: t, get } = require('lodash'); t('x'); get({}, 'a');"), ['lodash:get', 'lodash:template']);
});

test('subpath require and property-of-require', () => {
  assert.deepStrictEqual(calls("const t = require('lodash/template'); t('x'); const v = require('jsonwebtoken').verify; v();"), ['jsonwebtoken:verify', 'lodash:template']);
});

test('named export used as a namespace: { marked } then marked.parse()', () => {
  assert.deepStrictEqual(calls("const { marked } = require('marked'); marked.parse('x'); marked('y');"), ['marked:marked', 'marked:parse']);
  assert.deepStrictEqual(calls("import { marked } from 'marked'; marked.lexer('x');"), ['marked:lexer']);
});

test('calling the module itself is <call>', () => {
  assert.deepStrictEqual(calls("const parse = require('minimist'); parse([]); require('marked')('# hi');"), ['marked:<call>', 'minimist:<call>']);
});

test('ES module imports', () => {
  const code = "import _ from 'lodash'; import { verify } from 'jsonwebtoken'; import * as m from 'moment'; _.template(''); verify(); m.locale('x');";
  assert.deepStrictEqual(calls(code), ['jsonwebtoken:verify', 'lodash:template', 'moment:locale']);
});

test('TSX and JSX files are analysed with correct line numbers', () => {
  const fs = require('fs');
  const os = require('os');
  const path = require('path');
  const { analyzeDirectory } = require('../scripts/lib/reachability');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'jsx-'));
  try {
    fs.writeFileSync(path.join(dir, 'Page.tsx'), "import { marked } from 'marked';\ninterface P { md: string }\n\nexport const Page = ({ md }: P) => (\n  <div dangerouslySetInnerHTML={{ __html: marked.parse(md) }} />\n);\n");
    fs.writeFileSync(path.join(dir, 'Old.js'), "const moment = require('moment');\nexport const D = () => <span>{moment().format()}</span>;\n");
    const r = analyzeDirectory(dir, dir);
    assert.deepStrictEqual(r.parseErrors, []);
    assert.deepStrictEqual(r.usages.map((u) => `${u.file}:${u.line} ${u.pkg}:${u.symbol}`).sort(), ['Old.js:2 moment:<call>', 'Page.tsx:5 marked:parse']);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('mentions in comments and strings are not imports', () => {
  const r = analyzeSource("// require('moment')\nconst s = \"require('marked')\";", 'x.js');
  assert.deepStrictEqual(r.imports, []);
});

test('dynamic require is flagged', () => {
  const r = analyzeSource('const n = process.env.X; require(n);', 'x.js');
  assert.strictEqual(r.unknown.length, 1);
});

test('packageOf handles scopes, subpaths, builtins and relative paths', () => {
  assert.deepStrictEqual(packageOf('@scope/pkg/sub'), { name: '@scope/pkg', sub: 'sub' });
  assert.deepStrictEqual(packageOf('lodash'), { name: 'lodash', sub: null });
  assert.strictEqual(packageOf('fs'), null);
  assert.strictEqual(packageOf('node:path'), null);
  assert.strictEqual(packageOf('./email'), null);
});
