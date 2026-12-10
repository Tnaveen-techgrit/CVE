// End-to-end checks of the success criteria. They run against a fully frozen copy
// of the seeded demo project (test/fixtures/demo-project: its own package.json,
// lock file, OSV snapshot and src/), offline. So changing src/, upgrading packages
// or refreshing the real snapshot never makes the pipeline fail before the scan.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { run } = require('../scripts/analyze');

const ROOT = path.resolve(__dirname, 'fixtures', 'demo-project');
const scan = (extra = {}) => run({ root: ROOT, src: 'src', offline: true, out: null, docs: null, quiet: true, ...extra });
const byVerdict = (r, v) => r.packages.filter((p) => p.verdict === v).map((p) => p.name).sort();

test('the 3 used packages are AFFECTED and the 2 unused are NOT AFFECTED', async () => {
  const r = await scan();
  assert.deepStrictEqual(byVerdict(r, 'AFFECTED'), ['jsonwebtoken', 'lodash', 'minimist']);
  assert.deepStrictEqual(byVerdict(r, 'NOT_AFFECTED'), ['marked', 'moment']);
  assert.deepStrictEqual(byVerdict(r, 'POTENTIALLY_AFFECTED'), []);
});

test('every affected package has evidence, a reason and a fix version', async () => {
  const r = await scan();
  const expected = { lodash: 'src/email.js', minimist: 'src/cli.js', jsonwebtoken: 'src/auth.js' };
  for (const [name, file] of Object.entries(expected)) {
    const p = r.packages.find((x) => x.name === name);
    assert.ok(p.reason.includes(file), `${name} reason should cite ${file}: ${p.reason}`);
    assert.ok(p.fixVersion, `${name} needs a fix version`);
    assert.match(p.action.command, new RegExp(`^npm install ${name}@`));
  }
  assert.strictEqual(r.packages.find((x) => x.name === 'jsonwebtoken').breaking, true);
});

test('lodash: only the _.template advisories are AFFECTED, the rest are NOT REACHABLE', async () => {
  const r = await scan();
  const lodash = r.packages.find((p) => p.name === 'lodash');
  for (const a of lodash.advisories) {
    const expected = a.symbols.includes('template') ? 'AFFECTED' : 'NOT_REACHABLE';
    assert.strictEqual(a.verdict, expected, `${a.id} (${a.symbols}) should be ${expected}`);
  }
});

test('proposed upgrade is a version with no known advisories, not just the first fix', async () => {
  const r = await scan();
  const lodash = r.packages.find((p) => p.name === 'lodash');
  // 4.18.0 fixes the 4.17.15 advisories but has GHSA-f23m-r3pf-42rh of its own.
  assert.strictEqual(lodash.fixVersion, '4.18.1');
  assert.deepStrictEqual(lodash.skippedTargets.map((s) => s.version), ['4.18.0']);
  assert.strictEqual(lodash.action.command, 'npm install lodash@4.18.1');
});

test('unused packages are explained and get an uninstall recommendation', async () => {
  const r = await scan();
  for (const name of ['moment', 'marked']) {
    const p = r.packages.find((x) => x.name === name);
    assert.match(p.reason, /never imported/);
    assert.strictEqual(p.action.command, `npm uninstall ${name}`);
  }
});

test('negative check: removing the _.template call flips lodash to NOT AFFECTED', async () => {
  const r = await scan({ src: '../no-template' });
  const lodash = r.packages.find((p) => p.name === 'lodash');
  assert.strictEqual(lodash.verdict, 'NOT_AFFECTED');
  assert.match(lodash.reason, /none of the vulnerable functions/);
});

test('a merge that starts using marked flips it to AFFECTED', async () => {
  const r = await scan({ src: 'src,../uses-marked' });
  assert.deepStrictEqual(byVerdict(r, 'AFFECTED'), ['jsonwebtoken', 'lodash', 'marked', 'minimist']);
  assert.match(r.packages.find((p) => p.name === 'marked').reason, /notes\.js:3/);
});

test('dynamic require() is never reported as safe', async () => {
  const r = await scan({ src: '../dynamic' });
  assert.strictEqual(r.packages.find((p) => p.name === 'moment').verdict, 'POTENTIALLY_AFFECTED');
});

test('docs: one page per affected package, none for unused, stable on re-run', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vuln-docs-'));
  try {
    const first = await scan({ docs: dir });
    const files = fs.readdirSync(dir).sort();
    assert.deepStrictEqual(files, ['README.md', 'jsonwebtoken.md', 'lodash.md', 'minimist.md']);
    assert.strictEqual(first.docsChanged.length, 4);

    const lodashDoc = fs.readFileSync(path.join(dir, 'lodash.md'), 'utf8');
    for (const heading of ['## Why a change is needed', '## What may happen if it stays', '## Proposed fix', '## How to verify the fix']) {
      assert.ok(lodashDoc.includes(heading), `lodash.md missing "${heading}"`);
    }

    const second = await scan({ docs: dir });
    assert.deepStrictEqual(second.docsChanged, [], 're-running on unchanged code must not change docs');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
