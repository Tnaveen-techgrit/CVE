#!/usr/bin/env node
// Release notes must stay non-technical: no advisory IDs, CVEs, file paths or
// function names. Those belong in docs/security/. Fails the build if found.
const fs = require('fs');
const path = require('path');

const file = path.resolve(process.argv[2] || 'CHANGELOG.md');
if (!fs.existsSync(file)) {
  console.log(`no ${path.basename(file)}; nothing to check`);
  process.exit(0);
}
const patterns = [
  [/\bCVE-\d{4}-\d+/i, 'CVE id'],
  [/\bGHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}\b/i, 'GHSA id'],
  [/\bsrc\/[\w/.-]+\.js\b/, 'source file path'],
  [/prototype pollution|ReDoS|command injection|code injection/i, 'vulnerability detail'],
];
const problems = [];
fs.readFileSync(file, 'utf8').split(/\r?\n/).forEach((line, i) => {
  for (const [re, what] of patterns) if (re.test(line)) problems.push(`${path.basename(file)}:${i + 1}: ${what}: ${line.trim()}`);
});
if (problems.length) {
  console.error('Release notes contain technical security details. Move them to docs/security/:\n' + problems.join('\n'));
  process.exit(1);
}
console.log('release notes OK: no technical security details');
