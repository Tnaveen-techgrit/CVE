// Markdown output: the pipeline report and the technical documentation.
// Docs contain no timestamps or commit hashes so that re-running on unchanged
// code produces byte-identical files (no noise PRs).
const fs = require('fs');
const path = require('path');
const { fmtSymbol } = require('./verdict');

const BADGE = {
  AFFECTED: '🔴 AFFECTED',
  POTENTIALLY_AFFECTED: '🟠 POTENTIALLY AFFECTED',
  NOT_REACHABLE: '⚪ NOT REACHABLE',
  NOT_AFFECTED: '🟢 NOT AFFECTED',
};

const esc = (s) => String(s).replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
const advLabel = (a) => (a.cve ? `${a.id} (${a.cve})` : a.id);
const LANG = { ts: 'ts', mts: 'ts', cts: 'ts', tsx: 'tsx', jsx: 'jsx' };

// Advisories that decided the package verdict, and the code locations they reach,
// grouped so a line that triggers several advisories is shown once.
function affectedSites(p) {
  const decisive = p.advisories.filter((a) => a.verdict === p.verdict);
  const sites = new Map();
  for (const a of decisive) {
    for (const e of a.evidence) {
      const key = `${e.file}\u0000${String(e.line).padStart(7, '0')}`;
      if (!sites.has(key)) sites.set(key, { e, advisories: [] });
      const s = sites.get(key);
      if (!s.advisories.includes(a)) s.advisories.push(a);
    }
  }
  return { decisive, sites: [...sites.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([, s]) => s) };
}

// The call and two lines either side, with line numbers and a marker on the hit.
function codeBlock(e) {
  if (!e.context) return [];
  const { start, at, lines } = e.context;
  const width = String(start + lines.length - 1).length;
  const body = lines.map((l, i) => `${String(start + i).padStart(width)} ${start + i === at ? '▶' : ' '} ${l}`);
  return ['```' + (LANG[path.extname(e.file).slice(1)] || 'js'), ...body, '```'];
}

function renderSites(p, sites, link) {
  const out = [];
  for (const { e, advisories } of sites) {
    const where = `${e.file}, line ${e.line}`;
    const url = link ? link(e.file, e.line) : null;
    const title = url ? `[${where}](${url})` : `\`${where}\``;
    const what = e.symbol ? `calls \`${fmtSymbol(p.name, e.symbol)}\`` : esc(e.code);
    out.push(`**${title}** ${what} → ${advisories.map((a) => a.id).join(', ')}`, '');
    out.push(...codeBlock(e), '');
  }
  return out;
}

function renderDangers(decisive) {
  return decisive.map((a) => `- **${advLabel(a)} · ${a.severity} · ${a.summary}.** ${a.impact}`);
}

function fixSteps(p, decisive) {
  const steps = [];
  steps.push(p.action.command ? `Upgrade: \`${p.action.command}\`` : p.action.text);
  for (const s of p.skippedTargets || []) steps.push(`Do not stop at ${s.version}: it is affected by ${s.advisories.join(', ')}. ${p.fixVersion} is the first version with no known advisories.`);
  if (p.targetWarning) steps.push(`Warning: ${p.targetWarning}`);
  if (p.breaking) steps.push(`This is a major version upgrade. Read the ${p.name} changelog for breaking changes before merging and run the full test suite.`);
  for (const h of [...new Set(decisive.map((a) => a.hardening).filter(Boolean))]) steps.push(`Code change: ${h}`);
  if (p.unfixed.length) steps.push(`No fix exists yet for ${p.unfixed.join(', ')}; keep the code change above in place.`);
  return steps.map((s, i) => `${i + 1}. ${s}`);
}

function advisoryTable(p) {
  const out = ['| Advisory | Severity | Vulnerable function(s) | Verdict | Fixed in |', '|---|---|---|---|---|'];
  for (const a of p.advisories) {
    const syms = a.symbols ? a.symbols.map((s) => `\`${fmtSymbol(p.name, s)}\``).join(', ') : '_unmapped_';
    out.push(`| [${advLabel(a)}](${a.url}) | ${a.severity} | ${syms} | ${BADGE[a.verdict]} | ${a.fixed || 'no fix'} |`);
  }
  return out;
}

// link(file, line) -> URL of that line on GitHub, or null when not running in Actions.
function renderReport(result, { link = null } = {}) {
  const { packages, transitive, meta } = result;
  const count = (v) => packages.filter((p) => p.verdict === v).length;
  const out = [];
  out.push('# Dependency vulnerability report', '');
  out.push(`Commit \`${meta.commit}\` · data: ${meta.source} · scanned ${meta.files.length} source files in \`${meta.src}\``, '');
  out.push(`**${count('AFFECTED')} affecting the code · ${count('POTENTIALLY_AFFECTED')} need review · ${count('NOT_AFFECTED')} not affecting the code** (out of ${packages.length} vulnerable direct dependencies)`, '');
  out.push('| Package | Installed | Verdict | Severity | Why | Proposed fix |', '|---|---|---|---|---|---|');
  for (const p of packages) {
    const fix = p.action.command ? `\`${p.action.command}\`${p.breaking ? ' ⚠️ major' : ''}` : esc(p.action.text);
    out.push(`| ${p.name} | ${p.version} | ${BADGE[p.verdict]} | ${p.severity} | ${esc(p.reason)} | ${fix} |`);
  }
  out.push('');

  for (const p of packages) {
    const [icon, ...words] = BADGE[p.verdict].split(' ');
    const sev = p.verdict === 'NOT_AFFECTED' ? '' : ` (${p.severity})`;
    out.push(`## ${icon} ${p.name} ${p.version}: ${words.join(' ')}${sev}`, '');
    if (p.verdict === 'AFFECTED' || p.verdict === 'POTENTIALLY_AFFECTED') {
      const { decisive, sites } = affectedSites(p);
      out.push(`**Why it ${p.verdict === 'AFFECTED' ? 'affects' : 'may affect'} the code:** ${p.reason}`, '');
      if (sites.length) out.push('### Where the code is affected', '', ...renderSites(p, sites, link));
      out.push('### Why this is dangerous', '', ...renderDangers(decisive), '');
      out.push('### What to change', '', ...fixSteps(p, decisive), '');
      // Plain path, not a link: the report is also posted as a PR comment, where relative links break.
      out.push(`Full write-up: \`docs/security/${p.name}.md\` (written by the documentation pull request after merge).`, '');
    } else {
      out.push(`**Why it does not affect the code:** ${p.reason}`, '');
      out.push(`**Recommended (low priority):** ${p.action.text}${p.action.command ? ` \`${p.action.command}\`` : ''}`, '');
    }
    out.push(`<details><summary>All ${p.advisories.length} advisories for ${p.name} and their verdicts</summary>`, '', ...advisoryTable(p), '', '</details>', '');
  }

  if (transitive.length) {
    out.push('## Transitive dependencies (from npm audit)', '');
    out.push('| Package | Severity | Pulled in by | Advisories |', '|---|---|---|---|');
    for (const t of transitive) out.push(`| ${t.name} | ${t.severity} | ${t.parents.join(', ') || '?'} | ${t.ghsa.join(', ')} |`);
    out.push('');
  }
  if (meta.unknown.length) {
    out.push('## Dynamic loads (could not be resolved statically)', '');
    for (const u of meta.unknown) out.push(`- \`${u.file}:${u.line}\` — ${u.reason}: \`${u.code}\``);
    out.push('');
  }
  if (meta.parseErrors && meta.parseErrors.length) {
    out.push('## Files that could not be analysed', '');
    out.push('Packages not found in the other files are marked POTENTIALLY AFFECTED, not safe, because they may be used here.', '');
    for (const e of meta.parseErrors) out.push(`- \`${e.file}\` — ${e.error}`);
    out.push('');
  }
  if (meta.auditMismatch.length) {
    out.push('## npm audit cross-check', '');
    for (const m of meta.auditMismatch) out.push(`- ${m}`);
    out.push('');
  }
  out.push('---', '_Verdict rules: AFFECTED = the code calls a function named in the advisory; NOT AFFECTED = the package is never imported, or imported but no vulnerable function is called; POTENTIALLY AFFECTED = imported but the advisory has no function mapping, or loaded dynamically._', '');
  return out.join('\n');
}

function renderPackageDoc(p, link = null) {
  const out = [];
  const { decisive: affected, sites } = affectedSites(p);
  const others = p.advisories.filter((a) => a.verdict !== p.verdict);
  out.push(`# Security: ${p.name}`, '');
  out.push('> Generated by `scripts/analyze.js` on every merge to `main`. To change impact or hardening text, edit `security/vuln-symbols.json`, not this file.', '');
  out.push('| | |', '|---|---|');
  out.push(`| Status | **${BADGE[p.verdict]}** |`);
  out.push(`| Installed version | ${p.version} |`);
  out.push(`| Fixed version | ${p.fixVersion || 'none published'} |`);
  out.push(`| Highest severity | ${p.severity} |`);
  out.push(`| Breaking upgrade | ${p.breaking ? 'Yes (major version change)' : 'No'} |`);
  out.push('');

  out.push('## Why a change is needed', '');
  out.push(p.reason, '');
  if (sites.length) out.push('### Where the code is affected', '', ...renderSites(p, sites, link));

  out.push('## What may happen if it stays', '');
  for (const a of affected) {
    out.push(`### ${advLabel(a)} — ${a.severity}`, '');
    out.push(`**${a.summary}.** ${a.impact}`, '');
    out.push(`Fixed in ${a.fixed || 'no released version'}. Advisory: ${a.url}`, '');
  }

  out.push('## Proposed fix', '', ...fixSteps(p, affected), '');

  out.push('## How to verify the fix', '');
  out.push(`1. \`npm ls ${p.name}\` shows ${p.fixVersion || 'the replacement'} or later.`);
  out.push(`2. \`npm run scan\` no longer lists ${p.name} as affected.`);
  out.push('3. `npm test` passes.', '');

  if (others.length) {
    out.push('## Other advisories for this package', '');
    out.push('| Advisory | Severity | Verdict | Why |', '|---|---|---|---|');
    for (const a of others) out.push(`| [${advLabel(a)}](${a.url}) | ${a.severity} | ${BADGE[a.verdict]} | ${esc(a.reason)} |`);
    out.push('');
  }
  return out.join('\n');
}

function renderResolvedDoc(name, current) {
  return [
    `# Security: ${name}`, '',
    '> Generated by `scripts/analyze.js` on every merge to `main`.', '',
    `**Status: RESOLVED.** ${current ? `${name}@${current.version} is ${BADGE[current.verdict]}: ${current.reason}` : `${name} has no known vulnerabilities in the installed version, or it was removed.`}`, '',
  ].join('\n');
}

function renderIndex(packages) {
  const out = ['# Security: dependency vulnerabilities', ''];
  out.push('Generated by `scripts/analyze.js` on every merge to `main`. One page per dependency whose vulnerabilities reach our code.', '');
  out.push('| Package | Installed | Verdict | Severity | Fix | Details |', '|---|---|---|---|---|---|');
  for (const p of packages) {
    const link = p.verdict === 'AFFECTED' || p.verdict === 'POTENTIALLY_AFFECTED' ? `[${p.name}.md](${p.name}.md)` : '—';
    out.push(`| ${p.name} | ${p.version} | ${BADGE[p.verdict]} | ${p.severity} | ${p.action.command ? `\`${p.action.command}\`` : esc(p.action.text)} | ${link} |`);
  }
  out.push('');
  return out.join('\n');
}

function writeIfChanged(file, content) {
  const old = fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : null;
  if (old === content) return false;
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, content);
  return true;
}

function writeDocs(packages, docsDir, root = null) {
  // Relative links from docs/security/x.md to the source line; they work when browsing the repo on GitHub.
  const inside = root && !path.relative(root, docsDir).startsWith('..');
  const link = inside ? (file, line) => `${path.relative(docsDir, path.join(root, file)).split(path.sep).join('/')}#L${line}` : null;
  const changed = [];
  const documented = new Set();
  for (const p of packages) {
    if (p.verdict !== 'AFFECTED' && p.verdict !== 'POTENTIALLY_AFFECTED') continue;
    documented.add(`${p.name}.md`);
    const file = path.join(docsDir, `${p.name}.md`);
    if (writeIfChanged(file, renderPackageDoc(p, link))) changed.push(file);
  }
  // Pages for packages that are no longer affected are kept, marked RESOLVED.
  if (fs.existsSync(docsDir)) {
    for (const f of fs.readdirSync(docsDir)) {
      if (!f.endsWith('.md') || f === 'README.md' || documented.has(f)) continue;
      const name = f.slice(0, -3);
      const file = path.join(docsDir, f);
      if (writeIfChanged(file, renderResolvedDoc(name, packages.find((p) => p.name === name)))) changed.push(file);
    }
  }
  const index = path.join(docsDir, 'README.md');
  if (writeIfChanged(index, renderIndex(packages))) changed.push(index);
  return changed;
}

module.exports = { renderReport, renderPackageDoc, writeDocs, writeIfChanged };
