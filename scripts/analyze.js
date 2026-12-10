#!/usr/bin/env node
// Dependency vulnerability reachability analyzer.
//
//   node scripts/analyze.js [--audit audit.json | --run-audit] [--src src] [--out report]
//                           [--docs docs/security] [--offline] [--update-snapshot]
//                           [--fail-on none|low|moderate|high|critical]
//
// 1. Reads direct dependencies + installed versions (package.json / package-lock.json)
// 2. Gets advisories from OSV.dev (falls back to security/osv-snapshot.json) and cross-checks npm audit
// 3. Parses the source code to find imports and calls of vulnerable functions
// 4. Marks each vulnerability AFFECTED / NOT AFFECTED / POTENTIALLY AFFECTED with evidence
// 5. Writes report/report.md + report/report.json and updates docs/security/*.md
const fs = require('fs');
const path = require('path');
const { execSync, spawnSync } = require('child_process');
const { loadAdvisories, readNpmAudit, fetchFromOsv } = require('./lib/osv');
const { analyzeDirectory } = require('./lib/reachability');
const { decide, SEVERITY_RANK } = require('./lib/verdict');
const { compare, major, fixedVersionFor } = require('./lib/semver');
const { renderReport, writeDocs, writeIfChanged } = require('./lib/render');

function parseArgs(argv) {
  const opts = { out: 'report', docs: 'docs/security', failOn: 'none' };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => argv[++i];
    if (a === '--audit') opts.audit = next();
    else if (a === '--src') opts.src = next();
    else if (a === '--out') opts.out = next();
    else if (a === '--docs') opts.docs = next();
    else if (a === '--snapshot') opts.snapshot = next();
    else if (a === '--symbols') opts.symbols = next();
    else if (a === '--root') opts.root = next();
    else if (a === '--fail-on') opts.failOn = next().toLowerCase();
    else if (a === '--offline') opts.offline = true;
    else if (a === '--update-snapshot') opts.updateSnapshot = true;
    else if (a === '--run-audit') opts.runAudit = true;
    else if (a === '--no-docs') opts.docs = null;
    else throw new Error(`Unknown argument: ${a}`);
  }
  return opts;
}

function directDependencies(root) {
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  const lockPath = path.join(root, 'package-lock.json');
  const lock = fs.existsSync(lockPath) ? JSON.parse(fs.readFileSync(lockPath, 'utf8')) : { packages: {} };
  return Object.entries(pkg.dependencies || {}).map(([name, spec]) => {
    const fromLock = lock.packages && lock.packages[`node_modules/${name}`];
    let version = fromLock && fromLock.version;
    if (!version) {
      const installed = path.join(root, 'node_modules', name, 'package.json');
      version = fs.existsSync(installed) ? JSON.parse(fs.readFileSync(installed, 'utf8')).version : spec.replace(/^[\^~>=<\s]+/, '');
    }
    return { name, version };
  }).sort((a, b) => a.name.localeCompare(b.name));
}

// The commit whose files the report talks about. On a pull request GITHUB_SHA is a
// temporary merge commit, so the workflow passes the PR head commit as REPORT_SHA.
function reportSha() {
  return process.env.REPORT_SHA || process.env.GITHUB_SHA || null;
}

// Links each affected line to GitHub when running in Actions; plain text locally.
function githubLink() {
  const { GITHUB_SERVER_URL: server, GITHUB_REPOSITORY: repo } = process.env;
  const sha = reportSha();
  if (!server || !repo || !sha) return null;
  return (file, line) => `${server}/${repo}/blob/${sha}/${file.split('/').map(encodeURIComponent).join('/')}#L${line}`;
}

function commitId(root) {
  if (reportSha()) return reportSha().slice(0, 7);
  try { return execSync('git rev-parse --short HEAD', { cwd: root, stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim(); } catch (_) { return 'local'; }
}

// The first version that fixes today's advisories may have advisories of its own.
// Ask OSV about each proposed target and move up until it is clean.
async function resolveCleanTargets(results, advisories, { offline, log }) {
  for (const p of results) {
    let target = p.fixVersion;
    const skipped = [];
    for (let i = 0; target && i < 5; i++) {
      const key = `${p.name}@${target}`;
      if (!(key in advisories)) {
        if (offline) break;
        try {
          Object.assign(advisories, await fetchFromOsv([{ name: p.name, version: target }]));
        } catch (err) {
          log(`! could not check ${key} on OSV: ${err.message}`);
          break;
        }
      }
      const vulns = advisories[key] || [];
      if (!vulns.length) break;
      const next = vulns.map((v) => fixedVersionFor(v, p.name, target)).filter(Boolean).sort(compare).pop();
      if (!next || compare(next, target) <= 0) {
        p.targetWarning = `${target} still has ${vulns.map((v) => v.id).join(', ')} with no published fix.`;
        break;
      }
      skipped.push({ version: target, advisories: vulns.map((v) => v.id) });
      target = next;
    }
    if (target === p.fixVersion) continue;
    p.skippedTargets = skipped;
    p.fixVersion = target;
    p.breaking = major(target) > major(p.version);
    if (p.action.command && p.action.command.startsWith('npm install')) {
      p.action.command = `npm install ${p.name}@${target}`;
      p.action.text = `Upgrade ${p.name} ${p.version} -> ${target}.`;
    } else if (p.action.command && p.action.command.startsWith('npm uninstall')) {
      p.action.text = `Remove the unused dependency (or upgrade to ${target} if something outside the scanned code needs it).`;
    }
  }
}

async function run(options = {}) {
  const root = path.resolve(options.root || process.cwd());
  const abs = (p) => (p ? path.resolve(root, p) : null);
  const log = options.quiet ? () => {} : (m) => console.error(m);
  const opts = { ...options };

  // Config files: the scanned project's own copy if it has one, otherwise the scanner's.
  const SCANNER = path.resolve(__dirname, '..');
  const pick = (rel) => (fs.existsSync(abs(rel)) ? abs(rel) : path.join(SCANNER, rel));
  const snapshotRead = opts.snapshot ? abs(opts.snapshot) : pick('security/osv-snapshot.json');
  const snapshotWrite = abs(opts.snapshot || 'security/osv-snapshot.json');

  // Source folders: --src a,b,c ; default src/ if it exists, else the whole project.
  let srcDirs = opts.src ? String(opts.src).split(',').map((s) => s.trim()).filter(Boolean) : null;
  if (!srcDirs) srcDirs = fs.existsSync(abs('src')) ? ['src'] : ['.'];
  for (const d of srcDirs) if (!fs.existsSync(abs(d))) throw new Error(`Source folder not found: ${abs(d)}`);
  opts.src = srcDirs.join(', ');

  if (!fs.existsSync(path.join(root, 'package.json'))) throw new Error(`No package.json in ${root}. Point --root at a Node.js project.`);
  if (!fs.existsSync(path.join(root, 'package-lock.json')) && !fs.existsSync(path.join(root, 'node_modules'))) {
    log('! no package-lock.json or node_modules: versions are read from package.json ranges and may be inaccurate. Run npm install first.');
  }

  const packages = directDependencies(root);
  if (opts.runAudit) {
    // npm audit exits non-zero when it finds vulnerabilities; we only want its JSON.
    const r = spawnSync('npm', ['audit', '--json'], { cwd: root, shell: true, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
    opts.audit = opts.audit || 'audit.json';
    fs.writeFileSync(abs(opts.audit), r.stdout || '{}');
  }
  const audit = readNpmAudit(abs(opts.audit));
  const extraIds = {};
  if (audit) for (const f of audit.findings) if (f.isDirect) extraIds[f.name] = f.ghsa;

  const { source, data: advisories } = await loadAdvisories({ packages, snapshotPath: snapshotRead, offline: opts.offline && !opts.updateSnapshot, extraIds, log });

  // Built-in advisory -> function map, plus the project's own additions (project wins).
  const symbolFiles = [path.join(SCANNER, 'security/vuln-symbols.json'), abs(opts.symbols || 'security/vuln-symbols.json')];
  const symbolMap = {};
  for (const f of [...new Set(symbolFiles)]) {
    if (fs.existsSync(f)) Object.assign(symbolMap, JSON.parse(fs.readFileSync(f, 'utf8')).advisories);
  }

  const reach = { files: [], imports: [], usages: [], unknown: [], parseErrors: [] };
  for (const d of srcDirs) {
    const r = analyzeDirectory(abs(d), root);
    for (const k of Object.keys(reach)) reach[k].push(...r[k]);
  }
  for (const e of reach.parseErrors) log(`! could not analyse ${e.file}: ${e.error}`);
  log(`scanned ${reach.files.length} source files in ${opts.src}`);

  const results = decide({ packages, advisories, reach, symbolMap });
  await resolveCleanTargets(results, advisories, { offline: source.includes('snapshot'), log });

  if (opts.updateSnapshot) {
    const sorted = Object.fromEntries(Object.keys(advisories).sort().map((k) => [k, advisories[k]]));
    writeIfChanged(snapshotWrite, JSON.stringify({ note: 'OSV.dev data for offline runs and tests (installed versions and proposed upgrade targets). Refresh with: npm run snapshot', packages: sorted }, null, 2) + '\n');
    log(`snapshot written: ${opts.snapshot}`);
  }

  // npm audit cross-check: anything audit found that OSV did not, and transitive findings.
  const auditMismatch = [];
  const transitive = [];
  if (audit) {
    for (const f of audit.findings) {
      if (f.isDirect) {
        const known = new Set((advisories[`${f.name}@${(packages.find((p) => p.name === f.name) || {}).version}`] || []).flatMap((v) => [v.id, ...v.aliases]));
        const missing = f.ghsa.filter((id) => !known.has(id));
        if (missing.length) auditMismatch.push(`npm audit reports ${missing.join(', ')} for ${f.name}, not returned by OSV.`);
      } else {
        const parents = audit.findings.filter((p) => p.via.includes(f.name)).map((p) => p.name);
        transitive.push({ name: f.name, severity: f.severity, parents, ghsa: f.ghsa });
      }
    }
  }

  const result = {
    meta: { commit: commitId(root), source, src: opts.src, files: reach.files, unknown: reach.unknown, parseErrors: reach.parseErrors, auditMismatch, npmAuditTotals: audit ? audit.total : null },
    packages: results,
    transitive,
  };

  if (opts.out) {
    const outDir = abs(opts.out);
    fs.mkdirSync(outDir, { recursive: true });
    fs.writeFileSync(path.join(outDir, 'report.json'), JSON.stringify(result, null, 2) + '\n');
    fs.writeFileSync(path.join(outDir, 'report.md'), renderReport(result, { link: githubLink() }));
    log(`report written: ${path.join(opts.out, 'report.md')}`);
  }
  if (opts.docs) {
    const changed = writeDocs(results, abs(opts.docs), root);
    log(changed.length ? `docs updated: ${changed.map((f) => path.relative(root, f)).join(', ')}` : 'docs unchanged');
    result.docsChanged = changed;
  }
  return result;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const result = await run(opts);
  for (const p of result.packages) {
    console.log(`${p.verdict.padEnd(21)} ${`${p.name}@${p.version}`.padEnd(22)} ${p.severity.padEnd(9)} ${p.reason}`);
  }
  if (opts.failOn !== 'none') {
    const min = SEVERITY_RANK[opts.failOn.toUpperCase()];
    const blocking = result.packages.filter((p) => p.verdict === 'AFFECTED' && SEVERITY_RANK[p.severity] >= min);
    if (blocking.length) {
      console.error(`\nFailing: ${blocking.length} package(s) affect the code at severity >= ${opts.failOn}.`);
      process.exitCode = 1;
    }
  }
}

if (require.main === module) {
  main().catch((err) => { console.error(err.stack || err.message); process.exitCode = 2; });
}

module.exports = { run };
