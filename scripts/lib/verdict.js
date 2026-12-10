// Turns advisories + reachability evidence into a verdict, a reason, and a fix.
const { compare, major, fixedVersionFor } = require('./semver');

const SEVERITY_RANK = { CRITICAL: 4, HIGH: 3, MODERATE: 2, MEDIUM: 2, LOW: 1, UNKNOWN: 0 };
const VERDICT_RANK = { AFFECTED: 3, POTENTIALLY_AFFECTED: 2, NOT_REACHABLE: 1, NOT_AFFECTED: 0 };

const uniq = (xs) => [...new Set(xs)];
const highest = (sevs) => sevs.reduce((a, b) => (SEVERITY_RANK[b] > SEVERITY_RANK[a] ? b : a), 'UNKNOWN');

function lookupSymbols(symbolMap, vuln) {
  for (const id of [vuln.id, ...vuln.aliases]) if (symbolMap[id]) return symbolMap[id];
  return null;
}

function judgeAdvisory(vuln, pkg, imports, usages, reach, symbolMap) {
  const map = lookupSymbols(symbolMap, vuln);
  const base = {
    id: vuln.id,
    cve: vuln.aliases.find((a) => a.startsWith('CVE-')) || null,
    severity: vuln.severity,
    summary: vuln.summary,
    url: vuln.url,
    fixed: fixedVersionFor(vuln, pkg.name, pkg.version),
    symbols: map ? map.symbols : null,
    impact: (map && map.impact) || vuln.details || vuln.summary,
    hardening: (map && map.hardening) || null,
    evidence: [],
  };

  if (!imports.length) {
    if (reach.unknown.length) {
      return { ...base, verdict: 'POTENTIALLY_AFFECTED', reason: 'Not imported by name, but the code has dynamic require()/import() calls that could load it. Review the listed dynamic loads.', evidence: reach.unknown };
    }
    if (reach.parseErrors && reach.parseErrors.length) {
      return { ...base, verdict: 'POTENTIALLY_AFFECTED', reason: `Not imported in the files that could be analysed, but ${reach.parseErrors.length} source file(s) could not be parsed, so it may be used there.`, evidence: reach.parseErrors.map((e) => ({ file: e.file, line: 1, code: e.error })) };
    }
    return { ...base, verdict: 'NOT_AFFECTED', reason: 'Package is never imported by the scanned source code.' };
  }
  if (!map) {
    return { ...base, verdict: 'POTENTIALLY_AFFECTED', reason: 'Package is imported, but this advisory has no function-level mapping in security/vuln-symbols.json. Review manually and add a mapping.', evidence: imports };
  }
  const anyUse = map.symbols.includes('*');
  const hits = anyUse ? (usages.length ? usages : imports) : usages.filter((u) => map.symbols.includes(u.symbol));
  if (hits.length) {
    return { ...base, verdict: 'AFFECTED', reason: `Code calls ${uniq(hits.map((h) => fmtSymbol(pkg.name, h.symbol))).join(', ')}, which contains the vulnerable code.`, evidence: hits };
  }
  return { ...base, verdict: 'NOT_REACHABLE', reason: `Package is imported, but the vulnerable function(s) ${map.symbols.map((s) => fmtSymbol(pkg.name, s)).join(', ')} are never called.` };
}

function fmtSymbol(pkg, symbol) {
  if (symbol === '<call>') return `${pkg}()`;
  if (symbol === '*') return `any use of ${pkg}`;
  return `${pkg}.${symbol}()`;
}

function decide({ packages, advisories, reach, symbolMap }) {
  const results = [];
  for (const pkg of packages) {
    const vulns = advisories[`${pkg.name}@${pkg.version}`] || [];
    if (!vulns.length) continue;
    const imports = reach.imports.filter((i) => i.pkg === pkg.name);
    const usages = reach.usages.filter((u) => u.pkg === pkg.name);
    const advs = vulns.map((v) => judgeAdvisory(v, pkg, imports, usages, reach, symbolMap))
      .sort((a, b) => VERDICT_RANK[b.verdict] - VERDICT_RANK[a.verdict] || SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.id.localeCompare(b.id));

    let verdict = 'NOT_AFFECTED';
    if (advs.some((a) => a.verdict === 'AFFECTED')) verdict = 'AFFECTED';
    else if (advs.some((a) => a.verdict === 'POTENTIALLY_AFFECTED')) verdict = 'POTENTIALLY_AFFECTED';

    const relevant = advs.filter((a) => a.verdict === verdict);
    const fixes = advs.map((a) => a.fixed).filter(Boolean).sort(compare);
    const target = fixes.length ? fixes[fixes.length - 1] : null;
    const unfixed = advs.filter((a) => !a.fixed).map((a) => a.id);

    let reason;
    if (verdict === 'AFFECTED') {
      const evidence = uniq(relevant.flatMap((a) => a.evidence.map((e) => `${e.file}:${e.line}`)));
      const symbols = uniq(relevant.flatMap((a) => a.evidence.map((e) => fmtSymbol(pkg.name, e.symbol))));
      reason = `Code calls ${symbols.join(', ')} at ${evidence.join(', ')}; ${relevant.length} of ${advs.length} advisories reach this code.`;
    } else if (verdict === 'POTENTIALLY_AFFECTED') {
      reason = relevant[0].reason;
    } else if (!imports.length) {
      reason = 'Installed (listed in package.json) but never imported by the source code, so the vulnerable code never runs.';
    } else {
      reason = 'Imported, but none of the vulnerable functions are called.';
    }

    let action;
    if (verdict === 'NOT_AFFECTED' && !imports.length) {
      action = { priority: 'low', command: `npm uninstall ${pkg.name}`, text: `Remove the unused dependency (or upgrade to ${target || 'a fixed version'} if something outside src/ needs it).` };
    } else if (target) {
      action = { priority: verdict === 'NOT_AFFECTED' ? 'low' : 'high', command: `npm install ${pkg.name}@${target}`, text: `Upgrade ${pkg.name} ${pkg.version} -> ${target}.` };
    } else {
      action = { priority: 'high', command: null, text: 'No fixed version published. Replace the package or remove the vulnerable call.' };
    }

    results.push({
      name: pkg.name,
      version: pkg.version,
      verdict,
      reason,
      severity: highest((verdict === 'NOT_AFFECTED' ? advs : relevant).map((a) => a.severity)),
      fixVersion: target,
      breaking: target ? major(target) > major(pkg.version) : false,
      unfixed,
      action,
      imports,
      advisories: advs,
    });
  }
  return results.sort((a, b) => VERDICT_RANK[b.verdict] - VERDICT_RANK[a.verdict] || SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.name.localeCompare(b.name));
}

module.exports = { decide, SEVERITY_RANK, fmtSymbol };
