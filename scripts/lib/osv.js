// Vulnerability data: OSV.dev (primary) and npm audit (cross-check).
const fs = require('fs');

const OSV = 'https://api.osv.dev/v1';

async function postJson(url, body) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(20000),
  });
  if (!res.ok) throw new Error(`OSV ${url} -> HTTP ${res.status}`);
  return res.json();
}

async function getJson(url) {
  const res = await fetch(url, { signal: AbortSignal.timeout(20000) });
  if (!res.ok) throw new Error(`OSV ${url} -> HTTP ${res.status}`);
  return res.json();
}

// First prose paragraph of an advisory, skipping markdown headings like "### Impact".
function firstParagraph(text) {
  const paras = String(text || '').split(/\r?\n\s*\r?\n/)
    .map((p) => p.split(/\r?\n/).filter((l) => !/^\s*#/.test(l)).join(' ').trim())
    .filter(Boolean);
  return (paras[0] || '').slice(0, 600);
}

// Keep only the fields the report needs so the snapshot stays small and readable.
function trim(vuln, pkg) {
  return {
    id: vuln.id,
    aliases: vuln.aliases || [],
    summary: (vuln.summary || '').trim().replace(/\.$/, ''),
    details: firstParagraph(vuln.details),
    severity: ((vuln.database_specific && vuln.database_specific.severity) || 'UNKNOWN').toUpperCase(),
    cwe: (vuln.database_specific && vuln.database_specific.cwe_ids) || [],
    url: `https://osv.dev/vulnerability/${vuln.id}`,
    affected: (vuln.affected || [])
      .filter((a) => a.package && a.package.name === pkg && a.package.ecosystem === 'npm')
      .map((a) => ({ package: a.package, ranges: a.ranges || [] })),
  };
}

// packages: [{ name, version }] -> { "name@version": [vuln, ...] }
async function fetchFromOsv(packages, extraIds = {}) {
  const batch = await postJson(`${OSV}/querybatch`, {
    queries: packages.map((p) => ({ package: { name: p.name, ecosystem: 'npm' }, version: p.version })),
  });
  const out = {};
  for (let i = 0; i < packages.length; i++) {
    const p = packages[i];
    const ids = new Set(((batch.results[i] || {}).vulns || []).map((v) => v.id));
    for (const id of extraIds[p.name] || []) ids.add(id);
    const vulns = [];
    for (const id of [...ids].sort()) vulns.push(trim(await getJson(`${OSV}/vulns/${id}`), p.name));
    out[`${p.name}@${p.version}`] = vulns;
  }
  return out;
}

async function loadAdvisories({ packages, snapshotPath, offline, extraIds, log = () => {} }) {
  if (!offline) {
    try {
      const data = await fetchFromOsv(packages, extraIds);
      return { source: 'osv.dev (live)', data };
    } catch (err) {
      log(`! OSV.dev unreachable (${err.message}); falling back to snapshot`);
    }
  }
  if (!fs.existsSync(snapshotPath)) throw new Error(`No OSV snapshot at ${snapshotPath}. Run once online with --update-snapshot.`);
  const snap = JSON.parse(fs.readFileSync(snapshotPath, 'utf8'));
  // Keep every snapshot entry: upgrade targets are looked up here too.
  const data = { ...snap.packages };
  for (const p of packages) data[`${p.name}@${p.version}`] = data[`${p.name}@${p.version}`] || [];
  return { source: 'osv snapshot (offline)', data };
}

// Reads `npm audit --json` (v7+ format). Returns direct and transitive findings with GHSA ids.
function readNpmAudit(auditPath) {
  if (!auditPath || !fs.existsSync(auditPath)) return null;
  const raw = fs.readFileSync(auditPath, 'utf8').replace(/^﻿/, '');
  const audit = JSON.parse(raw);
  const findings = [];
  for (const [name, v] of Object.entries(audit.vulnerabilities || {})) {
    const ghsa = [];
    const via = [];
    for (const item of v.via || []) {
      if (typeof item === 'string') via.push(item);
      else if (item.url) {
        const m = item.url.match(/GHSA-[a-z0-9-]+/i);
        if (m) ghsa.push(m[0]);
      }
    }
    findings.push({ name, isDirect: !!v.isDirect, severity: (v.severity || '').toUpperCase(), ghsa, via, range: v.range });
  }
  return { findings, total: (audit.metadata && audit.metadata.vulnerabilities) || null };
}

module.exports = { loadAdvisories, readNpmAudit, fetchFromOsv };
