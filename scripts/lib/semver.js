// Minimal semver helpers: enough to compare npm versions and read OSV ranges.

function parse(v) {
  const [core, pre = ''] = String(v).replace(/^v/, '').split('-', 2);
  const nums = core.split('.').map((n) => parseInt(n, 10) || 0);
  while (nums.length < 3) nums.push(0);
  return { nums, pre };
}

function compare(a, b) {
  const x = parse(a);
  const y = parse(b);
  for (let i = 0; i < 3; i++) {
    if (x.nums[i] !== y.nums[i]) return x.nums[i] < y.nums[i] ? -1 : 1;
  }
  if (x.pre === y.pre) return 0;
  if (!x.pre) return 1; // 1.0.0 > 1.0.0-beta
  if (!y.pre) return -1;
  return x.pre < y.pre ? -1 : 1;
}

function major(v) {
  return parse(v).nums[0];
}

// Returns the first fixed version for the OSV range that contains `version`,
// or null if OSV lists no fix for it.
function fixedVersionFor(vuln, pkg, version) {
  for (const affected of vuln.affected || []) {
    if (!affected.package || affected.package.name !== pkg) continue;
    for (const range of affected.ranges || []) {
      if (range.type !== 'SEMVER' && range.type !== 'ECOSYSTEM') continue;
      let introduced = null;
      for (const event of range.events || []) {
        if (event.introduced !== undefined) introduced = event.introduced;
        if (event.fixed !== undefined && introduced !== null) {
          const intro = introduced === '0' ? '0.0.0' : introduced;
          if (compare(version, intro) >= 0 && compare(version, event.fixed) < 0) return event.fixed;
          introduced = null;
        }
      }
    }
  }
  return null;
}

module.exports = { compare, major, fixedVersionFor };
