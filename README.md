# Vulnerability reachability scanner

Dependency scanners list every vulnerable package. This project answers the question teams actually have: **does the vulnerability affect our code, and what do we do about it?**

On every merge to `main`, a GitHub Actions pipeline:

1. Collects vulnerabilities from **OSV.dev** and **npm audit**.
2. Parses the source code (a real JavaScript parser, not text search) to see whether each vulnerable package is imported and whether the **vulnerable function** is called.
3. Marks each one **AFFECTED** or **NOT AFFECTED**, with file:line evidence.
4. Explains why a change is needed, what may happen if it stays, and the exact fix.
5. Updates the technical documentation in `docs/security/` through a pull request. Release notes stay non-technical, and a CI check enforces that.

## The seeded sample app

| Package | Used by | Vulnerable function | Expected verdict |
|---|---|---|---|
| lodash 4.17.15 | `src/email.js` renders templates from the request body | `_.template()` | 🔴 AFFECTED |
| minimist 1.2.5 | `src/cli.js` parses command line arguments | `minimist()` | 🔴 AFFECTED |
| jsonwebtoken 8.5.1 | `src/auth.js` signs and verifies tokens | `jwt.verify()`, `jwt.sign()` | 🔴 AFFECTED |
| moment 2.29.1 | nothing (listed in package.json only) | — | 🟢 NOT AFFECTED |
| marked 4.0.9 | nothing (listed in package.json only) | — | 🟢 NOT AFFECTED |

## Run it locally

```powershell
npm install
npm run scan            # live: npm audit + OSV.dev + code analysis
npm run scan:offline    # same, from the saved OSV snapshot
npm test                # 15 tests, including the 3-vs-2 success criterion
```

Output: `report/report.md` (full report), `report/report.json` (machine-readable), and `docs/security/*.md` (technical docs).

## How a verdict is decided

| Check | Result |
|---|---|
| Package never imported in `src/` | 🟢 NOT AFFECTED: "installed but never imported" |
| Imported, and a function listed for the advisory in `security/vuln-symbols.json` is called | 🔴 AFFECTED, with file:line |
| Imported, but none of the vulnerable functions is called | 🟢 NOT AFFECTED (advisory shown as NOT REACHABLE) |
| Imported, but the advisory has no function mapping yet | 🟠 POTENTIALLY AFFECTED: review and add a mapping |
| Code uses a dynamic `require(variable)` | 🟠 POTENTIALLY AFFECTED: never reported as safe |

OSV.dev rarely names the vulnerable functions for npm packages, so `security/vuln-symbols.json` is a small curated map from advisory ID to function names, impact text and hardening advice. When a new advisory appears it shows up as POTENTIALLY AFFECTED until someone adds it to the map.

## Demo on GitHub

The full step-by-step demo script, with every command, is in [DEMO.md](DEMO.md). Short version:

1. Create an empty GitHub repository, then push this folder to it:

   ```powershell
   git init -b main
   git add .
   git commit -m "Seed sample app and vulnerability pipeline"
   git remote add origin https://github.com/<you>/<repo>.git
   git push -u origin main
   ```

2. In the repository go to **Settings → Actions → General → Workflow permissions**. Select **Read and write permissions** and tick **Allow GitHub Actions to create and approve pull requests**. Without these, the docs pull request step fails.
3. Make a small change on a branch, open a pull request, and **merge** it.
4. Open **Actions → Dependency vulnerability check** to watch the run.
5. Open the run's **Summary**: the report table shows 3 🔴 AFFECTED and 2 🟢 NOT AFFECTED, with the reason and fix for each.
6. Open the pull request **"docs(security): update dependency vulnerability documentation"**. It contains `docs/security/lodash.md`, `minimist.md`, `jsonwebtoken.md` and the `README.md` index.
7. Show `CHANGELOG.md`: one plain line, with no technical security details.

## Success criteria and where they are proven

| Criterion | Proof |
|---|---|
| 3 real issues marked AFFECTED | Run summary table and the `test/analyze.test.js` first test |
| 2 unused packages marked NOT AFFECTED | Same |
| Pipeline runs on every merge | `on: push: branches: [main]` in the workflow, and the Actions history shows one run per merge |
| Docs updated for each real issue | Bot pull request with one page per affected package, checked by the docs test |
| No technical details in release notes | The `check-release-notes` step fails the build if CVE IDs, file paths or attack names appear in `CHANGELOG.md` |

## Fixing the 3 real issues

Do this on a separate branch **after** the demo, because the demo needs the vulnerabilities present.

**1. minimist (CRITICAL, prototype pollution)**

```powershell
npm install minimist@1.2.6
```

There is no code change, because the API is unchanged.

**2. lodash (HIGH, code injection through `_.template`)**

```powershell
npm install lodash@4.18.1
```

Also stop compiling user-supplied templates in `src/email.js`. Keep templates in the code and pass user input only as data:

```js
const TEMPLATES = { welcome: _.template('Hello <%- name %>!') };
function renderEmail(templateName, data) {
  const compiled = TEMPLATES[templateName];
  if (!compiled) throw new Error('unknown template');
  return compiled(data);
}
```

**3. jsonwebtoken (HIGH, signature bypass, major upgrade)**

```powershell
npm install jsonwebtoken@9.0.0
```

Pin the algorithm in `src/auth.js`:

```js
return jwt.verify(token, SECRET, { algorithms: ['HS256'] });
```

**Unused packages (moment, marked):** they don't affect the code. Remove them to clean up:

```powershell
npm uninstall moment marked
```

**Verify the fixes:** run `npm run scan`. All five should now be gone from the report, or shown as resolved. On the next merge, the pipeline marks each doc page **RESOLVED**.

Note: after these fixes, the tests that assert "3 affected / 2 not" will fail on purpose, because they describe the seeded demo state. Keep the demo on `main` and do the fixes on a separate branch, or update the tests together with the fix.

## Scan your other projects

The scanner works on any Node.js project, in JavaScript or TypeScript. It needs Node.js 18 or later.

### Option A: scan a project on your machine (quickest)

```powershell
cd C:\path\to\other-project
npm install
node C:\Users\Techgrit\Desktop\vuln-reachability-scanner\scripts\analyze.js --root . --run-audit
```

Results are written **inside that project**:

- `report/report.md` is the full report.
- `docs/security/*.md` holds one page per affected package.
- `audit.json` is the raw npm audit output.

Add `report/` and `audit.json` to that project's `.gitignore`. Add `--no-docs` if you only want the report.

Useful options:

| Option | Use it when |
|---|---|
| `--src lib,server` | The code is not in `src/`. Without this option the scanner uses `src/` if it exists, otherwise the whole project, skipping `node_modules`, `dist`, `build` and `coverage`. |
| `--fail-on high` | You want a non-zero exit code when a high or critical issue affects the code, for example to block CI. |
| `--offline` | There is no internet access. It uses the saved OSV snapshot, which only knows the versions already saved in it. |
| `--symbols path.json` | You want a different file for the project's own function mappings (default: `security/vuln-symbols.json`). |

### Option B: run it on every merge in another GitHub repository

Push this scanner to its own GitHub repository first. Then add this workflow to the other project as `.github/workflows/vuln-check.yml`:

```yaml
name: Dependency vulnerability check
on:
  push:
    branches: [main]
  workflow_dispatch:
permissions:
  contents: write
  pull-requests: write
jobs:
  scan:
    runs-on: ubuntu-latest
    if: github.actor != 'github-actions[bot]'
    steps:
      - uses: actions/checkout@v4                 # the project being scanned
      - uses: actions/checkout@v4                 # the scanner
        with:
          repository: <your-user>/vuln-reachability-scanner
          path: .scanner
          # token: ${{ secrets.SCANNER_TOKEN }}   # only if the scanner repo is private
      - uses: actions/setup-node@v4
        with: { node-version: 22 }
      - run: npm ci
      - run: npm install --prefix .scanner --no-save acorn@8.14.0 acorn-walk@8.3.4 sucrase@3.35.0
      - run: node .scanner/scripts/analyze.js --root . --run-audit
      - run: cat report/report.md >> "$GITHUB_STEP_SUMMARY"
      - uses: actions/upload-artifact@v4
        with: { name: vulnerability-report, path: report/ }
      - uses: peter-evans/create-pull-request@v6
        with:
          branch: bot/security-docs
          add-paths: docs/security/**
          commit-message: "docs(security): update dependency vulnerability documentation"
          title: "docs(security): update dependency vulnerability documentation"
```

Also turn on the two workflow permissions described in [Demo on GitHub](#demo-on-github) for that repository.

### What you will see in another project

- Packages that are used and have a function mapping get a clear 🔴 **AFFECTED** or 🟢 **NOT AFFECTED**.
- Packages the built-in map does not cover (for example axios, express) show as 🟠 **POTENTIALLY AFFECTED** when they are imported. To get a precise verdict, add `security/vuln-symbols.json` to **that project** with the same format as this one. It is merged with the built-in map, and the project's entries win:

  ```json
  { "advisories": {
      "GHSA-cph5-m8f7-6c5x": { "package": "axios", "symbols": ["get", "post", "request", "<call>"],
        "impact": "ReDoS in header trimming: a malicious server response can block the event loop." } } }
  ```

  Take the advisory IDs from the report. Take the function names from the advisory text on osv.dev.
- If some files cannot be parsed (`.jsx`, `.tsx`, `.vue`, `.svelte`), they are listed in the report. No package is called safe in that case: packages not found elsewhere become 🟠 POTENTIALLY AFFECTED.

## Project layout

```
src/                         sample app (the code being analysed)
scripts/analyze.js           pipeline entry point
scripts/lib/osv.js           OSV.dev + npm audit data
scripts/lib/reachability.js  import and call analysis (acorn AST)
scripts/lib/verdict.js       AFFECTED / NOT AFFECTED decision and fix
scripts/lib/render.js        report and documentation writer
scripts/check-release-notes.js
security/vuln-symbols.json   advisory -> vulnerable functions, impact, hardening
security/osv-snapshot.json   OSV data for offline runs and tests (npm run snapshot)
docs/security/               generated technical documentation
.github/workflows/vuln-check.yml
test/                        success-criteria and parser tests
```

## Limitations

- Node.js projects only (npm). .NET, Python and others are not supported. JavaScript and TypeScript are parsed. JSX/TSX, Vue and Svelte files are not parsed, and they lower confidence as described above.
- Only direct dependencies get a function-level verdict. Transitive findings from npm audit are listed in the report for review.
- Values passed around (for example `const f = _; f.template()`) and variable shadowing are not tracked. These are rare in practice, and the gap is visible in the evidence column.
- Whether user input actually reaches the vulnerable call is not proven. The verdict means "the vulnerable code is called", which is the right level for deciding what to fix first.
