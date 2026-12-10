# Demo: push to GitHub and show the pipeline catching problems while merging

**The story:**
- The repository already contains the vulnerable app.
- **Merge #1** adds the pipeline. It finds the **3 real issues**, marks the **2 unused** packages as safe, and writes the documentation.
- **Merge #2** adds a feature that starts using a vulnerable package. The pipeline flags it **on the pull request, before the merge**.

Run every command in PowerShell from the project folder:

```powershell
cd $HOME\Desktop\vuln-reachability-scanner
```

---

## Step 1: Create an empty repository on GitHub

1. Go to https://github.com/new.
2. Name it `vuln-reachability-scanner`. Public or private both work.
3. Do **not** tick "Add a README", ".gitignore" or "license". The repository must be empty.
4. Click **Create repository** and copy its URL, for example `https://github.com/<you>/vuln-reachability-scanner.git`.

## Step 2: Allow the pipeline to comment and open pull requests

In the new repository go to **Settings → Actions → General → Workflow permissions**:

- Select **Read and write permissions**.
- Tick **Allow GitHub Actions to create and approve pull requests**.
- Click **Save**.

Without this, the PR comment and the documentation PR fail.

## Step 3: Push the app *without* the pipeline (the "before" state)

`docs/security` holds generated files. Delete them so the pipeline can create them live during the demo. Then commit everything except the workflow:

```powershell
Remove-Item -Recurse -Force docs\security
git init -b main
git add .
git reset -- .github
git commit -m "Sample app with outdated dependencies"
git remote add origin https://github.com/<you>/vuln-reachability-scanner.git
git push -u origin main
```

The first push may open a browser window to sign in to GitHub. That is normal.

**What to show:** the repository has the code and `package.json` with the 5 old packages, and there is no pipeline yet.

## Step 4: Merge #1, add the pipeline through a pull request

```powershell
git switch -c add-vulnerability-pipeline
git add .github
git commit -m "Add dependency vulnerability pipeline"
git push -u origin add-vulnerability-pipeline
```

On GitHub:

1. Click **Compare & pull request**, then **Create pull request**.
2. At the bottom of the PR, the check **"Dependency vulnerability check / scan"** starts running. Click **Details** to show it live: install, tests, npm audit, analysis.
3. After about a minute a **bot comment** appears on the PR with the report:
   - 🔴 **AFFECTED**: minimist (critical), jsonwebtoken, lodash, each with the file and line that calls the vulnerable code.
   - 🟢 **NOT AFFECTED**: marked, moment, "installed but never imported".
   - The fix command for each one.
4. Point out the contrast: plain `npm audit` reports 5 vulnerable packages with no context. The pipeline says which 3 matter and why.
5. Click **Merge pull request**.

## Step 5: The pipeline runs on the merge and updates the documentation

1. Open the **Actions** tab. A new run started from the merge (event: `push` to `main`).
2. Open the run, then **Summary**. The same report table is published there.
3. Open the **Pull requests** tab. The bot opened **"docs(security): update dependency vulnerability documentation"**. Its **Files changed** tab shows:
   - `docs/security/lodash.md`, `minimist.md`, `jsonwebtoken.md`, one page per real issue. Each has **Why a change is needed**, **What may happen if it stays**, **Proposed fix** and **How to verify the fix**.
   - `docs/security/README.md`, an index of all 5 with their verdicts.
   - No pages for moment and marked, because they don't affect the code.
4. Merge the documentation PR.
5. Show `CHANGELOG.md`: one plain sentence and no technical details. The pipeline step "Release notes must not contain technical details" enforces this.

## Step 6: Merge #2, a new change introduces a problem and the PR catches it

Bring your local copy up to date, then add the ready-made demo feature:

```powershell
git switch main
git pull
git switch -c feature/release-notes-page
Copy-Item demo\notes.js src\notes.js
git add src\notes.js
git commit -m "Render user-written release notes as HTML"
git push -u origin feature/release-notes-page
```

On GitHub:

1. Open the pull request. The check runs again.
2. The bot comment now shows **marked** changed from 🟢 NOT AFFECTED to 🔴 **AFFECTED**, pointing at `src/notes.js:8` (`marked.parse`). The proposed fix is `npm install marked@4.0.10`.
3. This is the problem shown *before* merging. A reviewer can ask for the upgrade first.
4. Merge it. The pipeline on `main` updates the documentation PR with the new `docs/security/marked.md`.

## Optional: show a fix being recognised

```powershell
git switch main
git pull
git switch -c fix/minimist
npm install minimist@1.2.6
git add package.json package-lock.json
git commit -m "Upgrade minimist"
git push -u origin fix/minimist
```

The PR comment no longer lists minimist. After the merge, `docs/security/minimist.md` changes to **RESOLVED**.

**Note:** the analyzer tests check a frozen copy of the original app (`test/fixtures/demo-project`), so these changes to `src/` and `package.json` don't make the pipeline fail.

---

## If something goes wrong

| Problem | Fix |
|---|---|
| `git push` asks for a password | Use the browser sign-in window, or a GitHub personal access token as the password. |
| No bot comment on the PR, or the error "Resource not accessible by integration" | Step 2 was skipped. Fix the settings, then click **Re-run jobs** in the failed run. |
| No documentation PR after the merge | Same as above (Step 2). Or `docs/security` was not deleted in Step 3, so nothing changed and no PR was needed. |
| The check did not start on the PR | The workflow must be in the PR branch (Step 4) or already on `main`. Check the **Actions** tab is enabled. |
| `npm ci` fails in Actions | `package-lock.json` was not committed. Commit it and push again. |
