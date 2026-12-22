# RepoDoctor

RepoDoctor downloads one commit of a public GitHub repository to your Windows computer, runs six checks on it, and shows a report in your browser. The report lists what was checked, what could not be checked, and what was found. It does not run the repository's code or install its packages. It never says that a repository is safe: a report without problems only means that these checks found none.

## What you need

- Windows 11
- Git
- Python 3.12
- Node.js 24
- [Scoop](https://scoop.sh), to install Gitleaks and OSV-Scanner

Tested with Gitleaks 8.30.1 and OSV-Scanner 2.8.0. OSV-Scanner 2.7.1 was planned, but Scoop installs the newest version, and 2.8.0 is what was tested. Scoop may give you a newer version of either tool.

## Set up

Open PowerShell in the folder of your clone. Run these commands in order. If PowerShell says that running scripts is disabled, type `npm.cmd` instead of `npm`.

Create a Python environment:

```powershell
py -3.12 -m venv .venv
```

Install the Python packages, including Ruff:

```powershell
.venv\Scripts\python.exe -m pip install -r requirements.lock
```

Go to the page's folder:

```powershell
cd frontend
```

Install its packages:

```powershell
npm ci --ignore-scripts
```

Build the page:

```powershell
npm run build
```

Go to the ESLint folder:

```powershell
cd ..\tools\eslint
```

Install ESLint:

```powershell
npm ci --ignore-scripts
```

Go back to the project folder:

```powershell
cd ..\..
```

Install the two scanners:

```powershell
scoop install gitleaks osv-scanner
```

RepoDoctor looks for its tools once, when it starts. If you install a tool later, open a new terminal and start RepoDoctor again. The start page names any missing tool. Without Git, nothing can be scanned. Without another tool, its check cannot run. Without Gitleaks, reports also have no code excerpts.

## Start and use RepoDoctor

Run this in the project folder:

```powershell
.venv\Scripts\python.exe -m repodoctor
```

Open <http://127.0.0.1:8765>. Enter a repository in one of these forms and select **Scan**:

- `https://github.com/owner/repository`
- `owner/repository`
- `https://github.com/owner/repository/tree/branch`

Without a branch, RepoDoctor scans the default branch. Private repositories, tags and single commits are not supported. Scans run one at a time, and the others wait.

Press Ctrl+C in the terminal to stop. A scan that is running then ends without a report.

"RepoDoctor is already running" means that another RepoDoctor process of your Windows account is active. Use the address in the message, or stop the other process first.

"Port 8765 is not available" means that another program uses the port. Stop that program first.

If the address answers "There is nothing at this address", the page has not been built. Run the build step above and start again.

## The six checks

| Check | What is read | Rules | Not covered |
| --- | --- | --- | --- |
| Python code (Ruff) | `.py` and `.pyi` files | Syntax errors, likely bugs and unused code: E9, F and B without B008, in `tools/ruff.toml` | Style, Jupyter notebooks |
| JS and TS code (ESLint) | `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.mts` and `.cts` files | ESLint's recommended rules without `no-undef`, and unused variables, in `tools/eslint/eslint.config.mjs` | Type errors, code inside `.vue`, `.svelte` or `.html` files |
| Secrets (Gitleaks) | Text files in the scanned commit | The rules of Gitleaks 8.30.1, in `tools/gitleaks.toml` | Earlier commits, archives, most lockfiles, some vendored files, secret formats that Gitleaks does not know |
| Vulnerabilities (OSV-Scanner) | npm and Python lockfiles, requirements files and manifests | Published advisories from osv.dev | Other ecosystems, dependencies without an exact version, whether your code reaches the flaw |
| README (built in) | The README that GitHub displays | It exists and has purpose, usage and license sections. Setup and configuration are expected only when the repository appears to need them | Whether the text is correct. Sections are checked only in Markdown that is mostly in Latin letters |
| Links (built in) | Markdown files | Relative links and heading anchors match the files in the commit, including letter case | External links, which are counted but not opened, line anchors, links into submodules or outside the repository |

The supported lockfiles are `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock` and `pylock.toml`. Python requirements files, `requirements*.txt` and `requirements/*.txt`, are read too.

RepoDoctor uses its own rules, not the settings files of the scanned repository. Comments in the code that turn off a Ruff or ESLint rule still work. Comments that hide a secret from Gitleaks do not.

## How to read the results

| Result | Meaning |
| --- | --- |
| No problems | The check read everything it should read and found nothing. |
| A number of problems | The check found this many problems. |
| Partly checked | The check ran, but some files or projects were not fully checked. It may also show problems. |
| Not checked | The check could not run, for example because a tool or an exact dependency version is missing. |
| Failed | The check stopped with an error or gave a result that cannot be trusted. |
| Timed out | The check took too long and was stopped. |
| Does not apply | The repository has nothing for this check to read. |
| Cancelled | The scan ended before the check could finish. |

A **gap** is something that should have been checked but was not. Partly checked, Not checked, Failed and Timed out are gaps. Open the row of a check to see the reason. A gap is not a pass.

| Severity | Used for |
| --- | --- |
| Critical | A possible secret of a known kind, or a vulnerability with a score of 9.0 or more |
| High | A vulnerability with a score from 7.0 to 8.9 |
| Unrated | A vulnerability without a published score |
| Medium | A generic secret pattern, any possible secret in a test, example or documentation path, a likely bug, a syntax error, a missing README, or a vulnerability with a score from 4.0 to 6.9 |
| Low | Unused or redundant code, a missing README section, a broken link, or a vulnerability with a score below 4.0 |

Each finding also has a confidence: high, medium or low. Tools make mistakes, so read the code before you change it. If a secret is real, revoke it first. Deleting it from the code is not enough, because Git history keeps it.

## What leaves this computer

- **GitHub** receives the repository address and the branch, if you gave one, to download the commit. It also receives one request for the repository's description, visibility, license and archived flag. RepoDoctor does not send your GitHub sign-in.
- **osv.dev** receives the names and versions of the packages in the lockfiles and requirements files.

RepoDoctor sends nothing else. The setup commands download packages from their own sources. A link in a report opens another website only when you select it.

## Where data is stored

Everything is in `%USERPROFILE%\.repodoctor`:

- `repodoctor.sqlite3`: the results. Two more files with this name and `-wal` or `-shm` at the end can appear next to it.
- `repodoctor.log`: times, results of checks and error types. Up to two older log files are kept.
- `w`: the downloaded code of the current scan. It is deleted when the scan ends. If that fails, RepoDoctor tries again at the next start.
- `lock`: shows that RepoDoctor is running.

Reports can contain short excerpts of the scanned code.

To delete one repository, select **Remove** next to it on the start page or in its report. This deletes all its scans and results, and it cannot be undone. Cancel an active scan first.

To delete everything, stop RepoDoctor and run this command. It cannot be undone.

```powershell
Remove-Item -Recurse -Force "$env:USERPROFILE\.repodoctor"
```

## Limits

All limits are in `repodoctor/limits.py`. One MB is 1,048,576 bytes.

If a repository goes over one of these limits, the scan fails and there is no report:

| Limit | Value |
| --- | --- |
| Whole scan | 300 seconds |
| Download | 150 seconds and 250 MB on disk |
| Files in the commit | 50,000 |
| Text written to disk | 150 MB |
| Free disk space needed | 1,024 MB |

These limits affect only a part of the scan:

| Limit | Value | What happens |
| --- | --- | --- |
| One file | 2 MB, or 20 MB for a supported lockfile | The file is skipped |
| Full path on disk | 240 characters | The file is skipped |
| Ruff | 60 seconds | The check times out |
| ESLint | 120 seconds | The check times out |
| Gitleaks | 120 seconds | The check times out |
| OSV-Scanner | 90 seconds | The check times out |
| README and links | 30 seconds each | The check times out |
| Memory of one tool and the programs it starts | 3 GB | The tool can fail |
| Output of one tool | 64 MB | The check fails |
| Stored problems | 10,000 for each check | The most severe are kept, and all are counted |
| Waiting scans | 10 | A new scan is refused |

Checks can have less time than this, because all of them must end 20 seconds before the scan limit.

## Known limits and security

- **Scan only repositories you own or trust.** The tools read files that someone else wrote. Windows Job Objects limit memory and stop leftover processes. They limit accidents and are not a sandbox.
- **Do not host RepoDoctor or expose it to a network.** It has no sign-in. It listens only on this computer.
- Only the current commit of one branch is checked. A secret in an earlier commit is not found.
- A secret that Gitleaks does not recognise can still appear in an excerpt. RepoDoctor also hides common secret formats and lines that look like a password assignment, but it cannot know every secret.
- A branch name, a file name or a package name can hold a secret that nothing recognises. It is then stored and shown.
- If the secret check does not finish cleanly, the report has no excerpts, because it is not known which lines are safe to show.
- Generated and vendored code, such as `dist`, `vendor` or minified files, is read only by the secret check. Some of it is skipped there too. Files in `node_modules` are not read at all.
- Symbolic links, submodules, binary files and the content of Git LFS files are not read.
- Source and text files with null bytes, such as UTF-16 text, are not read. They count as a gap.
- If the secret check does not run or does not finish, file names, package names and reasons are still stored. They are cleaned only by known secret formats.

## Configuration

There is no settings file and no setting in an environment variable. The address and the port, 8765, are fixed. RepoDoctor reads a few standard Windows variables, such as `SystemRoot`, only to start its tools.

## Development

Run all tests from the project folder. Some tests start the installed scanners, and at least one contacts osv.dev.

```powershell
.venv\Scripts\python.exe -m pytest
```

Leave out the tests that are marked as using an installed scanner or the network:

```powershell
.venv\Scripts\python.exe -m pytest -m "not real"
```

Check the Python code:

```powershell
.venv\Scripts\ruff.exe check .
```

The page tests use Microsoft Edge and made-up data. Build the page first, then run this in `frontend`:

```powershell
npm run e2e
```

To work on the page, start RepoDoctor in one terminal. In a second terminal, run this in `frontend` and open the address it prints. The Vite server passes `/api` requests to port 8765.

```powershell
npm run dev
```

To add a check:

1. Write one file in `repodoctor/checks/` that follows the `Check` contract in `base.py`.
2. Add its class to `ALL` in `repodoctor/checks/__init__.py`.
3. Add its time limit to `CHECK_TIMEOUTS` in `repodoctor/limits.py`.
4. Add its severities and its "why it matters" sentence to `repodoctor/rules.py`, and raise `VERSION` there.
5. Add tests in `tests/`.

## License

No license has been chosen for RepoDoctor yet. Others may not reuse its code until the owner adds one.

It uses this third-party work:

| Work | License |
| --- | --- |
| `tools/gitleaks.toml`, a copy of the rules of Gitleaks 8.30.1, © 2019 Zachary Rice | MIT, in `tools/gitleaks.LICENSE` |
| Atkinson Hyperlegible Next and Mono fonts, from Fontsource | OFL-1.1 |
| Gitleaks | MIT |
| OSV-Scanner | Apache-2.0 |
| Ruff, ESLint, typescript-eslint | MIT |
| TypeScript | Apache-2.0 |
| React, Vite, Tailwind CSS | MIT |
| FastAPI, markdown-it-py | MIT |
| Uvicorn, HTTPX, psutil | BSD-3-Clause |
| pywin32 | PSF |
| pytest | MIT |
| Playwright | Apache-2.0 |
| axe-core for Playwright | MPL-2.0 |

These licenses come from the metadata of the installed packages, and for Gitleaks and OSV-Scanner from their Scoop manifests. The table lists direct dependencies. Their own dependencies have licenses of their own.
