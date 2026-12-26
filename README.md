# RepoDoctor

RepoDoctor downloads one commit of a GitHub repository to your Windows computer, looks for file bombs and malware first, runs eight checks on it, and shows a report with a score out of 100 in your browser. The report lists what was checked, what could not be checked, and what was found. The **Fix the easy ones** button repairs problems that have one clear answer and gives you the changed files. RepoDoctor does not run the repository's code or install its packages. It never says that a repository is safe: a report without problems only means that these checks found none.

![A report with the score, the points of each area and what to fix first](docs/report.png)

| While it runs | On paper or as a PDF |
| --- | --- |
| ![The checks while they run](docs/live.png) | ![The first page of a saved report](docs/pdf.png) |

What is new is in [CHANGELOG.md](CHANGELOG.md).

## Give it to someone else

The newest ZIP file is on the page [Releases](https://github.com/Kansal06/RepoDoctor/releases).

To build a ZIP file for people who only want to use RepoDoctor, commit first, then run this in the project folder:

```powershell
.venv\Scripts\python.exe installer\build.py
```

It writes `release\RepoDoctor-<version>.zip`, which holds the app and no reports or settings of yours. The other person unpacks it and double-clicks **Install RepoDoctor**. They need Windows 11 and an internet connection, but no administrator rights and none of the programs below. The installer downloads the tested versions of Python, Git, Node.js, Gitleaks, OSV-Scanner and uv from their makers, compares each file with its published checksum, and puts everything into `%LOCALAPPDATA%\Programs\RepoDoctor`. It asks whether to add ClamAV, whose signatures RepoDoctor then updates at each start, and whether to add the Java check. A newer ZIP updates the app and keeps the reports. How to remove it is in `Read me first.txt` in the ZIP.

The files are not signed, so Windows can show a warning.

## What you need

This part and the next one are for working on RepoDoctor itself.

- Windows 11
- Git
- Python 3.12
- Node.js 24
- [Scoop](https://scoop.sh), to install Gitleaks and OSV-Scanner
- Optional: [uv](https://docs.astral.sh/uv/), so that the Fix button can repair `uv.lock` files
- Optional: ClamAV, to recognise known malware. It needs about 600 MB of disk space and 1.3 GB of free memory during a scan.
- Optional: PMD and a Java runtime, to check Java code. Install RepoDoctor with its installer, add the Java check, and copy the folder `programs` from there into your clone.

Tested with PMD 7.30.0, Gitleaks 8.30.1 and OSV-Scanner 2.8.0. OSV-Scanner 2.7.1 was planned, but Scoop installs the newest version, and 2.8.0 is what was tested. Scoop may give you a newer version of either tool.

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

Optional, for the Fix button and `uv.lock` files:

```powershell
scoop install uv
```

### ClamAV (optional)

ClamAV is free and open source. Without it, everything else works, and the report says that known malware was not looked for.

1. Download `clamav-1.5.5.win.x64.zip` from the [official releases](https://github.com/Cisco-Talos/clamav/releases).
2. Unpack it, and move the folder that holds `clamscan.exe` to `%USERPROFILE%\clamav`. RepoDoctor also finds ClamAV on the PATH and in `C:\Program Files\ClamAV`.
3. In that folder, create a text file `freshclam.conf` with these two lines. Replace `you` with the name of your Windows user folder.

   ```text
   DatabaseDirectory C:\Users\you\clamav\database
   DatabaseMirror database.clamav.net
   ```

4. Create the folder for the signatures:

   ```powershell
   mkdir "$env:USERPROFILE\clamav\database"
   ```

5. Download the signatures. Repeat this step every week or two. RepoDoctor updates only a ClamAV that its installer added. It reports a gap when the signatures are older than 14 days.

   ```powershell
   & "$env:USERPROFILE\clamav\freshclam.exe" --config-file="$env:USERPROFILE\clamav\freshclam.conf"
   ```

RepoDoctor looks for its tools once, when it starts. If you install a tool later, open a new terminal and start RepoDoctor again. The start page names any missing tool. Without Git, nothing can be scanned. Without another tool, its check cannot run. Without Gitleaks, reports also have no code excerpts.

## Start and use RepoDoctor

Run this in the project folder:

```powershell
.venv\Scripts\python.exe -m repodoctor
```

Open <http://127.0.0.1:8765>. Enter a repository in one of these forms and select **Scan repository**:

- `https://github.com/owner/repository`
- `owner/repository`
- `https://github.com/owner/repository/tree/branch`

Without a branch, RepoDoctor scans the default branch. Tags and single commits are not supported. Scans run one at a time, and the others wait.

Press Ctrl+C in the terminal to stop. A scan that is running then ends without a report.

"RepoDoctor is already running" means that another RepoDoctor process of your Windows account is active. Use the address in the message, or stop the other process first.

"Port 8765 is not available" means that another program uses the port. Stop that program first.

If the address answers "There is nothing at this address", the page has not been built. Run the build step above and start again.

### Private repositories

Open **Check a private repository** on the start page and follow the three steps. You make a key on GitHub that can only read, choose the repositories it opens, and paste it into RepoDoctor.

- Only fine-grained personal access tokens work (`github_pat_...`). RepoDoctor refuses classic tokens, because they can change every project you have.
- Windows stores the key in the Credential Manager, under the name `RepoDoctor GitHub key`. It is not in RepoDoctor's database, reports or log, and the page never gets it back. Programs that run in your Windows account could read it, as with every key there.
- RepoDoctor first asks GitHub without the key. It uses the key only if GitHub says that there is no public repository. Only the Git commands that go online get the key, not the tools that read the files.
- A key works for the repositories of one user or one organization. An organization may have to approve it. GitHub does not let such a key open the repository of another person who invited you.
- **Remove the key** deletes it on this computer. A download that is running at that moment can still finish with it. Delete it on GitHub too, under [Personal access tokens](https://github.com/settings/personal-access-tokens).

## The safety check

The safety check runs after the download and before any other tool reads the repository. It never runs code from the repository. The code of RepoDoctor that opens the files runs in a separate process with its own limits, and unpacks archives only in memory. Its Python code is refused network access, new processes and writing outside its folder.

| Control | What is looked for |
| --- | --- |
| Decompression bombs | ZIP files (also `.jar`, `.whl`, `.docx`), tar, gzip, bzip2, xz, LZMA, zlib and `.deb` files that unpack to far more than they should. The real size is measured, not the size that the archive declares. A PNG image that needs far more memory than usual is suspicious. |
| Nested archives | Archives in archives beyond the depth limit, and archives that contain themselves |
| XML bombs | Entities that are used and expand enormously, entities that refer to themselves, and entities that load other files. The size is calculated, not produced. |
| Recursive folders | A small Git tree that expands to millions of files, very deep folders, repeating folder names |
| Sparse files | Files and tar entries that are almost empty but claim a very large size |
| Malware and programs | Known malware, if ClamAV is installed. Suspicious code such as reverse shells and hidden code, with RepoDoctor's own YARA rules in `tools/safety.yar`. Compiled programs. |
| Install scripts | npm, Composer and Python install scripts that download and run code, hide what they do, or send out secrets |
| File type mismatch | Files whose content does not match their extension, such as a program named `.png`, and file names with hidden characters that show another extension |
| Unsafe archive paths | Archive entries that would be written outside the target folder |
| Unsafe symbolic links | Links that lead outside the repository or in a circle |
| Oversized files, number of files, large Git objects | Anything larger than RepoDoctor reads |
| Resource use | A check that was stopped at its time, memory or processor limit |

These are the results. They are never mixed:

| Result | Meaning |
| --- | --- |
| Threat found | It was measured, or it matches the signature of known malware. Signatures can be wrong. The eight checks do not run, and the verdict says so. |
| Suspicious | It looks wrong, but it can be innocent. You must decide. The eight checks still run. |
| Limit reached | Something is larger than RepoDoctor reads. This says nothing about intent. A large repository is never called a threat because of its size. |
| Not checked | It could not be examined. This is a gap, not a pass. |
| Nothing found | It was examined, and nothing was found. |
| Not needed here | The repository has nothing for this control to examine. |

If a threat is found, there is no score. The report starts with the threat instead.

## The eight checks

| Check | What is read | Rules | Not covered |
| --- | --- | --- | --- |
| Python code (Ruff) | `.py` and `.pyi` files | Syntax errors, likely bugs, unused code and security mistakes: E9, F, B without B008, and a part of S, in `tools/ruff.toml` | Style, Jupyter notebooks |
| JavaScript code (ESLint) | `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.mts` and `.cts` files | ESLint's recommended rules without `no-undef`, unused variables, and security mistakes, in `tools/eslint/eslint.config.mjs` and `security.mjs` | Type errors, code inside `.vue`, `.svelte` or `.html` files |
| Java code (PMD, optional) | `.java` files | Likely bugs, unused code and security mistakes, in `tools/pmd.xml`. The code is not built. | Style, mistakes that depend on another library, Kotlin |
| Passwords and keys (Gitleaks) | Text files in the scanned commit | The rules of Gitleaks 8.30.1, in `tools/gitleaks.toml` | Archives, most lockfiles, some vendored files, secret formats that Gitleaks does not know |
| Old passwords (Gitleaks) | All versions that led to the scanned commit | The same rules. A secret that the current files still have is only in the check above. | Other branches, versions beyond the newest 5,000, a history that does not fit into the download limit. The last two are shown as a gap. |
| Packages (OSV-Scanner) | npm, Python and Java lockfiles, requirements files, `pom.xml` and manifests | Published advisories from osv.dev | Other ecosystems, dependencies without an exact version, whether your code reaches the flaw |
| README (built in) | The README that GitHub displays | It exists and has purpose, usage and license sections. Setup and configuration are expected only when the repository appears to need them | Whether the text is correct. Sections are checked only in Markdown that is mostly in Latin letters |
| Links (built in) | Markdown files | Relative links and heading anchors match the files in the commit, including letter case | External links, which are counted but not opened, line anchors, links into submodules or outside the repository |

The supported lockfiles are `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock`, `pylock.toml` and `gradle.lockfile`. Python requirements files, `requirements*.txt` and `requirements/*.txt`, are read too. A `pom.xml` names only the packages that a project asks for itself, so a Maven project is always shown as partly checked.

**Security mistakes** are, for example, SQL or a command that is put together from text (Python, JavaScript and Java), `eval` (Python and JavaScript), and unsafe loading of data or a switched-off certificate check (Python). They count for Code quality. RepoDoctor sees where such text is built, but not whether a stranger can change it, so read the code first. A value that goes through several functions can be missed. Security mistakes in tests, examples and documentation are left out.

RepoDoctor uses its own rules, not the settings files of the scanned repository. Comments in the code that turn off a Ruff, ESLint or PMD rule still work. Comments that hide a secret from Gitleaks do not.

## The score

A report has a score out of 100, and points for seven areas. The weakest area is at the top. Select an area to see why it lost points.

| Area | Weight | How the points are counted |
| --- | --- | --- |
| Security | 25% | The worst problem decides the range: critical 0 to 39, high or unrated 40 to 59, medium 60 to 84, low 85 to 97. More problems lower it further. |
| Code quality | 20% | The share of Python, JavaScript and Java files without a problem. A small problem counts one third. |
| Testing | 15% | There are tests, there are enough test files for the code (one for three code files), and a service such as GitHub Actions runs them. RepoDoctor only looks for the tests. It does not run them. |
| Documentation | 15% | A README, the sections it needs, and links that work |
| Packages | 15% | Like Security, for known security holes in packages |
| Maintainability | 5% | Lines after the first 500 of a file, and functions with a complexity of more than 15 (only Python, JavaScript and Java) |
| Project setup | 5% | A license file, automatic checks, a `.gitignore`, and no files such as `node_modules` or `.env` |

- **The total** is 70% the average of the areas, with these weights, and 30% the weaker one of Security and Packages. So a good README cannot hide a serious problem. With a critical, high or unrated problem in one of the two, the score is never more than 79.
- **An area that the project does not need** is left out, for example Testing for a project without code.
- **If something could not be checked,** the score is never more than 89. This includes code and packages of other languages than Python, JavaScript and Java. Without a result for passwords and keys, there is no score.
- **A scan from before the score existed** has none. Scan the repository again.
- **Architecture and performance** have no points, because nobody can measure them only by reading the files.

The score is a guide. Even 100 does not prove that a project has no problems. The rules are in `repodoctor/score.py`.

## How to read the results

| Result | Meaning |
| --- | --- |
| No problems | The check read everything it should read and found nothing. |
| A number of problems | The check found this many problems. |
| Partly checked | The check ran, but some files or projects were not fully checked. It may also show problems. |
| Not checked | The check could not run, for example because a tool or an exact dependency version is missing. |
| Failed | The check stopped with an error or gave a result that cannot be trusted. |
| Took too long | The check took too long and was stopped. |
| Not needed here | The repository has nothing for this check to read. |
| Cancelled | The scan ended before the check could finish. |

A **gap** is something that should have been checked but was not. Partly checked, Not checked, Failed and Took too long are gaps. The card of a check gives the reason. A gap is not a pass.

**Fix these first** groups the findings into steps, the most serious first. For a package it names one version only if that version has a fix for all of its known flaws. **Problems over time** compares up to 12 completed scans of the same branch, and **Score over time** shows their points. **Save as PDF** opens the print window of the browser. Choose "Save as PDF" there as the printer.

| Severity | Used for |
| --- | --- |
| Critical | A confirmed threat, a possible secret of a known kind, or a vulnerability with a score of 9.0 or more |
| High | A secret of a known kind in an old version, a vulnerability with a score from 7.0 to 8.9, or a suspicious file that is hard to explain |
| Unrated | A vulnerability without a published score |
| Medium | Any other suspicious file, a generic secret pattern, any possible secret in a test, example or documentation path, a likely bug, most security mistakes in the code, a syntax error, a missing README, or a vulnerability with a score from 4.0 to 6.9 |
| Low | A possible secret of an unknown kind in an old version, unused or redundant code, a missing README section, a broken link, or a vulnerability with a score below 4.0 |
| Info | A limit that was reached |

Each finding also has a confidence: high, medium or low. Tools make mistakes, so read the code before you change it. If a secret is real, revoke it first. Deleting it from the code is not enough, because Git history keeps it. RepoDoctor cannot see whether an old secret was already revoked, so it reports it again in each scan.

## The Fix button

**Fix the easy ones** appears when a report has a problem that RepoDoctor may be able to repair. It downloads the scanned commit again, changes a copy, and runs the same checks on the changed files. Only a problem that is then gone counts as fixed. You see every change and download a ZIP with the changed files. Nothing is written to GitHub or to your own folders.

| What | How | Left for you |
| --- | --- | --- |
| Links in Markdown | Adds a missing `https://`, corrects the letter case of a file name, and points to the one heading that matches. Web addresses are not opened, so click them once. | Links without one clear answer |
| `package-lock.json` | npm updates the affected packages, as far as the version ranges of the project allow. Install scripts are off. | Another major version, the old format of npm 6, packages from outside the npm registry, workspaces with unusual patterns |
| `uv.lock` | uv finds the fixed version, and only the entries of those packages change. uv then checks the whole file. | Another major version, packages from outside PyPI, a new version that needs other packages |
| `requirements*.txt` | Changes the number behind `==` | Files with hashes, another major version. RepoDoctor says so if it could not check that the new versions work together. |
| Python code | Ruff's safe repairs for ten rules, such as unused imports of Python's own modules | Everything else. Other unused imports stay, because an import can also run code, such as a plugin. |

Before version 1.0, a step such as 0.6 to 0.7 counts as a major version. Other lockfiles, JavaScript code, README texts and secrets are not repaired. If the project on GitHub has changed since the scan, scan again first.

RepoDoctor does not run your project, so it cannot know whether everything still works. Run your tests before you use the files. The last result is kept only in memory, until you fix another project, delete this one or close RepoDoctor.

## What leaves this computer

- **GitHub** receives the repository address and the branch, if you gave one, to download the commit and its older versions. It also receives one request for the repository's description, visibility, license and archived flag. If you saved a key, GitHub receives it when you save it, and for repositories that are not public.
- **osv.dev** receives the names and versions of the packages in the lockfiles and requirements files, also those of a private repository.
- **registry.npmjs.org** and **pypi.org** receive the names of packages, but only when you use the Fix button.
- **database.clamav.net** is asked for new signatures at each start, but only if the installer added ClamAV. It receives nothing about your scans.

ClamAV and the YARA rules work on this computer. Files are never uploaded. RepoDoctor sends nothing else. The setup commands download packages from their own sources. A link in a report opens another website only when you select it.

## Where data is stored

Everything is in `%USERPROFILE%\.repodoctor`:

- `repodoctor.sqlite3`: the results. Two more files with this name and `-wal` or `-shm` at the end can appear next to it.
- `repodoctor.log`: times, results of checks, error types, and for each program it started one line of JSON with the time, processor time and memory it used. It holds no file names. Up to two older log files are kept.
- `limits.toml`: your own limits, if you create this file. See Configuration.
- `w`: the downloaded code of the current scan or repair, and copies of its files with neutral names for ClamAV. It is deleted when the scan ends. If that fails, RepoDoctor tries again at the next start.
- `lock`: shows that RepoDoctor is running.

Reports can contain short excerpts of the scanned code, also of a private repository. Only the key for private repositories is somewhere else, in the Credential Manager of Windows.

To delete one repository, open its report and select **Delete**. This deletes all its scans and results, and it cannot be undone. Cancel an active scan first.

To delete everything, stop RepoDoctor and run this command. It cannot be undone.

```powershell
Remove-Item -Recurse -Force "$env:USERPROFILE\.repodoctor"
```

## Limits

All limits are in `repodoctor/limits.py`. You can change some of them, see Configuration. One MB is 1,048,576 bytes.

If a repository goes over one of these limits, the scan fails and there is no report:

| Limit | Value |
| --- | --- |
| Whole scan | 300 seconds |
| Download | 150 seconds and 250 MB on disk |
| Text written to disk | 150 MB |
| Free disk space | 1,024 MB before the download. A program is stopped when less than half of that is left. |

A repository with more than 50,000 files gets a report that says so, and nothing in it is checked.

These limits affect only a part of the scan:

| Limit | Value | What happens |
| --- | --- | --- |
| One file | 2 MB, or 20 MB for a supported lockfile | The file is skipped |
| Full path on disk | 240 characters | The file is skipped |
| Ruff | 60 seconds | The check times out |
| ESLint | 120 seconds | The check times out |
| PMD | 120 seconds and 1 GB of memory | The check times out or fails |
| Gitleaks | 120 seconds | The check times out |
| Old versions | 150 seconds, 5,000 versions, and 250 MB on disk together with the download | The check is shown as a gap |
| OSV-Scanner | 90 seconds | The check times out |
| README and links | 30 seconds each | The check times out |
| Memory of one tool and the programs it starts | 3 GB | The check fails |
| Processor time of one tool, added up over all processors | 900 seconds | The check fails |
| Safety check without ClamAV | 120 seconds, 120 seconds of processor time, 1 GB of memory | What was not examined is not verified |
| ClamAV | 120 seconds | Known malware is not verified |
| One file for the safety check | 50 MB | It is reported and not opened |
| All archives of a repository, unpacked | 500 MB | A threat if that is at least 100 times the size of the whole archive, suspicious if only a part of it expands like that, otherwise a limit. So a bomb of more than about 5 MB is shown as suspicious, not as a threat |
| Archives in archives | 3 levels | Deeper archives are reported and not opened |
| Entries in all archives | 20,000 | The rest is not opened |
| Folder depth | 64 | It is reported |
| Output of one tool | 64 MB | The check fails |
| Places for one rule of the safety check | 100 | The rest is counted and shown as a gap |
| Stored problems | 10,000 for each check | The most severe are kept, and all are counted |
| Waiting scans | 10 | A new scan is refused |

Checks can have less time than this, because all of them must end 20 seconds before the scan limit.

## Known limits and security

- **Scan only repositories you own or trust.** The tools read files that someone else wrote. Windows Job Objects limit memory, processor time and the number of processes, and stop leftover processes. In the process that opens the files, Python code is also refused network access, new processes and writing outside its folder. Native code inside a library is not. This makes an attack harder, but it is not a sandbox like a virtual machine.
- Because there is no real sandbox, RepoDoctor never runs code from a repository. It cannot see what a program does when it runs.
- **Do not host RepoDoctor or expose it to a network.** It has no sign-in. It listens only on this computer.
- The safety check finds what its rules and ClamAV's signatures know. New or well hidden malware can be missed. Nothing found is not a proof.
- Encrypted archives and 7z, RAR, Zstandard, LZ4, lzip, CAB, LZW, cpio and RPM files are not opened. This is a gap.
- Install scripts are followed into the files that they start, but not further into what those files import or start. A Composer class in a file with another name is not found. Ruby, Perl and Makefile steps are shown as a gap.
- Windows Defender can block a malicious file before ClamAV reads it. This is a gap too, and Windows then shows its own warning.
- A repository that keeps malware samples or archive bombs as test files is reported as a confirmed threat, although its owner put them there on purpose.
- Only the current commit of one branch is checked. In its older versions, RepoDoctor looks only for secrets.
- A secret that Gitleaks does not recognise can still appear in an excerpt. RepoDoctor also hides common secret formats and lines that look like a password assignment, but it cannot know every secret.
- A branch name, a file name or a package name can hold a secret that nothing recognises. It is then stored and shown.
- If the secret check does not finish cleanly, the report has no excerpts, because it is not known which lines are safe to show.
- Generated and vendored code, such as `dist`, `vendor` or minified files, is read only by the secret check. Some of it is skipped there too. Files in `node_modules` are not read at all.
- Submodules and the content of Git LFS files are not read. Only the safety check looks at symbolic links and binary files.
- Source and text files with null bytes, such as UTF-16 text, are not read. They count as a gap.
- If the secret check does not run or does not finish, file names, package names and reasons are still stored. They are cleaned only by known secret formats.

## Configuration

You do not need to configure anything. To change limits, create the text file `%USERPROFILE%\.repodoctor\limits.toml` with any of these lines, and start RepoDoctor again. This example shows the defaults:

```toml
download_mb = 250        # 10 to 2048
file_mb = 50             # 20 to 100, the largest file that the safety check opens
unpacked_mb = 500        # 100 to 2048, all archives together
archive_depth = 3        # 1 to 10
archive_entries = 20000  # 1000 to 200000
files = 50000            # 1000 to 200000
folder_depth = 64        # 10 to 200
cpu_seconds = 900        # 120 to 7200, for each tool
memory_mb = 3072         # 1024 to 16384, for each tool
free_disk_mb = 1024      # 512 to 102400
scan_seconds = 300       # 240 to 1800, the time limits of all steps change with it
```

A wrong name or value stops the start with a message that names it, so a typing error cannot switch a limit off.

There is no setting in an environment variable. The address and the port, 8765, are fixed. RepoDoctor reads a few standard Windows variables, such as `SystemRoot`, only to start its tools.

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

GitHub runs all of this for every pull request and every push to `main`, in `.github/workflows/tests.yml`. It also installs RepoDoctor from its own ZIP file.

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

RepoDoctor has the [MIT license](LICENSE).

It uses this third-party work:

| Work | License |
| --- | --- |
| `tools/gitleaks.toml`, a copy of the rules of Gitleaks 8.30.1, © 2019 Zachary Rice | MIT, in `tools/gitleaks.LICENSE` |
| Instrument Sans and JetBrains Mono fonts, from Fontsource | OFL-1.1 |
| Icons from Lucide, in `frontend/src/icons.ts` | ISC, in `frontend/src/icons.LICENSE` |
| Gitleaks | MIT |
| uv, optional and not part of RepoDoctor | MIT or Apache-2.0 |
| OSV-Scanner | Apache-2.0 |
| Ruff, ESLint, typescript-eslint | MIT |
| TypeScript | Apache-2.0 |
| React, Vite | MIT |
| Lenis, Three.js, Vanta | MIT |
| GSAP | Its own free license, not open source: [gsap.com/standard-license](https://gsap.com/standard-license) |
| FastAPI, markdown-it-py | MIT |
| Uvicorn, HTTPX, psutil, YARA-X | BSD-3-Clause |
| ClamAV, optional and not part of RepoDoctor | GPL-2.0 |
| PMD, optional and not part of RepoDoctor | BSD-style |
| Eclipse Temurin (Java), optional and not part of RepoDoctor | GPL-2.0 with Classpath Exception |
| pywin32 | PSF |
| pytest | MIT |
| Playwright | Apache-2.0 |
| axe-core for Playwright | MPL-2.0 |

These licenses come from the metadata of the installed packages, and for Gitleaks and OSV-Scanner from their Scoop manifests. The table lists direct dependencies. Their own dependencies have licenses of their own.
