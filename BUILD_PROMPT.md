# Build RepoDoctor, Phase 1

RepoDoctor is a local web app. The user pastes a public GitHub URL. The app pins one commit, runs six checks on it without executing any of its code, and shows one report page: what was checked, what could not be checked, and what was found, with evidence.

One principle decides every case this prompt does not cover: **a gap in checking must never look like a good result.** If you are unsure whether something counts as checked, it does not.

The Word documents in this folder are background. Where they differ from this prompt, follow this prompt.

## 1. Environment

- Windows 11, 24 GB RAM. Node 24, npm 11, Python 3.12, Java 21, Git and GitHub CLI are installed. Use `py -3.12`; plain `python` does not work in every shell. No Docker, no WSL.
- Not installed: Ruff, ESLint, Gitleaks, OSV-Scanner. Scoop is installed.
- Budget: no paid service, template or font.
- This folder lies inside a larger Git repository that covers the whole Desktop. RepoDoctor needs its own. Before every commit, `git rev-parse --show-toplevel` must print this folder; if it does not, stop. Never run a Git write command in a parent folder.
- The path contains spaces and may be synced by OneDrive. Sync locks files and corrupts live databases, so nothing the app writes at run time goes in this folder. Runtime data lives in `%USERPROFILE%\.repodoctor`: the database, the lock file, logs, and `w\` for scan workspaces. Do not use `%LOCALAPPDATA%` or `%APPDATA%`: when Claude Code runs inside the Claude desktop app, Windows redirects new folders there to a private copy, so the user's own terminal would see a different database.

## 2. How to work

Read the whole prompt first, then work through the checkpoints in section 12 in order. Leave the Word documents unchanged. You may create the local repository and commit at each checkpoint. Do not create a remote or push.

**Stop and ask only for:**
1. Checkpoint 0 decisions: whether to keep the project here or move it out of OneDrive (`node_modules` syncs badly), and one combined approval for everything to be downloaded. List each item with version, source, approximate size, and how its integrity is verified (Scoop hash, published checksum or provenance, npm/pip lock hash).
2. The list of public repositories for the live test. The user must own or trust them.
3. Anything that needs money, a credential, an administrator prompt or a system setting.
4. A safety rule in sections 4 to 7 that cannot be met as written. Explain why and propose an alternative; never quietly relax it.

While waiting for an answer, continue with work that does not depend on it. Decide everything else yourself and mention notable choices in the checkpoint report.

**Tool facts.** Statements below marked † were read in official documentation or source in December 2026. Confirm them, and every flag you use, against `--help` and a real run of the installed version. If a tool behaves differently, trust the tool, adjust the adapter and say so.

**Reports.** At each checkpoint give: what works, the commands you ran with their real results, and a list headed "Not verified". Never describe something as working unless you ran it in this session. A skipped test is reported as skipped.

## 3. Stack and structure

Backend: Python 3.12, FastAPI, uvicorn, httpx, markdown-it-py, psutil, pywin32, pytest, and the standard `sqlite3` module. Frontend: React, TypeScript, Vite, plain Tailwind, with no component library, icon library, chart library or state library. Pin exact versions with lockfiles. Adding any other runtime dependency needs a one-line reason in the checkpoint report.

```
repodoctor/          Python package
  app.py             FastAPI routes, request guards, static files
  db.py              all SQL, numbered migrations via PRAGMA user_version
  models.py          dataclasses and enums
  limits.py          every limit and timeout in this prompt
  worker.py          queue thread, startup recovery
  pipeline.py        run_scan(): stages, deadline, cancellation
  github_url.py      parse and rebuild URLs
  intake.py          resolve, fetch, list, write workspace
  inventory.py       languages, line counts, eligibility, exclusions
  process.py         the only module that starts a process
  redact.py          the only route from raw to storable findings
  fingerprint.py  sarif.py  rules.py  summary.py
  checks/            base.py, ruff.py, eslint.py, gitleaks.py, osv.py, readme.py, links.py
tools/               trusted ruff.toml, gitleaks.toml, osv-scanner.toml, eslint/
frontend/   tests/
```

`pipeline.py` and everything below it must not import FastAPI: Phase 2 will run the same pipeline inside a GitHub Action.

One command starts the app: `.venv\Scripts\python.exe -m repodoctor`. It serves the built frontend and the API from `http://127.0.0.1:8765` in one process with one worker. There is no reload mode, because a second process would mean a second scan worker.

## 4. Scan lifecycle

`queued → running → completed | failed | cancelled`. While running, `stage` is one of `resolving, fetching, inventory, checking, finalizing`. Terminal states never change.

- **completed**: a report exists, even if every check failed. Gaps are described by check statuses, not by the scan state.
- **failed**: no report is possible: bad repository, limit exceeded, disk full, or `interrupted`.
- **cancelled**: the user stopped it.

Create all six check rows as `pending` with the scan. A failed or cancelled scan keeps no findings, and its check rows become `cancelled`.

**Execution.** One dedicated worker thread takes queued scans in order, one scan at a time. Inside a scan, the checks run in parallel in a `ThreadPoolExecutor`. Use blocking `subprocess.Popen` in threads, not asyncio subprocesses: on Windows those fail under a selector event loop†, and which loop is active depends on how uvicorn was started. Route handlers are plain `def`.

**Deadline.** A scan has 300 seconds from start. The last 20 are reserved for finalizing. Checks still running at 280 seconds become `timed_out` and the report is still produced. Stages that run in Python check the deadline and the cancel flag between files.

**Finalizing.** Findings, final check rows and the `completed` state are written in one transaction, using `UPDATE scan SET state='completed' … WHERE id=? AND state='running' AND cancel_requested=0`. If it changes no row, roll back and record the cancellation. A reader can therefore never see a completed scan with half its findings.

**Cancel** is idempotent. A queued scan is cancelled at once. For a running scan, first set an in-memory event that the pipeline and every running process watch, then write `cancel_requested`, because SQLite may be busy. All child processes must be dead within 3 seconds, and the state becomes `cancelled` as soon as the database allows. Finalizing checks the event before it commits; that commit is the point after which cancelling has no effect. On a finished scan it returns the scan unchanged.

**Recovery.** At startup, take an exclusive lock on the lock file first; if another instance holds it, exit with a clear message. Only then mark `running` scans as failed with code `interrupted`, leave `queued` scans in the queue, and delete all leftover workspaces.

**Cleanup.** Delete the workspace after every outcome, once the final state is stored, so a slow deletion never delays the result. Git pack files are read-only and antivirus can hold handles, so use an `onexc` handler that clears the read-only bit, with retries over about 5 seconds. If deletion still fails, log it and retry at next startup. `source_deleted` starts as false and becomes true only after deletion is confirmed, so the page can say so.

## 5. Safe intake

Treat the repository as hostile even though the user trusts it.

**URL.** Accept `https://github.com/owner/repo` with an optional `.git`, trailing slash or `/tree/<branch>`, and bare `owner/repo`. Reject other hosts, other schemes, ports, query strings, fragments and embedded credentials. Validate owner and repository against strict patterns, reject `.` and `..`, then build a new URL from the validated parts; the user's string never reaches a command. Do not echo or log rejected input: it may contain a token. FastAPI's default 422 response echoes input, so replace it. Store `requested_ref` (null means the default branch) separately from the resolved branch and commit. "Scan again" repeats the original request and resolves a fresh commit.

**Git environment.** Start from an empty environment and add only what is needed: system paths, `TEMP`/`TMP` and a home directory inside the scan folder, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL` pointing to an empty file, `GIT_TERMINAL_PROMPT=0`, `GCM_INTERACTIVE=never`, `GIT_ALLOW_PROTOCOL=https`†, and `-c credential.helper=`. Without this, Git Credential Manager would silently use the user's stored login and scan a private repository. Skipping the system config also drops this machine's `http.sslBackend=schannel`, so pass that explicitly and prove that a real HTTPS fetch works.

**Resolve.** `git ls-remote --symref` yields the default branch and commit with no API quota. Match a `/tree/` path against the returned refs, since branch names can contain slashes. No refs means error `no_commits`. A credential prompt failure means `not_found_or_private`; GitHub does not reveal which.

**Metadata.** One unauthenticated call to the GitHub repository API supplies description, visibility, license and archived flag. That API allows 60 requests an hour per address†, so failure only marks metadata as unavailable. Never reject a repository because of the API's `size` value: it describes the stored repository, not the one commit you fetch.

**Fetch.** `git init --bare` with an empty template directory, then fetch the exact 40-character SHA with `--depth=1 --no-tags --no-recurse-submodules --no-auto-maintenance`. Background maintenance would hold file handles during cleanup. Do not use a partial-clone filter: listing blob sizes would trigger extra downloads. Watch the folder size during the fetch and kill it at the limit. If the SHA is gone, resolve again once.

**Never check out.** Do not use clone, checkout, worktree or a downloaded archive. Read the tree with `git ls-tree -r -l -z --full-tree <sha>` and blob contents with `git cat-file --batch` (no `--filters`), and write the files yourself. This removes hooks, smudge filters, LFS downloads, submodules, symlinks and line-ending conversion as risks in one step. GitHub archives are unsuitable because `.gitattributes` can hide files from them with `export-ignore`†, which would be an undetected gap. Stream both commands: a tiny repository can expand into millions of tree entries, and writing all object IDs before reading output can deadlock.

**Tree entry rules**

| Entry (first match wins) | Action | Reason code |
|---|---|---|
| Symlink (120000) | record, do not write | `symlink` |
| Submodule (160000) | record, do not fetch | `submodule` |
| Inside `node_modules` | record, do not write | `vendored` |
| Root `.gitleaksignore`, in any letter case | record, do not write | `scanner_control_file` |
| Absolute path, `..`, any `.git` component | record, do not write | `unsafe_path` |
| `<>:"\|?*`, backslash, control character, trailing dot or space, reserved device name with or without extension (`aux.py`, `COM¹`)†, invalid UTF-8 | record, do not write | `not_valid_on_windows` |
| Same path as an earlier entry when case-folded, or a file where another entry needs a folder | record, do not write | `case_collision` |
| Full destination path over 240 characters | record, do not write | `path_too_long` |
| NUL byte in the first 8 KB | record, do not write | `binary` |
| Git LFS pointer content | record, do not write | `lfs_pointer` |
| Over the file size limit (tested after `binary`, so a large image is not a gap) | record, do not write | `too_large` |
| Other vendored, built, generated or minified files | write, but only the secret check reads them | `generated` |

Compare every protected name (`.git`, `node_modules`, `.gitleaksignore`) without regard to case: Windows opens `.GITLEAKSIGNORE` when a tool asks for `.gitleaksignore`. After building each destination path, assert that it resolves inside the workspace. Keep the complete tree listing in memory: link checks need every path, including unwritten ones.

**Limits:** 250 MB on disk for the fetch, 50,000 tree entries, 150 MB total written, 2 MB per file (20 MB for lockfiles), at least 1 GB free disk before starting. **Timeouts in seconds:** resolve 20, fetch 150, Ruff 60, ESLint 120, Gitleaks 120, OSV-Scanner 90, built-in checks 30. Exceeding a whole-repository limit fails the scan with the measured value and the limit. Do not analyse an arbitrary subset instead.

## 6. Running scanners

`process.run()` is the only way to start a process, Git included:

- Argument list, `shell=False`, absolute executable path resolved at startup. Never start `.cmd` shims such as `npx`, because they pass arguments through `cmd.exe`; run `node.exe` with a script path. Set `NoDefaultCurrentDirectoryInExePath=1` so that a repository file named `git.exe` is never picked up.
- Clean environment as in section 5, with no `NODE_OPTIONS`, `PYTHONPATH`, `RUFF_*` or `GITLEAKS_*`.
- Put each process in its own Windows Job Object with kill-on-close and a 3 GB memory limit. Child processes join the job automatically†, and if RepoDoctor itself crashes, Windows closes the handle and kills them. Create the process suspended, assign it to the job, then resume it with `psutil.Process(pid).resume()`; otherwise a child started in the first milliseconds escapes. If creation, assignment or resuming fails, kill the process, close the handles and return `start_failed`; never let a process run outside a job. If psutil cannot resume reliably, use pywin32's `CreateProcess`, which keeps the thread handle.
- On timeout or cancellation, terminate the job, not just the parent.
- Scanners: send stdout and stderr to files in the scan folder, outside the repository tree, and stop the process above 64 MB. Unread pipes deadlock.
- Git plumbing: a second function, `process.stream()`, with the same job, deadline and cancellation rules, gives piped stdin and stdout and drains stderr on its own thread. For `cat-file --batch`, request one object, read exactly its declared size, then request the next. The 64 MB cap does not apply here; the intake limits do.
- Return exit code, duration, output paths and one of `exited | timed_out | cancelled | output_limit | start_failed`. It does not interpret exit codes.
- Scanner output and error text can quote source code: they exist only as files in the scan folder until it is deleted, and never reach the log or the database. Log the scan ID, tool, exit code, duration, byte counts and an error code assigned by the adapter.

**Repository configuration is never obeyed.** Pass our own config by absolute path and prove with the hostile-config fixture that repository config has no effect. Inline lint suppressions (`noqa`, `eslint-disable`) are honoured, because re-reporting a maintainer's decision is a false alarm; show the suppressed count when the tool supplies it. Inline secret suppressions are ignored.

### Check contract

Each check declares `key`, `category`, `timeout`, and three functions: `eligible(inventory)`, `probe()` returning the tool version or an unavailable reason, and `run(context)` returning a result. Checks never touch the database. The two built-in checks parse hostile Markdown, so they also run in a child Python process through `process.run()`: a stuck thread cannot be killed. The pipeline converts any exception from a check into `failed` for that check only.

| Status | Exact meaning |
|---|---|
| `passed` | Valid output, every eligible input analysed, zero findings |
| `findings` | Valid output, every eligible input analysed, one or more findings |
| `partial` | Valid output, but at least one eligible input was not fully analysed. May have findings |
| `not_applicable` | The repository contains no eligible input. Never used for a missing tool |
| `unavailable` | Eligible input exists but the check could not start |
| `failed` | It started, but produced no trustworthy result |
| `timed_out`, `cancelled` | Stopped before finishing. Any output is discarded |

`pending` and `running` appear only during a scan. Every status other than `passed` and `findings` needs a reason code and a plain sentence.

Eligibility decides honesty, and each check defines its own: generated files count for the secret check but not for linting. Files skipped **by policy** (`vendored`, `generated`, `binary`, `symlink`, `submodule`, `scanner_control_file`) are not eligible, except `generated` files in the secret check. Files skipped **for any other reason** are eligible if the check would have read their type, so they make it `partial`. A file with a syntax error yields a finding and also counts as not fully analysed. Enforce in code that `passed` requires `eligible > 0` and `analysed == eligible`. Valid output alone does not prove coverage. If a tool does not report which files it read, `passed` and `findings` need the substitute proof named for that tool below, confirmed by a fixture test. Without it the status is `partial` with reason `coverage_unverified`.

### The scanners

An exit code is trusted only together with valid output. An undocumented code, empty output or unparseable output is `failed`. So is an exit code meaning "found something" with zero parsed findings.

| Check | Invocation | Exit codes |
|---|---|---|
| Ruff | `ruff check --config <ours> --no-cache --no-respect-gitignore --output-format sarif @files.txt`. An explicit `--config` file applies to every input and disables nested config†; it cannot be combined with `--isolated`†. The argument file† avoids the Windows command-line limit; prefix each path with `./` so that a file name cannot act as an option | 0 none, 1 findings, 2 error† |
| ESLint | Our `tools/eslint/run.mjs`, using the ESLint class with `overrideConfigFile: true` and the trusted config. File list arrives on stdin | Ours: 0 completed, anything else failed |
| Gitleaks | `gitleaks dir . --config <ours> --redact=100 --exit-code 42 --ignore-gitleaks-allow --report-format sarif --report-path <scan folder>`, run from the workspace | 42 on every healthy run, because of the planted secret below. 0 means the scan missed it: `failed`. **1 means an error**, but with the default settings it also means leaks†, which is why 42 is set |
| OSV-Scanner | `osv-scanner scan source --config <ours> --no-call-analysis=go --no-resolve --format json` with one `--lockfile` per file from our inventory. Split into batches below 24,000 characters, because Windows limits a command line to about 32,000 | 0 none, 1 vulnerabilities, 127 error, 128 no packages† |

**Ruff.** Select `E9`, `F` and `B`, without `B008` (wrong for FastAPI) and without `F401` in `__init__.py`. Lint `.py` and `.pyi` only; report notebooks as not covered.

**ESLint.** Do not use the CLI with `--format json`: ESLint looks for a formatter package starting from the working directory before its built-in one†, so a repository could supply code that runs. The runner outputs only path, rule, position, message, fatal flag and suppressed count, never the `source` or `output` fields, which contain whole files.
- Parse all JS and TS with the typescript-eslint parser, without type information, so no `tsconfig.json` is read. Check that ESLint, typescript-eslint and TypeScript versions are compatible before pinning.
- Start from ESLint's recommended rules. Turn off `no-undef`, since we cannot know the runtime globals. Turn off the core `no-unused-vars` and use the typescript-eslint version.
- A comment such as `/* eslint no-unused-vars: off */` changes our rules, unlike a suppression. Lint files that contain one in a second pass with inline configuration disabled.
- Pass literal file names, not globs (check for `globInputPaths: false`).
- Keep a message only if its rule is in our config or it is a fatal parse error. This removes noise from comments that refer to plugins we do not load.
- Two fixtures must give zero findings: a JSX component imported and used only in markup, and a valid file at `app/[slug]/page.tsx`, whose name looks like a glob. Compare returned files with requested files.

**Gitleaks.** Our config extends the built-in rules. It does not list the files it read, so prove that it worked: before each run, write one extra file with a random name and a fake secret, assembled at run time, into the workspace root. If that secret is not reported, the check is `failed`. Remove it from the results and counts. This proves the scanner and its rules ran, not that it read every file, so also treat any skipped-file or read-error warning in its log as `partial`, and say in the check's detail that Gitleaks does not list the files it reads. Files that the pinned config skips are not eligible.

Three traps:
- A `.gitleaksignore` in the scanned folder is always loaded, even with `--gitleaks-ignore-path` set†. That is why intake withholds it.
- The SARIF snippet field holds the secret unless redaction is on†. Even with redaction on, never read the snippet.
- The built-in config skips lockfiles, images and some vendored paths†. State this in the check's detail, along with "current commit only; earlier commits and archives were not searched".

**OSV-Scanner.** Supported files: `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock`, `pylock.toml`, `requirements.txt`†.
- Pass relative paths with an explicit prefix (`:package-lock.json`, or `requirements.txt:requirements/dev.txt`†). A Windows drive colon would otherwise be read as a parser name.
- Match each manifest to a supported lockfile in its own folder, or in a parent folder only if that lockfile's workspace includes the project. If dependencies exist but none has resolved versions, the check is `unavailable` with reason `no_resolved_versions`. If only some projects are covered, a batch fails, or `requirements.txt` has unpinned lines, it is `partial` and names each uncovered project. One locked project must not hide an unlocked one.
- Coverage proof: ask for all packages in the output, not only vulnerable ones (check for `--all-packages`). A lockfile that declares packages but is missing from the output was not analysed.
- Merge aliases into one finding per package version and advisory, and show the fixed version when published. No published severity is stored as `unrated`, not guessed.
- Exit 128 after we passed lockfiles is `not_applicable` if the manifests declare no dependencies, otherwise `failed`.
- The check sends package names and versions to osv.dev. Say so in its detail.

**README** (built in). Find it as GitHub does: `.github`, root, `docs`, case-insensitively. This check is always eligible, and a missing README is one finding. For Markdown, look for purpose, setup, usage and license using a list of heading synonyms. Expect setup only if a manifest exists, and configuration only if the code or an example file shows environment settings. A LICENSE file satisfies license. For a README in another format, or mostly in non-Latin script, check presence only and return `partial` with that reason.

**Links** (built in). Check relative links, images and anchors in every tracked, non-vendored Markdown file, using a real Markdown parser so that code blocks are ignored.
- Resolve paths against the Git tree listing, case-sensitively. The Windows file system would accept `Docs/Guide.md` for `docs/guide.md`, a link that is broken on GitHub.
- A link to an existing file that we did not write is valid.
- Generate anchors with GitHub's heading rules, including `-1` suffixes for duplicates, and accept explicit HTML `id` and `name` anchors.
- Do not report `#L10` line anchors, links into submodules, or links such as `../../issues` that lead to GitHub pages. External URLs are counted as "not checked in this version", never as valid.

**SARIF** goes through one parser: size cap, schema tolerance for missing fields, percent-decoded and absolute `file:///` URIs mapped back to an inventory path. A result pointing outside the inventory is dropped and makes the check `partial`. A tool execution error reported inside SARIF also makes it `partial`. Copy only allowlisted fields. Do not take severity from SARIF.

## 7. Findings

Fields: scan, check, category, `rule_id` (such as `ruff:F401`), title, severity (`critical, high, unrated, medium, low, info`, in display order), confidence (`high, medium, low`), path, start and end line (nullable), message, remediation, help URL, excerpt or the reason it is missing, `details` (package, version, advisory IDs, fixed version), `detections` (list of tool, version and rule), validation status (`detected`), `group_key`, fingerprint.

`group_key` is check, rule ID and severity; for vulnerabilities also ecosystem, package, version and advisory; for README findings also the section. Never build it from a message.

Severity comes from one table in `rules.py`:

| Kind | Severity |
|---|---|
| Provider-specific secret or private key | critical; medium with low confidence under test, example or docs paths |
| Generic secret pattern | medium, medium confidence |
| Vulnerable dependency | from the CVSS score: 9+ critical, 7+ high, 4+ medium, otherwise low |
| Syntax error, undefined name, likely bug, missing README | medium |
| Unused code, missing README section, broken link | low |

Lint is never high or critical. Those levels lose their meaning if style shares them.

**Redaction.** Raw secret values must not reach the database, logs, API or page. Excerpts are the obvious danger: a Ruff finding on `password = "…"` would copy the secret even though Gitleaks hid its own. Messages, link targets, file names and repository descriptions can carry one too.

1. Adapters return raw findings, held only in memory.
2. After all checks finish, build a set of withheld lines from every Gitleaks result, using whole lines from start to end. Gitleaks misses weak values such as `password = "hunter2"`, so also withhold every line that assigns a string literal to a name containing password, passwd, secret, token, credential, or api key in any common spelling. This only hides excerpts; it does not create findings.
3. `redact.finalize()` is the only constructor of `SafeFinding`, and `db.py` accepts only `SafeFinding`. Withheld lines become `[line withheld: possible secret]`. If the flagged line itself is withheld, replace the tool's message with the rule title. Strip credentials, query strings and fragments from stored link targets. Using the line and column Gitleaks reports, read each secret's value into memory and withhold it wherever else it appears. Pass every stored string through the same patterns, including a requested branch name before its first write; on a match, store a placeholder, and omit the GitHub link if the path is affected.
4. Secret findings store path, lines and rule only, with no excerpt. Never store a hash of a secret either: a short secret can be recovered from its hash by guessing. The remediation text says to revoke and replace the credential first; deleting it from the code is not enough, because Git history keeps it.
5. **Store excerpts and tool messages only if the secret check ended in `passed`, `findings`, or `partial` solely because intake skipped files.** Otherwise we do not know which lines are unsafe: store no excerpts from any check, use rule titles as messages, and explain the omission on the page.

An excerpt is the flagged lines (at most 10) with 2 lines either side, each cut at 240 characters. Show control, zero-width and bidirectional characters as visible escapes.

**Fingerprint.** SHA-256 of the UTF-8 JSON array `["fp1", rule_id, path, context, occurrence]`, computed after redaction.
- `context` is the flagged lines (first 5) plus the nearest non-blank line before and after, whitespace runs collapsed to one space, withheld lines as their placeholder. Including neighbours means editing next to a finding can make it look new. That is the safer error: the alternative lets a later dismissal hide a different problem with an identical line.
- `occurrence` is the 0-based position among identical tuples in line order.
- For vulnerabilities, `context` is ecosystem, package name and one canonical advisory ID (lowest CVE, else lowest GHSA, else lowest ID), without the version.
- For links it is the target after redaction; for README findings, the section name.
- If excerpts were withheld for the whole scan under rule 5, store null and `comparable: false` on the scan.

Store at most 10,000 findings per check: highest severity first, then rule, path and line. Count the true total before cutting. When a list was cut, the page says "Showing 10,000 of 14,212 problems. Search covers these 10,000."

## 8. Storage and API

SQLite in WAL mode, with `foreign_keys=ON`, `busy_timeout=5000` and `secure_delete=ON` set on every connection, and one connection per thread.

- `repository`: id, owner, name, unique case-insensitive key, created_at
- `scan`: id, repository_id, requested_ref, branch, commit_sha, state, stage, cancel_requested, error_code, error_message, timestamps, app and ruleset version, comparable, source_deleted, metadata JSON, inventory JSON (language totals, exclusion counts by reason with up to 200 example paths each)
- `check_run`: scan_id, key, category, tool, tool_version, status, reason_code, reason, eligible, analysed, finding_count, suppressed_count, exit_code, duration_ms; unique on scan and key
- `finding`: the fields in section 7, indexed on (scan_id, severity rank) and on fingerprint

Deleting a repository cascades to everything below it.

| Endpoint | Behaviour |
|---|---|
| `POST /api/scans` `{"url"}` | 202 with the scan. If the same repository and `requested_ref` already has an active scan, 200 with that scan; another branch gets its own scan. Enforce this in one transaction. 429 when 10 are queued |
| `GET /api/scans/{id}` | Everything above the findings list: repository, state, stage, checks, counts, inventory, verdict |
| `GET /api/scans/{id}/groups` | Filters `check`, `category`, `severity`, `q`, plus `limit` (up to 100) and `offset`. One page of groups (key, title, severity, count, file count), with `detected_total`, `stored_total` and `filtered_total` |
| `GET /api/scans/{id}/findings` | The same filters plus `group`. One page of places, so opening a group loads only that group |
| `POST /api/scans/{id}/cancel` | As in section 4 |
| `GET /api/repositories` | Each repository with its latest scan |
| `DELETE /api/repositories/{id}` | 204, or 409 `scan_active` |
| `GET /api/status` | Each tool: found, version, reason |

The list of repositories is not a History feature. Without it, data from a closed tab could never be found or deleted.

Errors always have the shape `{"error": {"code", "message"}}`, with a message written for the user. Unexpected errors return a generic message and a log reference, never a stack trace.

`summary.py` writes the verdict, so that the page and a later GitHub Action cannot disagree. First sentence: the number of critical and high problems; if there are none, the total; if that is zero, the "No findings" text in section 9. Second sentence, whenever any check is a gap: how many checks could not run and how many were incomplete. If no check produced a usable result, the whole verdict is "No check produced a usable result." A `not_applicable` check is neither a success nor a gap. Test the verdict for every combination of statuses.

**A localhost server is still reachable from any website the user visits.** Bind to 127.0.0.1 only. Reject any request whose Host is not `127.0.0.1:8765` or `localhost:8765`, which stops DNS rebinding. Require an `X-RepoDoctor: 1` header on POST and DELETE and send no CORS headers, which stops cross-site requests. The Vite development proxy rewrites Host and Origin, so the backend needs no development exception. Send a Content-Security-Policy that allows only this origin.

## 9. Interface

**One page. No sidebar, tab bar, routes, modal report or settings screen.** The address is `/`, or `/?scan=<id>` with filters in the query string, so refresh and Back work. Detail opens in place, at most two levels deep.

```
RepoDoctor   [ https://github.com/owner/repo            ] [ Scan ]
────────────────────────────────────────────────────────────────────
owner/repo    main · a1b2c3d · 22 Dec 2026, 14:05 · 48 s     Scan again   Remove
Python 71%, TypeScript 24%, other 5% · 412 files · 9 files not checked ▸

2 critical problems found. 1 of 6 checks could not run and 1 was incomplete.

What was checked
Code quality    Python code         Ruff 0.x         14 problems      212 of 212 files
                JS and TS code      ESLint 9.x       Partly checked   96 of 98 files  ▸
Security        Secrets             Gitleaks 8.x     2 problems       this commit only ▸
Dependencies    Vulnerabilities     OSV-Scanner 2.x  ▨ Not checked    no lockfile     ▸
Documentation   README              built in         No problems      1 of 1 file
                Links               built in         3 problems       18 of 18 files

Problems 19     [ Search ]   [ All categories ]   [ All severities ]
Critical   Possible AWS access key                      2 places           ▸
Medium     Undefined name                               1 place            ▸
Low        Unused import                                12 places, 7 files ▸
…
```

Reading order: which code, the verdict, how far to trust the verdict, the problems. Coverage sits above the problems because "no problems" means nothing until the reader knows what ran.

**Fit.** At 1366 × 768 the finished report shows, without scrolling, the repository line, the verdict, all six check rows, the filters and at least three problem groups. After a scan starts, the URL field stays in the slim header. The filter row sticks to the top while the problem list scrolls. Long paths wrap without moving the severity or count columns. The RepoDoctor name returns to the start state.

**Detail.** The result in a check row is a link that filters the problem list to that check and moves focus there. A row in the check table opens to show the reason, tool limits, skipped files and duration. A problem row opens to show, once per group, why it matters and what to do, followed by its places. A place opens to show the excerpt with line numbers, tool and rule, confidence, and a link to that line on GitHub at the scanned commit. Grouping keeps a repository with 5,000 unused imports readable: one row, not 5,000. Load places 50 at a time with a "Show 50 more" button, keeping open rows and scroll position. "Close all" appears once two or more rows are open.

**States**

| State | What the page shows |
|---|---|
| Start | URL field with focus, one sentence on what the app does, "Scan only repositories you own or trust. Code is downloaded from GitHub and checked on this computer. Package names and versions are sent to osv.dev.", any missing tools by name, and the 8 most recent repositories, each with Open and Remove. "Show more" reveals the rest, so all stored data can be found and removed |
| Queued | "Waiting for another scan to finish." and Cancel |
| Running | The report layout immediately, with the check table filling in live, current stage, elapsed time and Cancel. No percentage, since we do not know one |
| Finished with gaps | The gap is in the verdict sentence, not only in the table |
| Failed | What happened, why if known, and one next step. The URL stays in the field |
| Cancelled | "Scan cancelled. No results were saved." and Scan again |
| No findings, no gaps | "No problems found by the 5 checks that apply." (use the real number) Then: "These checks cannot prove the code is free of defects." |
| No findings, with gaps | "No problems found in what was checked. Checking was incomplete." Then the gap sentence |
| No filter match | "No problems match these filters." and Clear filters |
| Backend stopped | "RepoDoctor is not responding. Check that it is still running." Keep the last data visible and keep retrying |

Poll once a second while a scan is active and stop when it ends.

**Copy.** Plain English, sentence case, active voice, short sentences. Name the thing and the action. Never call a repository healthy, safe, secure or clean, and show no score or grade. Do not write "Oops", "successfully" or exclamation marks. Say "Possible secret", because Gitleaks matches patterns. Buttons say what they do: "Remove repository and its results".

**Visual direction: a laboratory report.** It is a sheet of measurements, where "not measured" is itself a result. Ruled rows, aligned columns, tabular figures, and generous space around the verdict, which is the only large text.
- Signature detail: any result that is a gap (`partial`, `unavailable`, `failed`, `timed_out`) has a fine diagonal hatch behind its label. Hatching appears nowhere else, so gaps are visible at a glance and without colour.
- Type: Atkinson Hyperlegible Next for text and Atkinson Hyperlegible Mono for paths, hashes, rules and code. They were drawn to separate `l`, `I`, `1`, `O` and `0`, which matters in hashes and rule IDs. Bundle both from Fontsource (open licence); never load fonts from the network. Verdict 28/34, body 16/24, table 14/20, code 13/20.
- One column, at most 1,040 px. 4 px spacing grid. Corners at most 4 px. Hairline rules instead of cards, no shadows.
- Follow the system's light or dark setting. All text colours below exceed 4.5:1 on both backgrounds.

| Token | Light | Dark |
|---|---|---|
| page / surface | `#EEF3F1` / `#FFFFFF` | `#0F1614` / `#17201D` |
| ink / muted | `#16211D` / `#52625B` | `#E6ECE9` / `#A0AFA9` |
| hairline / control border | `#C9D3CF` / `#7C8B85` | `#2C3834` / `#71827B` |
| action, link, focus | `#0A6650` | `#63C9AC` |
| critical / high | `#9E1239` / `#A8400B` | `#FF93A8` / `#FFA878` |
| medium / low | `#7A5700` / `#355C78` | `#E6BE58` / `#9CC0DC` |

Colour appears only on severity words, links and the main button. Do not add gradients, glows, score rings, rows of statistic cards, decorative icons, emoji, medical imagery or pill badges.

**Accessibility.** WCAG 2.2 AA. The check list is a real table with headers. Disclosures are real buttons with `aria-expanded`. Everything works by keyboard with a visible focus ring and no custom shortcuts. A polite live region announces stage changes and completion, not every poll. Polling never moves focus, scroll position or an open row. Removal uses a native `<dialog>` that names the repository and returns focus on close. Respect reduced motion.

**Narrow screens.** Below 640 px each table row becomes a labelled block. At 320 px there is no horizontal page scroll; only excerpts scroll, inside their own box.

Repository text is untrusted: render it as text, never as HTML or Markdown.

## 10. Tests

Fake scanners and stubbed responses exist only under `tests/`. The app has no demo mode, sample report or simulated fallback: a missing scanner is shown as `unavailable`.

Build fixture repositories during the test run with Git plumbing commands, because Windows cannot check out some of the needed entries. Assemble fake secrets from fragments at run time, so that no secret-shaped string is committed. Tests replace the remote through a constructor argument, not through a setting, environment variable or API field, so production code can only reach GitHub.

**Intake:** each row of the tree entry table; URL cases including embedded credentials, a look-alike host, an encoded slash and a leading `-`; an empty repository; each limit; a `.gitattributes` with `export-ignore` (the files must still be scanned) and with an LFS filter (nothing is downloaded). Test `..` directly on the path validator if Git refuses to create such a tree.

**Hostile config:** a repository with its own `ruff.toml`, `eslint.config.js`, `node_modules/eslint-formatter-json`, `.gitleaks.toml`, `.gitleaksignore` (and, in a second fixture, only `.GITLEAKSIGNORE`), `osv-scanner.toml`, `.gitignore` and an inline ESLint rule change, each trying to hide a seeded defect, with every script written to create a marker file if executed. All defects must be reported and no marker file may exist.

**Fake scanners:** one Python script with modes for clean, findings, crash, undocumented exit code, empty output with exit 0, truncated SARIF, SARIF path outside the workspace, endless output, hang, and a hang that starts a grandchild. For each, assert the exact check status and that the other checks still finish. For the hang modes, assert that no process from the job survives.

**Lifecycle:** cancel while queued, fetching, checking and finalizing; restart after killing the backend mid-scan; two submissions of the same repository; the scan deadline; a workspace file held open during cleanup.

**Secret canary:** scan a fixture whose fake secret also sits on a line that Ruff flags, in a broken link's query string and in a file name. Search the raw bytes of the database and its WAL, all logs, every API response and the rendered page. Zero matches. Repeat with Gitleaks missing and with Gitleaks crashing.

**Accuracy:** seeded defects with a list of expected results. Print true positives, false positives and misses per check. Targets: at least 90% precision for critical and high, at least 80% recall. Precision is true positives divided by all reported findings; recall is seeded defects found divided by all seeded defects the enabled rules claim to cover. State the counts beside each percentage, and report a zero denominator as "not measured".

**Fingerprints:** stable when lines are added elsewhere in the file and when indentation changes; distinct for identical repeated lines.

**API guards:** wrong Host, missing header, cross-origin preflight.

**Browser:** Playwright using the installed Edge (`channel: 'msedge'`†), so no browser is downloaded. Cover start, running, finished with gaps, zero findings, failed, cancelled, and 5,000 findings in one group; keyboard-only use; an automated accessibility check; widths of 320, 768 and 1366 px in light and dark, including the 1366 × 768 fit rule with long names and incomplete checks. Take screenshots and look at them. Compare each with section 9 and fix what is wrong before reporting.

Real scanners run in the integration tests. If one is missing, that test must report as skipped, never as passed.

## 11. Not in this phase

Do not build, stub, mention in the interface, or create empty tables for: dismissals, scan comparison, history, an overall score, AI, sign-in, private repositories, fixes, webhooks, external link checking, or more scanners.

They fit later without a rewrite: a new scanner is one file in `checks/` plus severity entries; dismissals are one table keyed by repository and fingerprint; comparison is a query over fingerprints of `comparable` scans; merging overlapping findings appends to `detections`; the GitHub Action calls `pipeline.py`. If you find yourself adding anything else for the future, leave it out.

RepoDoctor must not be hosted, exposed on the network, or used for other people's repositories until isolated workers exist. Job Objects limit accidents; they are not a sandbox. Say this in the README.

## 12. Checkpoints

0. **Setup.** Inspect the environment, ask for the section 2 decisions, install what was approved, and record exact tool versions. Run each scanner by hand on a tiny sample and compare its flags, exit codes and output with section 6. Show the differences. Also prove, from the user's own terminal and from Claude Code, that a suspended process can be put in a Job Object, resumed, and killed together with a grandchild. The process design depends on it.
1. **Engine.** Intake, process runner, lifecycle, storage, redaction and API, driven by fake scanners. Intake, lifecycle, fake-scanner and guard tests pass. End with one thin real slice: submit a public repository, run the real Ruff on it, and show the stored result on an unstyled page. This exposes wrong assumptions before five more adapters depend on them.
2. **Checks.** All six adapters. Hostile config, secret canary, fingerprint and accuracy tests pass.
3. **Page.** Every state in section 9, with browser tests and reviewed screenshots.
4. **Live test.** Ten approved public repositories, varied: Python, JavaScript, TypeScript with React, mixed, documentation only, no supported language, a non-English README, an outdated lockfile, one near 50 MB, one empty. Report a table with duration, each check's status and finding counts. Judge by hand every critical and high finding and up to 20 others per repository, and list the false alarms. If a rule is mostly wrong, disable it, record the reason in the ruleset and rerun.

**Phase 1 is finished when** all tests pass, repositories up to 50 MB finish or clearly time out within 5 minutes, all ten live scans account for every check with no unexplained status, no workspace or child process remains, and the README explains how to start the app, what it sends to the network, where it stores data, how to delete it, and its known limits, including that a secret Gitleaks does not recognise can still appear in an excerpt. Then stop and report the measured results, including any missed target. Do not adjust a target to match a result. End the report with the files most worth an independent review by Codex: intake, process runner, redaction, lifecycle and status rules.
