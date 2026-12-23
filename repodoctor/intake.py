"""Bring one commit to disk without a checkout, treating every path and byte as hostile.

Git only ever runs against a bare repository. We read the tree and the blobs ourselves, so
hooks, filters, LFS downloads, submodules, symlinks and line-ending conversion never happen.
"""

from __future__ import annotations

import base64
import errno
import hashlib
import os
import re
import shutil
import zlib
from collections import Counter
from collections.abc import Callable, Iterator
from pathlib import Path

import httpx

from . import github_url, inventory, key, limits, process
from .models import Commit, FileEntry, Inventory, ScanError, Target

_SHA = re.compile(r"[0-9a-f]{40}")
_RESERVED = re.compile(r"(con|prn|aux|nul|conin\$|conout\$|(com|lpt)[0-9\u00b9\u00b2\u00b3])\s*(\.|$)", re.I)
_INVALID = re.compile(r'[<>:"|?*\\\x00-\x1f]')
_LFS = b"version https://git-lfs.github.com/spec/"
# Besides source code: files that some check would read if they were not, for example, UTF-16
_TEXT = (".md", ".txt", ".json", ".toml", ".yaml", ".yml", ".lock", ".cfg", ".ini", ".env")
_HEAD = 8192


class GitHub:
    """The only remote production code can reach. Tests pass a different object."""

    protocol = "https"

    def url(self, target: Target) -> str:
        return github_url.clone_url(target)

    def key(self) -> str | None:
        return key.read()

    def metadata(self, target: Target, key_used: str | None = None) -> dict | None:
        """Description, visibility, licence and archived flag. None when GitHub does not say."""
        try:
            # trust_env=False: never pick up stored credentials for this request.
            with httpx.Client(trust_env=False, timeout=limits.METADATA_TIMEOUT, follow_redirects=True) as client:
                reply = client.get(f"https://api.github.com/repos/{target.owner}/{target.repo}", headers=key.headers(key_used))
            if reply.status_code != 200:
                return None
            data = reply.json()
            licence = data.get("license")
            return {
                "description": str(data.get("description") or ""),
                "visibility": str(data.get("visibility") or ""),
                "license": str((licence or {}).get("spdx_id") or ""),
                "archived": data.get("archived") is True,
            }
        except (httpx.HTTPError, ValueError, AttributeError):
            return None


class Git:
    """Runs git with nothing of the user's: no config, no prompts, and no credentials but the key for a private repository."""

    def __init__(self, exe: Path, folder: Path, protocol: str, find_key: Callable[[], str | None] = lambda: None):
        self.folder, self.repo = folder, folder / "git"
        self.key: str | None = None  # only once it is needed
        self._find_key, self._auth = find_key, {}
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "template").mkdir(exist_ok=True)
        (folder / "gitconfig").write_text("")
        self.env = process.clean_env(folder / "home", {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": str(folder / "gitconfig"),
            "GIT_TERMINAL_PROMPT": "0",
            "GCM_INTERACTIVE": "never",
            "GIT_ALLOW_PROTOCOL": protocol,
            "GIT_NO_REPLACE_OBJECTS": "1",
            # Never read the settings of a repository that happens to contain our folder.
            "GIT_CEILING_DIRECTORIES": str(folder.parent.resolve()),
        })
        self.base = [
            exe, "-c", "credential.helper=", "-c", "http.sslBackend=schannel",
            "-c", "init.defaultBranch=main", "-c", "gc.auto=0", "-c", "maintenance.auto=false",
            # Git unpacks everything while it downloads. These keep it to one pack file instead of thousands of
            # loose ones, stream large files, and stop one small pack from filling the memory.
            "-c", "fetch.unpackLimit=1", "-c", "core.bigFileThreshold=1m",
            "-c", "pack.threads=1", "-c", "core.deltaBaseCacheLimit=8m",
        ]

    def sign_in(self, url: str) -> bool:
        """Use the user's key for this address from now on. False when there is none, or when it was used already."""
        if self.key or not (found := self._find_key()):
            return False
        self.key = found
        # Not on the command line, which other programs can see, and not in a file. Not in self.env either:
        # the processes that open the repository's files get that one.
        self._auth = {
            "GIT_CONFIG_COUNT": "2", "GIT_CONFIG_KEY_0": f"http.{url}.extraHeader",
            "GIT_CONFIG_VALUE_0": "Authorization: Basic " + base64.b64encode(f"x-access-token:{found}".encode()).decode(),
            # Git would send the header to the new address too.
            "GIT_CONFIG_KEY_1": "http.followRedirects", "GIT_CONFIG_VALUE_1": "false",
        }
        return True

    def run(self, name: str, *args: str, cancel: process.Cancel, watch: Callable[[], bool] | None = None):
        return process.run(
            [*self.base, *args], cwd=self.folder, env={**self.env, **self._auth},
            out_dir=self.folder / "out", name=name, cancel=cancel, watch=watch,
        )

    def stream(self, *args: str, cancel: process.Cancel):
        return process.stream(
            [*self.base, "--git-dir", str(self.repo), *args], cwd=self.folder, env=self.env, cancel=cancel
        )


def stopped(outcome: str) -> ScanError | None:
    """The error when Git broke one of the limits of a process, or None for another reason."""
    if outcome == "disk_limit":
        return ScanError("disk_full", "The disk is almost full, so the scan was stopped. Free some space and try again.")
    if outcome in ("memory_limit", "cpu_limit"):
        what = "memory" if outcome == "memory_limit" else "processor time"
        return ScanError("resource_limit", f"Git needed more {what} for this repository than RepoDoctor allows. "
                         "It can be very large, or it was made to exhaust the programs that open it.")
    return None


def _explain(result: process.Result, cancel: process.Cancel, key_used: bool) -> ScanError:
    """Turn a failed network command into an error the user can act on. Never quotes git."""
    cancel.check()
    if result.outcome == "timed_out":
        return ScanError("network_timeout", "GitHub took too long to answer. Try again in a few minutes.")
    if limit := stopped(result.outcome):
        return limit
    if result.outcome != "exited":
        return ScanError("git_failed", "Git could not be run.")
    text = result.stderr.read_bytes()[:20_000].lower()
    refused = any(s in text for s in (b"could not read username", b"authentication failed"))
    if key_used and refused:
        return ScanError("key_refused", "This repository is not public, and GitHub no longer accepts your key. "
                         "It may have expired. Add a new one on the start page.")
    if key_used and (b"repository not found" in text or b"error: 403" in text):
        return ScanError("not_found_or_private", "GitHub has no public repository at this address, and your key cannot open it. "
                         "Check the address, and whether you chose this repository for the key on GitHub.")
    if key_used and b"error: 30" in text:
        return ScanError("repository_moved", "This repository has a new address on GitHub. Open it there, and copy the new address.")
    if refused or b"repository not found" in text:
        return ScanError("not_found_or_private", "GitHub has no public repository at this address. If it is private, "
                         "add a key on the start page. Otherwise, it may be renamed or deleted.")
    return ScanError("network_error", "GitHub could not be reached. Check your internet connection.")


def resolve(git: Git, url: str, ref: str | None, cancel: process.Cancel) -> Commit:
    """Without the user's key first, so GitHub sees the key only for a repository that is not public."""
    try:
        return _resolve(git, url, ref, cancel)
    except ScanError as exc:
        if exc.code != "not_found_or_private" or not git.sign_in(url):
            raise
        return _resolve(git, url, ref, cancel)


def _resolve(git: Git, url: str, ref: str | None, cancel: process.Cancel) -> Commit:
    wanted = ["HEAD"] if ref is None else ["HEAD", f"refs/heads/{ref}"]
    result = git.run("resolve", "ls-remote", "--symref", url, *wanted,
                     cancel=cancel.within(limits.RESOLVE_TIMEOUT))
    if result.outcome != "exited" or result.exit_code != 0:
        raise _explain(result, cancel, git.key is not None)
    head, refs = None, {}
    for line in result.stdout.read_text("utf-8", "replace").splitlines():
        value, _, name = line.partition("\t")
        if name == "HEAD" and value.startswith("ref: refs/heads/"):
            head = value.removeprefix("ref: refs/heads/")
        elif _SHA.fullmatch(value):
            refs[name] = value
    if not refs:
        heads = git.run("heads", "ls-remote", "--heads", url, cancel=cancel.within(limits.RESOLVE_TIMEOUT))
        if heads.outcome != "exited" or heads.exit_code != 0:
            raise _explain(heads, cancel, git.key is not None)
        if not heads.stdout.stat().st_size:
            raise ScanError("no_commits", "This repository has no commits yet, so there is nothing to scan.")
        if ref is None:
            raise ScanError("branch_not_found", "The default branch of this repository does not exist. "
                            "Add a branch to the address, such as /tree/main.")
    name = "HEAD" if ref is None else f"refs/heads/{ref}"
    if name not in refs:
        raise ScanError("branch_not_found", "This repository has no branch with that name.")
    return Commit(ref or head or "HEAD", refs[name])


def fetch(git: Git, url: str, ref: str | None, commit: Commit, cancel: process.Cancel) -> Commit:
    """Fetch exactly one commit. If it vanished since resolve (a force push), resolve again once."""
    if shutil.disk_usage(git.folder).free < limits.MIN_FREE_DISK:
        raise ScanError("disk_full", f"Less than {limits.MIN_FREE_DISK // limits.MB:,} MB of disk space is free. "
                        "Free some space and try again.")
    done = git.run("init", "init", "--bare", f"--template={git.folder / 'template'}", str(git.repo),
                   cancel=cancel.within(limits.RESOLVE_TIMEOUT))
    if done.outcome != "exited" or done.exit_code != 0:
        cancel.check()
        raise ScanError("git_failed", "Git could not be run.")
    step = cancel.within(limits.FETCH_TIMEOUT)
    size = 0

    def too_big() -> bool:
        nonlocal size
        size = folder_size(git.repo)
        return size > limits.FETCH_MAX_DISK

    for attempt in (1, 2):
        result = git.run(
            f"fetch{attempt}", "--git-dir", str(git.repo), "fetch", "--depth=1", "--no-tags",
            "--no-recurse-submodules", "--no-auto-maintenance", url, commit.sha, cancel=step, watch=too_big,
        )
        if (result.outcome == "exited" and too_big()) or (result.outcome == "output_limit" and size):
            raise _too_large("The download", size, limits.FETCH_MAX_DISK)
        if result.outcome == "exited" and result.exit_code == 0:
            return commit
        if attempt == 1 and result.outcome == "exited" and b"not our ref" in result.stderr.read_bytes():
            commit = resolve(git, url, ref, cancel)
            continue
        break
    raise _explain(result, cancel, git.key is not None)


def fetch_history(git: Git, url: str, sha: str, cancel: process.Cancel) -> tuple[list[str], bool]:
    """Download the versions before this commit. Returns them newest first, with this one, and whether these are all."""
    def too_big() -> bool:
        return folder_size(git.repo) > limits.FETCH_MAX_DISK

    done = git.run("history", "--git-dir", str(git.repo), "fetch", f"--depth={limits.HISTORY_COMMITS}", "--no-tags",
                   "--no-recurse-submodules", "--no-auto-maintenance", url, sha, cancel=cancel, watch=too_big)
    if done.outcome == "output_limit" or done.outcome == "exited" and too_big():
        raise ScanError("history_too_large", f"The old versions need more than {limits.FETCH_MAX_DISK // limits.MB} MB, "
                        "so they were not checked.")
    if done.outcome != "exited" or done.exit_code != 0:
        raise _explain(done, cancel, git.key is not None)
    listed = git.run("versions", "--git-dir", str(git.repo), "rev-list", sha, cancel=cancel)
    versions = listed.stdout.read_text("ascii").split() if listed.outcome == "exited" and listed.exit_code == 0 else []
    if not versions:
        cancel.check()
        raise ScanError("git_failed", "Git could not list the old versions.")
    return versions, not (git.repo / "shallow").exists()


def add_commit(git: Git, name: str, content: bytes) -> str:
    """Write a commit with one file and no parent into our own copy, dated 1970."""
    def add(kind: str, data: bytes) -> str:
        raw = f"{kind} {len(data)}".encode() + b"\0" + data
        oid = hashlib.sha1(raw, usedforsecurity=False).hexdigest()
        path = git.repo / "objects" / oid[:2] / oid[2:]
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(zlib.compress(raw))
        return oid

    tree = add("tree", b"100644 " + name.encode() + b"\0" + bytes.fromhex(add("blob", content)))
    who = "RepoDoctor <> 0 +0000"
    return add("commit", f"tree {tree}\nauthor {who}\ncommitter {who}\n\nplanted\n".encode())


def folder_size(folder: Path) -> int:
    total = 0
    for root, _, names in os.walk(folder):
        for name in names:
            try:
                total += os.stat(os.path.join(root, name)).st_size
            except OSError:
                pass  # git renames temporary files while we look
    return total


def _too_large(what: str, value: int, limit: int) -> ScanError:
    return ScanError(
        "repository_too_large",
        f"{what} is {value / limits.MB:,.0f} MB. RepoDoctor scans up to {limit / limits.MB:,.0f} MB.",
    )


def _tree(git: Git, sha: str, cancel: process.Cancel) -> Iterator[tuple[str, str, int, bytes]]:
    """(mode, object id, size, raw path) for every entry, read as a stream."""
    with git.stream("ls-tree", "-r", "-l", "-z", "--full-tree", sha, cancel=cancel) as s:
        rest, count = b"", 0
        while chunk := s.stdout.read1(1 << 16):
            s.check()
            *items, rest = (rest + chunk).split(b"\0")
            if any(len(item) > limits.MAX_TREE_PATH_BYTES for item in (*items, rest)):
                raise ScanError("invalid_tree", "This repository contains a path that is too long to read.")
            for item in items:
                count += 1
                if count > limits.MAX_TREE_ENTRIES:
                    raise ScanError(
                        "repository_too_large",
                        f"This repository has more than {limits.MAX_TREE_ENTRIES:,} files, "
                        "which is the most RepoDoctor scans.",
                    )
                meta, _, path = item.partition(b"\t")
                mode, _, oid, size = meta.decode("ascii").split()
                yield mode, oid, 0 if size == "-" else int(size), path
        s.check()
        if rest or s.finish() != 0:
            raise ScanError("git_failed", "Git could not list the files of this commit.")


class PathRules:
    """Decides, in the order of the table in BUILD_PROMPT section 5, which paths may be written."""

    def __init__(self, root: Path):
        self.root = root
        self.files: set[str] = set()
        self.folders: set[str] = set()

    def reason(self, mode: str, path: str, valid_utf8: bool) -> str | None:
        parts = path.split("/")
        # Windows ignores case, so compare protected names the same way.
        folded = [p.casefold() for p in parts]
        if mode == "120000":
            return "symlink"
        if mode == "160000":
            return "submodule"
        if "node_modules" in folded[:-1]:
            return "vendored"
        if folded == [".gitleaksignore"]:
            return "scanner_control_file"
        if any(p in ("", ".", "..") for p in parts) or not {".git", "git~1"}.isdisjoint(folded):
            return "unsafe_path"
        if not valid_utf8 or any(
            _INVALID.search(p) or p[-1] in ". " or _RESERVED.match(p) for p in parts
        ):
            return "not_valid_on_windows"
        # Before the parents are listed: a tree of a few KB can hold paths with thousands of folders.
        if len(str(self.root / path).encode("utf-16-le")) // 2 > limits.MAX_DEST_PATH:
            return "path_too_long"
        full = "/".join(folded)
        parents = {"/".join(folded[:i]) for i in range(1, len(folded))}
        if full in self.files or full in self.folders or not parents.isdisjoint(self.files):
            return "case_collision"
        self.files.add(full)
        self.folders |= parents
        return None


def write_workspace(git: Git, sha: str, root: Path, cancel: process.Cancel) -> Inventory:
    """List the tree, write the allowed files under `root`, and account for every entry."""
    root.mkdir(parents=True)
    real_root = os.path.realpath(root)
    rules = PathRules(root)
    todo: list[tuple[str, str, int]] = []
    entries: dict[str, FileEntry] = {}
    clashes: Counter[str] = Counter()
    for mode, oid, size, raw in _tree(git, sha, cancel):
        try:
            path, valid = raw.decode("utf-8"), True
        except UnicodeDecodeError:
            path, valid = raw.decode("utf-8", "backslashreplace"), False
        shown = path
        while path in entries:  # two undecodable names can look alike; keep both
            clashes[shown] += 1
            path = f"{shown}?{clashes[shown] if clashes[shown] > 1 else ''}"
        reason = rules.reason(mode, path, valid)
        if reason is None and size > limits.SAFETY_MAX_FILE:  # not even asked for: a small download can hold a huge file
            reason = "too_large"
        entries[path] = FileEntry(path, size, False, reason)
        if reason is None:
            todo.append((path, oid, size))

    written, languages, lines, safe_folders = 0, {}, {}, set()
    with git.stream("cat-file", "--batch", cancel=cancel) as s:
        for path, oid, size in todo:
            s.send(oid.encode() + b"\n")
            header = s.readline(200).split()
            if header != [oid.encode(), b"blob", str(size).encode()]:
                raise ScanError("git_failed", "Git could not read a file of this commit.")
            head = s.read_exact(min(size, _HEAD))
            limit = limits.MAX_LOCKFILE if inventory.is_lockfile(path) else limits.MAX_FILE
            reason = (
                ("not_plain_text" if inventory.language(path) or path.lower().endswith(_TEXT) else "binary")
                if b"\0" in head
                else "lfs_pointer" if head.startswith(_LFS) and size < 1024
                else "too_large" if size > limit
                else None
            )
            left = size - len(head)
            if reason:
                while left:  # cat-file sends the whole object, so read past it
                    left -= len(s.read_exact(min(left, limits.MB)))
                s.read_exact(1)
                entries[path] = FileEntry(path, size, False, reason)
                continue
            data = head + s.read_exact(left)
            s.read_exact(1)
            written += size
            if written > limits.MAX_WRITTEN:
                total = sum(size for _, _, size in todo)
                raise _too_large("This repository's content", total, limits.MAX_WRITTEN)
            if reason := _write(root, real_root, path, data, safe_folders):
                entries[path] = FileEntry(path, size, False, reason)
                continue
            generated = inventory.is_generated(path, head)
            entries[path] = FileEntry(path, size, True, "generated" if generated else None)
            if not generated and (lang := inventory.language(path)):
                lines[path] = inventory.count_lines(data)
                languages[lang] = languages.get(lang, 0) + lines[path]
        s.finish()
    return Inventory(list(entries.values()), languages, lines)


def _write(root: Path, real_root: str, path: str, data: bytes, safe_folders: set[str]) -> str | None:
    dest = root / path
    folder = str(dest.parent)
    try:
        if folder not in safe_folders:
            os.makedirs(folder, exist_ok=True)
            real = os.path.realpath(folder)
            if real != real_root and not real.startswith(real_root + os.sep):
                return "unsafe_path"
            safe_folders.add(folder)
        # "x" refuses to overwrite, so any name Windows treats as equal is caught here too.
        with open(dest, "xb") as f:
            f.write(data)
    except (FileExistsError, NotADirectoryError):
        return "case_collision"
    except OSError as exc:
        if exc.errno == errno.ENOSPC:
            raise ScanError("disk_full", "The disk is full. Free some space and try again.") from None
        return "write_failed"  # for example, blocked by antivirus
    return None
