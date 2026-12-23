"""The shape of a commit: how far its folders expand, how large its files are, where its links lead."""

from __future__ import annotations

import posixpath
import re
from bisect import bisect_left
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass

from .. import limits
from . import LIMIT, SUSPICIOUS, THREAT, Log
from .objects import ObjectError, Objects, TreeTooLarge

TREE, LINK, SUBMODULE = "040000", "120000", "160000"
MAX_TREES = 200_000  # different folders
MAX_TREE_DATA = 64 * limits.MB  # all folder lists together, about a million files
# Expanded entries for each stored one. Plain copies of one folder only get here above 4 million files.
BOMB_FACTOR = 1000
BOMB_SIZE = 1_000_000  # below this a checkout is slow, but it ends
MAX_COUNT = 10**15  # folders in folders can reach numbers with thousands of digits
MIN_REPEATS = 10
LARGE_OBJECT = 100 * limits.MB  # GitHub refuses a larger file
EMPTY_FILE, EMPTY_RATIO = 10 * limits.MB, 1000
MAX_LINK_STEPS = 1_000_000
MAX_SAME = 100  # hits of one rule, so that they cannot push out the hits of other inspectors

_DRIVE = re.compile(r"[a-z]:|//", re.I)  # a Windows drive or a network share
_SENSITIVE = re.compile(r"/+(etc|proc|sys|root)(/|$)|.*/\.(ssh|aws|gnupg)(/|$)", re.I | re.S)


@dataclass(frozen=True, slots=True)
class File:
    mode: str
    oid: str
    path: str


@dataclass(slots=True)
class _Folder:
    """What one folder expands to, folders inside it included."""

    files: int
    folders: int
    depth: int
    deepest: tuple[bytes, str] | None  # name and object id of the deepest folder inside


class _TooMuch(Exception):
    pass


def _measure(objects: Objects, root: str) -> tuple[dict[str, _Folder], int]:
    """Read every different folder once and add up what it holds. Also returns the number of stored entries."""
    done: dict[str, _Folder] = {}
    waiting: dict[str, tuple[int, list[tuple[str, int, bytes]]]] = {}
    stack, stored, data = [root], 0, 0
    while stack:
        oid = stack[-1]
        if oid in done:
            stack.pop()
        elif oid not in waiting:
            try:
                entries = objects.tree(oid)
            except TreeTooLarge:
                raise _TooMuch(stored) from None
            folders = Counter(o for mode, _, o in entries if mode == TREE)
            names = {o: name for mode, name, o in entries if mode == TREE}
            files = len(entries) - folders.total()
            stored += len(entries)
            data += sum(len(name) + 28 for _, name, _ in entries)
            waiting[oid] = files, [(o, n, names[o]) for o, n in folders.items()]
            stack += [o for o in folders if o not in done]
            if len(waiting) + len(done) > MAX_TREES or data > MAX_TREE_DATA:
                raise _TooMuch(stored)
        else:
            stack.pop()
            files, inside = waiting.pop(oid)
            count = depth = 0
            deepest = None
            for child, times, name in inside:
                sub = done[child]
                files += times * sub.files
                count += times * (1 + sub.folders)
                if sub.depth >= depth:
                    depth, deepest = sub.depth + 1, (name, child)
            done[oid] = _Folder(min(files, MAX_COUNT), min(count, MAX_COUNT), depth, deepest)
    return done, stored


def walk(objects: Objects, root_oid: str, log: Log) -> list[File]:
    """Every file, link and submodule of the commit, or nothing when there are too many to list."""
    try:
        folders, stored = _measure(objects, root_oid)
    except _TooMuch as stop:
        log.hit("file_count", LIMIT, "file-count", "Too many files",
                f"The list of files is larger than RepoDoctor reads. It stopped after {stop.args[0]:,} files and folders.",
                "Scan a smaller repository, or split this one.", entries=stop.args[0])
        log.gap("folders", "The list of files is too large to read completely.")
        return _unlisted(log)
    root = folders[root_oid]
    log.checked["folders"] += len(folders)
    log.checked["file_count"] += 1
    total = root.files + root.folders
    bomb = total > max(BOMB_SIZE, BOMB_FACTOR * stored)
    if max(root.files, root.folders) > limits.MAX_TREE_ENTRIES and bomb:
        files, inside = (f"{'more than ' if n >= MAX_COUNT else ''}{n:,}" for n in (root.files, root.folders))
        log.hit("folders", THREAT, "git-bomb", "Git bomb",
                f"A list of {stored:,} entries expands to {files} files and {inside} folders, "
                "because the same folders are used again and again. A normal checkout fills the disk or never ends.",
                "Do not clone this repository. Rebuild it without the repeated folders.",
                entries=stored, files=root.files, folders=root.folders)
        return _unlisted(log)
    if root.files > limits.MAX_TREE_ENTRIES:
        log.hit("file_count", LIMIT, "file-count", "Too many files",
                f"The repository has {root.files:,} files. RepoDoctor scans up to {limits.MAX_TREE_ENTRIES:,}.",
                "Scan a smaller repository, or split this one.", files=root.files)
        return _unlisted(log)
    if root.depth > limits.SAFETY_MAX_FOLDER_DEPTH:
        _report_depth(folders, root, log)
    return _expand(objects, root_oid, folders, log)


def _unlisted(log: Log) -> list[File]:
    for control in ("symlinks", "file_size", "git_objects", "sparse"):
        log.gap(control, "The repository has too many files to list.")
    return []


def _report_depth(folders: dict[str, _Folder], root: _Folder, log: Log) -> None:
    log.hit("folders", LIMIT, "folder-depth", "Folders are too deep",
            f"Folders go {root.depth:,} levels deep. RepoDoctor reads {limits.SAFETY_MAX_FOLDER_DEPTH:,} levels "
            "and skips the files below them.",
            "Move the deepest files closer to the top.", depth=root.depth)
    names, at = [], root
    while at.deepest:
        names.append(at.deepest[0])
        at = folders[at.deepest[1]]
    for period in range(1, 9):  # a/a/a, a/b/a/b and so on
        same = longest = 0
        for one, other in zip(names, names[period:], strict=False):
            same = same + 1 if one == other else 0
            longest = max(longest, same)
        if (repeats := longest // period + 1) >= MIN_REPEATS:
            log.hit("folders", SUSPICIOUS, "repeating-folders", "Folders repeat inside themselves",
                    f"The same folder names repeat {repeats:,} times inside each other. "
                    "A program that copied a folder into itself does this, and so does a trap for scanners.",
                    "Remove the repeated folders if nobody needs them.", repeats=repeats)
            return


def _expand(objects: Objects, root_oid: str, folders: dict[str, _Folder], log: Log) -> list[File]:
    files: dict[str, File] = {}
    clashes: Counter[str] = Counter()
    kept: dict[str, list[tuple[str, bytes, str]]] = {}
    too_long = 0

    def entries(oid: str) -> Iterator[tuple[str, bytes, str]]:
        # Folders without files are left out, so every step below leads to a file.
        if oid not in kept:
            kept[oid] = [e for e in objects.tree(oid) if e[0] != TREE or folders[e[2]].files]
        return iter(kept[oid])

    stack = [(b"", entries(root_oid))]
    while stack:
        prefix, rest = stack[-1]
        if (entry := next(rest, None)) is None:
            stack.pop()
            continue
        mode, name, oid = entry
        if len(prefix) + len(name) > limits.MAX_TREE_PATH_BYTES:
            too_long += 1
        elif mode == TREE:
            if len(stack) <= limits.SAFETY_MAX_FOLDER_DEPTH:
                stack.append((prefix + name + b"/", entries(oid)))
        else:
            raw = prefix + name
            try:
                path = raw.decode("utf-8")
            except UnicodeDecodeError:
                path = raw.decode("utf-8", "backslashreplace")
            shown = path
            while path in files:  # two undecodable names can look alike; keep both
                clashes[shown] += 1
                path = f"{shown}?{clashes[shown] if clashes[shown] > 1 else ''}"
            files[path] = File(mode, oid, path)
    if too_long:
        log.hit("folders", LIMIT, "path-too-long", "Path is too long",
                f"RepoDoctor skipped {too_long:,} files or folders, because their paths are longer than "
                f"{limits.MAX_TREE_PATH_BYTES:,} bytes.", "Use shorter names or fewer nested folders.", count=too_long)
    return list(files.values())


def inspect(files: list[File], objects: Objects, log: Log) -> list[tuple[File, int]]:
    """Look at sizes and links. Returns the regular files that may be read, with their sizes."""
    files = [f for f in files if f.mode != SUBMODULE]
    sizes = objects.sizes(f.oid for f in files)
    if any(kind != "blob" for kind, _, _ in sizes.values()):
        raise ObjectError("A file of this commit is not a file.")
    regular = [f for f in files if f.mode != LINK]
    _links([f for f in files if f.mode == LINK], sorted(f.path for f in files), sizes, objects, log)
    log.checked["file_size"] += len(regular)
    log.checked["sparse"] += len(regular)
    log.checked["git_objects"] += len(sizes)

    copies = Counter(f.oid for f in regular)
    hits: dict[str, list[tuple]] = {"large": [], "oversized": [], "empty": []}
    for f in {f.oid: f for f in reversed(regular)}.values():  # one hit for each object, at its first path
        _, size, stored = sizes[f.oid]
        mb, facts = f"{size / limits.MB:,.0f} MB", {"size": size, "copies": copies[f.oid]}
        unread = " RepoDoctor did not read it." if size > limits.SAFETY_MAX_FILE else ""
        # One file gives one size hit: the maximum of GitHub when it is above that, or else our own.
        if size > LARGE_OBJECT:
            hits["large"].append((
                "git_objects", LIMIT, "large-object", "Very large Git object",
                f"This object is {mb}. GitHub refuses files above {LARGE_OBJECT / limits.MB:,.0f} MB.{unread}",
                "Store large files with Git LFS or as a release download.", f.path, facts))
        elif unread:
            hits["oversized"].append((
                "file_size", LIMIT, "oversized-file", "File is too large to read",
                f"This file is {mb}. RepoDoctor reads files up to {limits.SAFETY_MAX_FILE / limits.MB:,.0f} MB.",
                "Check this file yourself, or store it with Git LFS.", f.path, facts))
        if size > EMPTY_FILE and size > EMPTY_RATIO * stored:
            hits["empty"].append((
                "sparse", SUSPICIOUS, "mostly-empty-file", "File is almost empty",
                f"This file is {mb}, but Git stores it in {stored / 1024:,.0f} KB. "
                "It holds almost nothing except repeated bytes, and takes its full size on disk.",
                "Remove the file, or create it when it is needed.", f.path, facts | {"stored": stored}))
    for group in hits.values():
        for *args, facts in group[:MAX_SAME]:
            log.hit(*args, **facts)
        log.dropped += len(group[MAX_SAME:])
    return [(f, sizes[f.oid][1]) for f in regular if sizes[f.oid][1] <= limits.SAFETY_MAX_FILE]


def _links(links: list[File], paths: list[str], sizes: dict[str, tuple[str, int, int]], objects: Objects,
           log: Log) -> None:
    text: dict[str, str] = {}
    targets: dict[str, str] = {}
    for f in links:
        if f.oid not in text:
            size = sizes[f.oid][1]
            if size > limits.MAX_TREE_PATH_BYTES:
                log.gap("symlinks", "The target of a link is too long to read.")
                continue
            # A null byte ends the path for the system, and Windows accepts both separators.
            raw = objects.blob(f.oid, size).partition(b"\0")[0]
            text[f.oid] = raw.decode("utf-8", "backslashreplace").replace("\\", "/")
        targets[f.path] = text[f.oid]
    outside, circular, followed = _follow(targets, paths)
    log.checked["symlinks"] += followed
    if followed < len(targets):
        log.gap("symlinks", "The links of this repository are too long to follow.")
    for path in sorted(outside, key=outside.get, reverse=True)[:MAX_SAME]:
        strong = outside[path]
        log.hit("symlinks", SUSPICIOUS, "link-outside", "Link leaves the repository",
                "This link points to a sensitive place on the computer, such as a system folder, a folder with keys "
                "or a drive." if strong else "This link points to a place outside the repository.",
                "Remove the link, or point it to a file in the repository.", path, strong=strong)
    for path in circular[:MAX_SAME]:
        log.hit("symlinks", SUSPICIOUS, "circular-link", "Link leads in a circle",
                "This link leads into a circle and never reaches a file. Programs that follow it can hang or fail.",
                "Remove the link, or point it to a real file.", path)
    log.dropped += max(0, len(outside) - MAX_SAME) + max(0, len(circular) - MAX_SAME)


def _sensitive(place: str) -> bool:
    return bool(_DRIVE.match(place) or _SENSITIVE.match(posixpath.normpath(place)))


def _link_name(path: str, targets: dict[str, str], any_case: dict[str, str], paths: list[str]) -> str:
    """The name of the link that `path` means, also when only the case differs. Otherwise `path` itself."""
    other = any_case.get(path.casefold())
    if path in targets or not other:
        return path
    i, j = bisect_left(paths, path), bisect_left(paths, path + "/")
    exists = i < len(paths) and paths[i] == path or j < len(paths) and paths[j].startswith(path + "/")
    return path if exists else other


def _follow(targets: dict[str, str], paths: list[str]) -> tuple[dict[str, bool], list[str], int]:
    """Follow every link by name only, the way an operating system does, each link once.

    `paths` is every path of the commit, sorted. A name that is not among them can still lead to a link
    that differs only in case, as on Windows and macOS.
    Returns the links that leave the repository (with True for a sensitive place), the links that end
    in a circle, and how many links were followed.
    """
    # Where each link ends: a path, or None when it leaves the repository, ends in a circle or is being followed.
    ends: dict[str, str | None] = {}
    outside: dict[str, bool] = {}
    circular: dict[str, None] = {}
    any_case = {path.casefold(): path for path in reversed(targets)}
    steps = 0

    for start in targets:
        at, _, name = start.rpartition("/")
        if start in ends or name in ("", ".", ".."):
            continue
        todo = [name]  # path parts, last one first
        active: list[tuple[str, int]] = []  # links being followed, and the length of `todo` when each one is done
        while True:
            while active and len(todo) == active[-1][1]:
                ends[active.pop()[0]] = at
            if not todo:
                break
            steps += 1 + len(at) // 100  # long paths take longer to copy
            if steps > MAX_LINK_STEPS:
                return outside, list(circular), len(ends) - len(active)
            part = todo.pop()
            if part in ("", "."):
                continue
            if part == "..":
                if at:
                    at = at.rpartition("/")[0]
                    continue
                link, base = active[-1]
                outside[link] = _sensitive("/" + "/".join(reversed(todo[base:])).lstrip("/"))
                break
            path = f"{at}/{part}" if at else part
            path = _link_name(path, targets, any_case, paths)
            if path not in targets:
                at = path
            elif path not in ends:
                target = targets[path]
                ends[path] = None
                active.append((path, len(todo)))
                if target.startswith("/") or _DRIVE.match(target):
                    outside[path] = _sensitive(target)
                    break
                todo += reversed(target.split("/"))
            elif ends[path] is None:
                # Otherwise a link behind this one leaves the repository, and that one is reported.
                if path in circular or any(path == link for link, _ in active):
                    circular |= dict.fromkeys(link for link, _ in active)
                break
            else:
                at = ends[path]
    return outside, list(circular), len(ends)
