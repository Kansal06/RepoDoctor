"""The Fix button: repairs the easy problems of one scanned commit and hands back the changed files.

No code of the repository is ever run, and nothing is written to GitHub or to the user's folders. A repair only
counts when the same check, run again on the changed files, no longer reports the problem.
"""

from __future__ import annotations

import difflib
import io
import json
import logging
import posixpath
import re
import threading
import time
import tomllib
import traceback
import uuid
import zipfile
from collections import Counter, defaultdict
from dataclasses import dataclass, field, replace
from itertools import zip_longest
from pathlib import Path

from . import intake, limits, pipeline, process, redact
from .checks import gitleaks, osv
from .checks.base import TOOLS_DIR
from .checks.child import MARKDOWN
from .models import USABLE, Inventory, RawFinding, ScanError, Status, Target, Tools

log = logging.getLogger("repodoctor")
CHECKS = ("links", "osv", "ruff")
# Ruff calls these repairs safe: they do not change what the program does.
RULES = frozenset({"F401", "F504", "F522", "F523", "F541", "F632", "B009", "B010", "B013", "B014"})
_PYPI = "https://pypi.org/simple"
_NPM = "https://registry.npmjs.org/"
# Names, versions and ranges go into command lines and files of our own.
_NAME = re.compile(r"[A-Za-z0-9][\w.-]*", re.A)
_NPM_NAME = re.compile(r"(?:@[A-Za-z0-9][\w.-]*/)?[A-Za-z0-9][\w.-]*", re.A)
_VERSION = re.compile(r"[0-9][\w.+!-]*", re.A)
_RANGE = re.compile(r"[\w.,<>=!~* ]+", re.A)
_ERRORS = (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, RecursionError)


def _line(version: str) -> list[str]:
    """The release line. A step to another one can break code: 1.9 to 2.0, or 0.6 to 0.7."""
    parts = version.split(".")
    return parts[:2] if parts[0] == "0" else parts[:1]


def _near(d: dict) -> bool:
    """Whether a fixed version exists in the release line that is in use."""
    return any(_line(v) == _line(d["version"]) for v in d["fixed_versions"])


def _kind(lock: str):
    name = lock.rpartition("/")[2].lower()
    return _pins if name.endswith(".txt") else {"package-lock.json": _npm, "uv.lock": _uv}.get(name)


def can_try(check: str, rule: str, details: str) -> bool:
    """Whether the button has a repair for this stored finding. Only the button can tell whether it works."""
    if check not in CHECKS or check == "ruff" and rule.removeprefix("ruff:") not in RULES:
        return False
    d = json.loads(details)
    if check != "osv":
        return d.get("fixable", True)  # reports from before the button do not say
    return _near(d) and any(map(_kind, d.get("sources", ())))


class _Refused(Exception):
    """Why a file stays as it is, in one sentence for the user."""


@dataclass
class _Repo:
    root: Path
    folder: Path  # for everything that is not a file of the repository
    tools: Tools
    inventory: Inventory
    cancel: process.Cancel
    before: dict[str, bytes] = field(default_factory=dict)  # changed file -> what it was
    packages: dict[str, list[dict]] = field(default_factory=dict)  # changed lockfile -> other versions
    why: dict[str, str] = field(default_factory=dict)  # lockfile -> why it could not be repaired
    notes: list[str] = field(default_factory=list)
    links: int = 0  # how many were changed

    def has(self, path: str) -> bool:
        entry = self.inventory.by_path.get(path)
        return entry is not None and entry.written

    def read(self, path: str) -> str:
        return (self.root / path).read_bytes().decode("utf-8")

    def write(self, path: str, text: str) -> None:
        old = (self.root / path).read_bytes()
        if (new := text.encode()) != old:
            self.before.setdefault(path, old)
            (self.root / path).write_bytes(new)

    def scratch(self) -> Path:
        folder = self.folder / uuid.uuid4().hex[:8]
        folder.mkdir(parents=True)
        return folder

    def run(self, argv: list, cwd: Path, env: dict[str, str] | None = None) -> process.Result:
        """Every tool gets a home of its own, so no setting or login of the user can reach it."""
        done = process.run(argv, cwd=cwd, env=process.clean_env(self.folder / "home", env), out_dir=self.scratch(),
                           name="fix", cancel=self.cancel.within(limits.FIX_TOOL_TIMEOUT))
        self.cancel.check()
        if done.outcome != "exited":
            raise _Refused("The program that updates this file did not finish.")
        return done


# Links


def _links(repo: _Repo, findings: list[RawFinding]) -> None:
    files = defaultdict(list)
    for f in findings:
        if f.better is not None:
            files[f.path].append(f)
    web = 0
    for path, items in files.items():
        try:
            text = repo.read(path)
        except UnicodeDecodeError:
            continue
        if "\r" in text.replace("\r\n", ""):
            continue  # the line numbers of the check would not fit
        lines = text.split("\n")
        better = {f.context: f.better for f in items}
        for (number, target), count in Counter((f.start_line, f.context) for f in items).items():
            link = re.compile(r"((?:\]\(\s*<?|\]:\s*<?|(?i:href|src)\s*=\s*[\"']?))" + re.escape(target) + r"(?=[\s)>\"']|$)")
            at, found = number - 1, _count(link, lines[number - 1])
            if not found:  # a reference such as [name] has its address somewhere else in the file
                places = [i for i, line in enumerate(lines) if link.search(line)]
                at, found, count = (places[0], _count(link, lines[places[0]]), 1) if len(places) == 1 else (at, 0, count)
            if found != count:
                continue  # not certain which of them is the link
            lines[at] = link.sub(lambda m, to=better[target]: m[1] + to, lines[at])
            repo.links += count
            web += count if better[target].startswith("https://") else 0
        repo.write(path, "\n".join(lines))
    if web:
        repo.notes.append(f"RepoDoctor added https:// to {web} web {'address' if web == 1 else 'addresses'}, but did not open"
                          f" {'it. Click it' if web == 1 else 'them. Click each of them'} once.")


def _count(link: re.Pattern, line: str) -> int:
    """How often it is in this line. 0 if one of them is in `code`, because that is an example and not a link."""
    found = len(link.findall(line))
    return found if found == len(link.findall(re.sub(r"(`+)[^`]+\1", "", line))) else 0


# Packages


def _packages(repo: _Repo, findings: list[RawFinding]) -> None:
    locks: dict[str, dict[str, list[dict]]] = defaultdict(lambda: defaultdict(list))
    for f in findings:
        if _near(f.details):
            for lock in f.details["sources"]:
                locks[lock][f.details["package"]].append(f.details)
    for lock, found in sorted(locks.items()):
        if update := _kind(lock):
            try:
                update(repo, lock, found)
            except _Refused as why:
                repo.why[lock] = str(why)
            except _ERRORS as exc:
                log.warning("fix: %s for %s", type(exc).__name__, update.__name__)
                repo.why[lock] = "RepoDoctor could not read this file well enough to change it."


def _targets(found: dict[str, list[dict]]) -> dict[str, str]:
    """Package -> the lowest version that solves all its problems without leaving its release line."""
    fixes = {name: osv.common_fix(details) for name, details in found.items()}
    return {name: fix for name, fix in fixes.items()
            if fix and _VERSION.fullmatch(fix) and all(_line(fix) == _line(d["version"]) for d in found[name])}


def _moved(repo: _Repo, lock: str, old: dict[str, set[str]], new: dict[str, set[str]]) -> None:
    repo.packages[lock] = [
        {"name": name, "from": sorted(old.get(name, set()) - new.get(name, set())),
         "to": sorted(new.get(name, set()) - old.get(name, set()))}
        for name in sorted(old.keys() | new.keys()) if old.get(name) != new.get(name)
    ]


def _npm_entries(data: dict) -> dict[str, dict]:
    """Path -> entry for every installed package. The folders of the repository itself are left out."""
    if data.get("lockfileVersion") not in (2, 3):
        raise _Refused("This lockfile has the old format of npm 6. Run npm install once to renew it.")
    for key, entry in data["packages"].items():
        if ".." in key.split("/") or re.search(r"[:\\]", key) or entry.get("link") and entry["resolved"] not in data["packages"]:
            raise ValueError
        _npm_only(entry)
    found = {k: v for k, v in data["packages"].items() if "node_modules" in k.split("/") and not v.get("link")}
    if any(not str(v.get("resolved", _NPM)).startswith(_NPM) for v in found.values()):
        raise _Refused("It uses packages from outside the npm registry, so RepoDoctor leaves it alone.")
    return found


_FOLDERS = re.compile(r"!?(?:\./)?[\w@*.-]+(?:/[\w@*.-]+)*/?", re.A)


def _inside(pattern: str) -> bool:
    """Whether a workspace pattern can only mean folders of the project. {.,x}. would also mean the one above."""
    return _FOLDERS.fullmatch(pattern) is not None and ".." not in pattern


def _texts(value) -> list[str]:
    """Every text in JSON-like data, without the keys."""
    if isinstance(value, dict | list):
        return [t for v in (value.values() if isinstance(value, dict) else value) for t in _texts(v)]
    return [value] if isinstance(value, str) else []


def _npm_only(package: dict) -> None:
    """Refuses a package.json, or an entry of the lockfile, that leads npm to another folder or address."""
    spaces = package.get("workspaces", [])
    if not all(map(_inside, spaces.get("packages", []) if isinstance(spaces, dict) else spaces)):
        raise _Refused("Its workspaces are described in a way that RepoDoctor does not follow.")
    wanted = [package.get(k, {}) for k in ("dependencies", "devDependencies", "optionalDependencies",
                                           "peerDependencies", "acceptDependencies", "overrides")]
    if any(re.search(r"[:/\\]|^\.", spec) and not re.fullmatch(r"npm:[\w@./^~<>=*| -]+", spec, re.A) for spec in _texts(wanted)):
        raise _Refused("It uses packages from outside the npm registry, so RepoDoctor leaves it alone.")


def _npm_versions(entries: dict[str, dict]) -> dict[str, set[str]]:
    names = defaultdict(set)
    for path, entry in entries.items():
        names[entry.get("name") or path.rpartition("node_modules/")[2]].add(entry["version"])
    return names


def _npm(repo: _Repo, lock: str, found: dict[str, list[dict]]) -> None:
    if not repo.tools.node or not repo.tools.npm:
        raise _Refused("npm is missing on this computer, or too old. Update Node.js.")
    text, folder = repo.read(lock), posixpath.dirname(lock)
    data = json.loads(text)
    old = _npm_entries(data)
    names = sorted(filter(_NPM_NAME.fullmatch, found))
    # npm sees nothing but this file and the package.json files that belong to it.
    copy = repo.scratch()
    (copy / "package-lock.json").write_bytes(text.encode())
    for member in {"", *(k for k in data["packages"] if "node_modules" not in k.split("/"))}:
        path = posixpath.normpath(posixpath.join(folder, member, "package.json"))
        if not repo.has(path) or folder and not path.startswith(folder + "/"):
            raise _Refused("A package.json that belongs to it is missing.")
        manifest = repo.read(path)
        _npm_only(json.loads(manifest.removeprefix("\ufeff")))
        (copy / member).mkdir(parents=True, exist_ok=True)
        (copy / member / "package.json").write_bytes(manifest.encode())
    done = repo.run(
        [repo.tools.node, repo.tools.npm, "update", "--package-lock-only", "--ignore-scripts", "--no-audit",
         "--no-fund", "--no-update-notifier", f"--registry={_NPM}", f"--userconfig={copy / 'none'}",
         f"--globalconfig={copy / 'none2'}", f"--cache={repo.folder / 'npm'}",
         "--allow-git=none", "--allow-remote=none", "--allow-file=none", "--allow-directory=none", "--", *names], cwd=copy,
    )
    if done.exit_code != 0:
        raise _Refused("npm could not update it. Run npm update yourself to see the reason.")
    changed = (copy / "package-lock.json").read_bytes().decode("utf-8")
    new = _npm_entries(json.loads(changed))
    jumps = sorted(k.rpartition("node_modules/")[2] for k in old.keys() & new.keys()
                   if _line(old[k]["version"]) != _line(new[k]["version"]))
    if jumps:
        raise _Refused(f"npm would also move {jumps[0]} to another major version, and that can break your code.")
    _moved(repo, lock, _npm_versions(old), _npm_versions(new))
    repo.write(lock, changed)


def _uv_only(data: dict) -> None:
    """Refuses a pyproject.toml that leads uv to another folder, such as one on another computer, or to a download."""
    uv = data.get("tool", {}).get("uv", {})
    space, project = uv.get("workspace", {}), data.get("project", {})
    if not all(map(_inside, [*space.get("members", []), *space.get("exclude", [])])):
        raise _Refused("Its workspace is described in a way that RepoDoctor does not follow.")
    texts = _texts([uv, project.get("dependencies"), project.get("optional-dependencies"), data.get("dependency-groups")])
    if any(map(_leads_away, texts)) or any("://" in t for t in _texts(uv.get("sources"))):
        raise _Refused("It takes packages from another folder or address, so RepoDoctor leaves it alone.")


def _leads_away(text: str) -> bool:
    return (re.match(r"[/~]|[A-Za-z]:", text) is not None or any(x in text for x in ("..", "\\", "@", "file:"))
            or "://" in text and not text.startswith("https://"))


def _needs(package: dict) -> set[str]:
    groups = [package.get("dependencies", []), *package.get("optional-dependencies", {}).values()]
    return {d["name"] for group in groups for d in group}


def _published(data: dict) -> dict[str, dict]:
    """The packages of a uv.lock that come from PyPI in one version."""
    if any(p["source"].keys() & {"git", "url", "path"} or any(map(_leads_away, _texts(p["source"]))) for p in data["package"]):
        raise _Refused("It takes packages from another folder or address, so RepoDoctor leaves it alone.")
    names = Counter(p["name"] for p in data["package"])
    published = {p["name"]: p for p in data["package"]
                 if p["source"] == {"registry": _PYPI} and names[p["name"]] == 1}
    if not _RANGE.fullmatch(data["requires-python"]) or not all(
            _VERSION.fullmatch(p["version"]) and all(map(_NAME.fullmatch, (p["name"], *p.get("optional-dependencies", {}))))
            for p in published.values()):
        raise ValueError
    return published


def _uv(repo: _Repo, lock: str, found: dict[str, list[dict]]) -> None:
    """uv solves a small project with only the packages around the change. Its answer replaces their entries."""
    if not repo.tools.uv:
        raise _Refused("The free program uv is not installed on this computer.")
    original = repo.read(lock)
    data, text = tomllib.loads(original), original.replace("\r\n", "\n")
    if original not in (text, text.replace("\n", "\r\n")):
        raise ValueError  # mixed line endings could not be kept
    published = _published(data)
    wanted = {name: fix for name, fix in _targets(found).items() if name in published}
    if not wanted:
        raise _Refused("It takes these packages from somewhere else than PyPI, or in more than one version.")
    head, *blocks = text.split("\n[[package]]\n")
    old = {name: {published[name]["version"]} for name in wanted}
    solved: set[str] = set()

    def ask(package: dict, versions: str) -> str:
        extras = ",".join(package.get("optional-dependencies", {}))
        return package["name"] + (f"[{extras}]" if extras else "") + versions

    def solve(group: list[str]) -> None:
        near = [p for name, p in published.items() if name not in group and _needs(p) & set(group)]
        copy = repo.scratch()
        (copy / "pyproject.toml").write_text(
            '[project]\nname = "repodoctor-fix"\nversion = "0"\n'
            f"requires-python = {json.dumps(data['requires-python'])}\ndependencies = "
            + json.dumps([ask(published[n], f">={wanted[n]},<{_next(wanted[n])}") for n in group]
                         + [ask(p, f"=={p['version']}") for p in near])
            + "\n[tool.uv]\nconstraint-dependencies = "
            + json.dumps([f"{n}=={p['version']}" for n, p in published.items() if n not in group]) + "\n", "utf-8")
        if _run_uv(repo, copy, "lock", "--default-index", _PYPI).exit_code != 0:
            return
        answer = (copy / "uv.lock").read_text("utf-8")
        fresh = {p["name"]: p for p in tomllib.loads(answer)["package"]}
        if any(_needs(fresh[n]) != _needs(published[n]) for n in group):
            return  # the entries of the packages it now needs, or no longer needs, would be wrong
        entries = {n: b for b in answer.split("\n[[package]]\n")[1:] for n in group if b.startswith(f'name = "{n}"\n')}
        for i, block in enumerate(blocks):
            for name in group:
                if block.startswith(f'name = "{name}"\n'):
                    blocks[i] = entries[name].rstrip("\n") + ("\n" if block.endswith("\n") else "")
        published.update({n: fresh[n] for n in group})
        solved.update(group)

    solve(sorted(wanted))
    if not solved and len(wanted) > 1:
        for name in sorted(wanted):
            solve([name])
    if not solved:
        raise _Refused("The fixed versions do not fit with the other packages of this project.")

    changed = "\n[[package]]\n".join([head, *blocks])
    _accept(repo, lock, data, changed)
    _moved(repo, lock, {n: old[n] for n in solved}, {n: {published[n]["version"]} for n in solved})
    repo.write(lock, changed.replace("\n", "\r\n") if "\r\n" in original else changed)


def _accept(repo: _Repo, lock: str, data: dict, changed: str) -> None:
    """uv must accept the whole new file. It sees the pyproject.toml files only, and has no network."""
    copy = repo.scratch()
    (copy / "uv.lock").write_bytes(changed.encode())
    folder = posixpath.dirname(lock)
    local = {p["source"].get(kind) for p in data["package"] for kind in ("editable", "virtual", "directory")}
    for member in {".", *filter(None, local)}:
        path = posixpath.normpath(posixpath.join(folder, member, "pyproject.toml"))
        if not repo.has(path) or folder and not path.startswith(folder + "/"):
            raise _Refused("A pyproject.toml that belongs to it is missing.")
        manifest = repo.read(path)
        _uv_only(tomllib.loads(manifest))
        (copy / member).mkdir(parents=True, exist_ok=True)
        (copy / member / "pyproject.toml").write_bytes(manifest.encode())
    if _run_uv(repo, copy, "lock", "--check", "--offline").exit_code != 0:
        raise _Refused("uv did not accept the changed file. It may already be out of date. Run uv lock yourself.")


def _next(version: str) -> str:
    *start, last = _line(version)
    return ".".join([*start, str(int(last) + 1)])


def _run_uv(repo: _Repo, cwd: Path, *args: str | Path) -> process.Result:
    # --no-build: building a package runs its code. The other settings keep uv away from a Python of the repository.
    return repo.run([repo.tools.uv, *args, "--no-build", "--no-python-downloads", "--no-progress"], cwd=cwd,
                    env={"UV_PYTHON": str(repo.tools.python), "UV_PROJECT_ENVIRONMENT": str(repo.folder / "none"),
                         "UV_CACHE_DIR": str(repo.folder / "uv")})


_PIN = re.compile(r"(\s*([\w.-]+)\s*(?:\[[^]]*\])?\s*==\s*)([\w+.-]+)(?=[\s;#]|$)", re.A)

# One requirement with nothing in it that uv could follow to another place. Spaces are single ones by then.
_REQUIREMENT = re.compile(r"[A-Za-z0-9][\w.-]* ?(?:\[[\w., -]*\] ?)?(?:(?:===?|[<>!~]=|[<>]) ?[\w.*+!-]+(?: ?, ?)?)*"
                          r" ?(?:;[^:/\\@]*)?", re.A)


def _pins(repo: _Repo, lock: str, found: dict[str, list[dict]]) -> None:
    text = repo.read(lock)
    if "--hash" in text:
        raise _Refused("It lists the hash of every package, so it must be made again by the tool that made it.")
    wanted = {osv._pypi_name(name): (fix, {d["version"] for d in found[name]}) for name, fix in _targets(found).items()}
    lines, old, new = text.splitlines(keepends=True), defaultdict(set), defaultdict(set)
    before = lines.copy()
    for i, line in enumerate(lines):
        if not (pin := _PIN.match(line)):
            continue
        name, version = osv._pypi_name(pin[2]), pin[3]
        if name in wanted and version in wanted[name][1]:
            old[name].add(version)
            new[name].add(wanted[name][0])
            lines[i] = pin[1] + wanted[name][0] + line[pin.end():]
    if not new:
        raise _Refused("The fix needs a big step to another major version, or the version is not written in this file.")
    fits = _fits(repo, lines)
    if fits is False and _fits(repo, before) is not False:
        raise _Refused("The fixed versions do not fit with the other versions in this file.")
    if not fits:
        repo.notes.append(f"RepoDoctor could not check whether the new versions in {lock} work together. Install them and run your tests.")
    _moved(repo, lock, old, new)
    repo.write(lock, "".join(lines))


def _fits(repo: _Repo, lines: list[str]) -> bool | None:
    """Whether uv finds a way to install these versions together, or None if uv did not see every line of the file."""
    texts = [text for line in lines if (text := " ".join(line.partition("#")[0].split()))]
    known = [text for text in texts if _REQUIREMENT.fullmatch(text)]
    if not repo.tools.uv:
        return None
    copy = repo.scratch()
    (copy / "pins.in").write_text("\n".join(known) + "\n", "utf-8")
    done = _run_uv(repo, copy, "pip", "compile", "pins.in", "--quiet", "--no-config", "--default-index", _PYPI)
    return False if done.exit_code != 0 else None if len(known) < len(texts) else True


# Python code


def _python(repo: _Repo, findings: list[RawFinding]) -> None:
    files = defaultdict(set)
    for f in findings:
        if (rule := f.rule_id.removeprefix("ruff:")) in RULES:
            files[f.path].add(rule)
    used = _imported(repo, [f for f in findings if f.rule_id == "ruff:F401"])
    for rules, paths in ((RULES, files.keys() - used), (RULES - {"F401"}, files.keys() & used)):
        if not paths:
            continue
        old = {path: (repo.root / path).read_bytes() for path in paths}
        listing = repo.scratch() / "files.txt"
        listing.write_text("".join(f"./{p}\n" for p in sorted(paths)), "utf-8", newline="\n")
        repo.run([repo.tools.ruff, "check", "--config", TOOLS_DIR / "ruff.toml", "--no-cache", "--no-respect-gitignore",
                  "--fix-only", "--fixable", ",".join(sorted(rules)), f"@{listing}"], cwd=repo.root)
        for path, data in old.items():
            if (repo.root / path).read_bytes() != data:
                repo.before[path] = data
    if used:
        repo.notes.append(f"{len(used)} Python {'file keeps an import that looks' if len(used) == 1 else 'files keep imports that look'}"
                          " unused, because the project may still need it.")


def _imported(repo: _Repo, unused: list[RawFinding]) -> set[str]:
    """Files with an unused import that the project may need: it is not of Python itself, or another file may take it
    from there. Pytest finds those in conftest.py by name."""
    names, foreign = defaultdict(set), set()
    own = {part.partition(".")[0] for path in repo.inventory.by_path if path.endswith((".py", ".pyi")) for part in path.split("/")}
    for f in unused:
        words = re.findall(r"\w+", f.message.partition(" imported but")[0])
        if not words or not f.details["fixable"] or words[0] in own:
            foreign.add(f.path)
        else:
            names[f.path] |= {words[0], words[-1]}
    if not names:
        return foreign
    seen = defaultdict(set)  # last part of a module -> names that some file takes from it
    for path in repo.inventory.by_path:
        if path.lower().endswith((".py", ".pyi")) and repo.has(path):
            text = (repo.root / path).read_bytes().decode("utf-8", "replace")
            for module, parens, plain in re.findall(r"\bfrom\s+([.\w]+)\s+import\s+(?:\(([^)]*)\)|([^\n#;]*))", text):
                seen[module.rpartition(".")[2]].update(re.findall(r"\w+|\*", parens or plain))
            also = defaultdict(set)  # import helpers as h
            for module, alias in re.findall(r"\b(\w+)\s+as\s+(\w+)", text):
                also[alias].add(module)
            for module, name in re.findall(r"\b(\w+)\.(\w+)", text):
                for real in {module, *also[module]}:
                    seen[real].add(name)
    return foreign | {path for path, mine in names.items()
            for module in [path.rpartition("/")[2].rpartition(".")[0]]
            if module == "conftest" or "*" in seen[module] or mine & seen[module]}


# The result


def _key(f: RawFinding) -> tuple:
    """The same problem before and after a repair. Lines and versions move, so they are not part of it."""
    return (f.rule_id, f.context) if f.rule_id.startswith("osv:") else (f.rule_id, f.path, f.context)


def _reason(repo: _Repo, f: RawFinding, fixes: dict[tuple, str]) -> tuple[str, str | None, str]:
    """(what, where, why) for a problem that is still there."""
    if f.rule_id.startswith("links:"):
        return "Broken link", f.path, "Nothing in this project clearly matches it."
    if f.rule_id == "ruff:F401":
        return f.title, f.path, "The project may still need it: an import can also run code. Remove it yourself if nothing uses it."
    if f.rule_id.startswith("ruff:"):
        return f.title, f.path, "This needs a decision from you."
    d = f.details
    what, where = f"{d['package']} {d['version']}", d["sources"][0]
    unknown = [s for s in d["sources"] if not _kind(s)]
    if not d["fixed_versions"]:
        why = "No fix is published yet."
    elif not _near(d):
        why = (f"The fix is in version {fixes[d['package'], d['version']]}. That is a big step, and it can break your "
               "code. Update it yourself and run your tests.")
    elif unknown:
        where = unknown[0]
        why = "RepoDoctor cannot change this kind of file yet. Use the update command of your package manager."
    else:
        why = next((repo.why[s] for s in d["sources"] if s in repo.why),
                   "Another package, or a version rule of your own project, does not allow the fixed version.")
    return what, where, why


def _latest(details: list[dict]) -> str:
    """The first finished version that has a fix, for the problem that needs the latest one. Empty if nothing has a fix."""
    first = [next(filter(re.compile(r"[0-9.]+").fullmatch, sorted(d["fixed_versions"], key=_order)), "") for d in details]
    return max(first, key=_order) or next((v for d in details for v in d["fixed_versions"]), "")


def _order(version: str) -> list[int]:
    return [int(n) for n in re.findall(r"[0-9]+", version)]


def _open(repo: _Repo, findings: list[RawFinding], clean: redact.Cleaner) -> list[dict]:
    packages = defaultdict(list)
    for f in findings:
        if f.rule_id.startswith("osv:"):
            packages[f.details["package"], f.details["version"]].append(f.details)
    fixes = {key: osv.common_fix(details) or _latest(details) for key, details in packages.items()}
    groups = Counter(_reason(repo, f, fixes) for f in findings)
    return [{"what": clean.text(what), "path": where and clean.text(where), "why": clean.text(why), "count": count}
            for (what, where, why), count in groups.most_common()]


def _changes(old: redact.File, new: redact.File, clean: redact.Cleaner) -> list[dict]:
    rows = []

    def shown(file: redact.File, n: int | None, hide: bool) -> str | None:
        if n is None:
            return None
        return redact.HIDDEN_LINE if hide or n in file.hidden else clean.text(file.shown[n - 1], limits.MAX_CHANGE_CHARS)

    for kind, a, b, c, d in difflib.SequenceMatcher(None, old.lines, new.lines, autojunk=False).get_opcodes():
        if kind != "equal":
            for x, y in zip_longest(range(a + 1, b + 1), range(c + 1, d + 1)):
                hide = x in old.hidden or y in new.hidden
                rows.append({"line": x or y, "old": shown(old, x, hide), "new": shown(new, y, hide)})
    return rows


def _secret_lines(result) -> dict[str, set[int]]:
    lines = defaultdict(set)
    for f in result.findings if result else ():
        if f.path and f.start_line:
            lines[f.path].update(range(f.start_line, (f.end_line or f.start_line) + 1))
    return lines


def _file(repo: _Repo, path: str, old: redact.File, new: redact.File, trusted: bool, clean: redact.Cleaner) -> dict:
    row = {"path": clean.text(path, limits.MAX_TREE_PATH_BYTES), "packages": None, "changes": None, "more": 0, "hidden": None}
    if path in repo.packages:
        return {**row, "packages": clean.data(repo.packages[path])}
    if not trusted or gitleaks.skips(path):
        row["hidden"] = "The secret check could not read this file, so its lines are not shown here."
    elif reason := old.reason or new.reason:
        row["hidden"] = reason
    else:
        rows = _changes(old, new, clean)
        row |= {"changes": rows[:limits.MAX_SHOWN_CHANGES], "more": max(0, len(rows) - limits.MAX_SHOWN_CHANGES)}
    return row


class _Silent:
    def check(self, key: str, **values) -> None:
        pass


def repair(row, branch: str, folder: Path, worker, cancel: process.Cancel, stage) -> tuple[dict, bytes]:
    """(what the page shows, ZIP with the changed files). Raises ScanError or process.Stopped."""
    tools, remote = worker.tools, worker.remote
    if tools.git is None:
        raise ScanError("git_missing", "Git is not installed on this computer, so nothing can be downloaded.")
    stage("download")
    git, url = intake.Git(tools.git, folder / "g", remote.protocol, remote.key), remote.url(Target(row["owner"], row["name"]))
    commit = intake.resolve(git, url, branch, cancel)
    if commit.sha == row["commit_sha"]:
        commit = intake.fetch(git, url, branch, commit, cancel)
    if commit.sha != row["commit_sha"]:
        raise ScanError("project_changed", "The project on GitHub has changed since this scan. Scan it again, then press Fix.")
    root = folder / "src"
    inventory = intake.write_workspace(git, commit.sha, root, cancel)
    repo = _Repo(root, folder / "t", tools, inventory, cancel)

    stage("check")
    checks = {c.key: c for c in worker.checks if c.key in (*CHECKS, "gitleaks")}
    results = {k: r for k, (r, _, _) in pipeline.run_checks(
        folder / "before", root, inventory, list(checks.values()), cancel, _Silent()).items()}
    cancel.check()
    before = {k: results[k] for k in CHECKS if k in results and results[k].status in USABLE}

    stage("repair")
    for key, mend in (("links", _links), ("osv", _packages), ("ruff", _python)):
        if key in before:
            try:
                mend(repo, before[key].findings)
            except _Refused as why:
                repo.notes.append(str(why))

    stage("recheck")
    kinds = {"osv" if p in repo.packages else "ruff" if p.lower().endswith((".py", ".pyi")) else "links" for p in repo.before}
    sizes = [replace(e, size=(root / e.path).stat().st_size) if e.path in repo.before else e for e in inventory.entries]
    again = {k: r for k, (r, _, _) in pipeline.run_checks(
        folder / "after", root, replace(inventory, entries=sizes), [c for k, c in checks.items() if k in kinds or k == "gitleaks"],
        cancel, _Silent()).items()} if kinds else {}
    cancel.check()
    # A repair can turn harmless text into a secret, so the changed files are read for secrets too.
    secrets = [r.pop("gitleaks", None) for r in ((results, again) if kinds else (results,))]
    trusted = all(r is not None and r.status in USABLE and r.lines_trusted for r in secrets)
    clean = redact.Cleaner((v for r in secrets if r for f in r.findings for v in f.values), free_text=trusted)
    if (any(r.status not in USABLE or (r.analysed or 0) < (before[k].analysed or 0) for k, r in again.items())
            or (locks := repo.packages.keys() & repo.before.keys()) and not locks <= again["osv"].read):
        raise ScanError("fix_unverified", "The changed files could not be checked again, so RepoDoctor does not offer them. Try again.")

    fixed, left, new = {}, [], []
    for key, result in before.items():
        now = again.get(key, result).findings
        had, has = Counter(map(_key, result.findings)), Counter(map(_key, now))
        if key == "links" and (had - has).total() < repo.links:
            for path in [p for p in repo.before if p.lower().endswith(MARKDOWN)]:
                (root / path).write_bytes(repo.before.pop(path))
            now, has = result.findings, had
            repo.notes[:] = [n for n in repo.notes if "https://" not in n]
            repo.notes.append("A repaired link still led nowhere, so all links stay as they were.")
        fixed[key] = (had - has).total()
        extra = has - had
        for f in now:
            if extra[_key(f)] > 0:
                extra[_key(f)] -= 1
                new.append(f)
            else:
                left.append(f)
    # A change that solves nothing is not offered.
    changed = {path: (repo.root / path).read_bytes() for path in sorted(repo.before)} if any(fixed.values()) else {}
    lines, files = [_secret_lines(r) for r in secrets], []
    for path in changed:
        new_text = redact.File(root, path, lines[-1][path], clean)
        (root / path).write_bytes(repo.before[path])
        files.append(_file(repo, path, redact.File(root, path, lines[0][path], clean), new_text, trusted, clean))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
        for path, data in changed.items():
            z.writestr(path, data)
    return {
        "fixed": fixed, "left": _open(repo, left, clean), "new": _open(repo, new, clean),
        "files": files,
        "notes": [clean.text(n) for n in repo.notes],
        "unchecked": [k for k in CHECKS if k in results and results[k].status not in (
            Status.findings, Status.passed, Status.not_applicable)],
    }, archive.getvalue()


@dataclass
class _Job:
    scan: int
    repository: int
    name: str
    cancel: process.Cancel
    stage: str = "download"
    error: dict | None = None
    result: dict | None = None
    archive: bytes = b""

    def view(self) -> dict:
        state = "failed" if self.error else "done" if self.result else "running"
        return {"state": state, "stage": self.stage, "error": self.error, "result": self.result}


class Fixer:
    """Runs one repair at a time on a thread of its own. Only the last result is kept, and only in memory."""

    def __init__(self, worker):
        self.worker = worker
        self._lock = threading.Lock()
        self._job: _Job | None = None
        self._thread: threading.Thread | None = None

    def start(self, row) -> dict:
        with self._lock:
            job = self._job
            if job and not job.error and not job.result:
                if job.scan != row["id"]:
                    raise ScanError("fix_running", "Another project is being fixed right now. Try again in a minute.")
                return job.view()
            job = _Job(row["id"], row["repository_id"], row["name"], process.Cancel(time.monotonic() + limits.FIX_DEADLINE))
            self._job = job
            self._thread = threading.Thread(target=self._run, args=(job, row), name="fix", daemon=True)
            self._thread.start()
            return job.view()

    def job(self, scan: int) -> _Job | None:
        job = self._job
        return job if job and job.scan == scan else None

    def forget(self, repository: int) -> None:
        """The user deleted this repository, so nothing of it may stay."""
        with self._lock:
            if self._job and self._job.repository == repository:
                self._job.cancel.event.set()
                self._job = None

    def stop(self) -> None:
        if self._job:
            self._job.cancel.event.set()
        if self._thread:  # also one whose repository was deleted
            self._thread.join(limits.KILL_WAIT + limits.CLEANUP_BUDGET + 2)

    def _run(self, job: _Job, row) -> None:
        # Not at the top: the worker imports the database, and the database imports this module.
        from .worker import remove_folder

        folder = self.worker.workspaces / f"fix-{uuid.uuid4().hex[:8]}"
        try:
            folder.mkdir(parents=True)
            result, job.archive = repair(row, row["requested_ref"], folder, self.worker, job.cancel,
                                         lambda stage: setattr(job, "stage", stage))
            job.result = result  # last: from now on the page sees it as done
        except ScanError as exc:
            job.error = {"code": exc.code, "message": exc.message}
        except process.Stopped as stop:
            limit = intake.stopped(stop.outcome)
            job.error = {"code": stop.outcome, "message": limit.message if limit else "It took too long and was stopped."}
        except Exception as exc:
            # The message may quote source code, so only our own file names and lines are logged.
            frames = " < ".join(f"{Path(f.filename).name}:{f.lineno}" for f in reversed(traceback.extract_tb(exc.__traceback__)))
            log.error("fix crashed: %s at %s", type(exc).__name__, frames)
            job.error = {"code": "internal_error", "message": "RepoDoctor made a mistake, so nothing was changed."}
        finally:
            pipeline.wait_for_checks(folder / "before", limits.KILL_WAIT)
            pipeline.wait_for_checks(folder / "after", limits.KILL_WAIT)
            if not remove_folder(folder):
                log.warning("fix: the workspace may not be fully deleted; it is retried at the next start")
