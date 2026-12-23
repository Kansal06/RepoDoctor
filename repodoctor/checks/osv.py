"""Check resolved npm, Python and Java packages against OSV."""

import hashlib
import json
import posixpath
import re
import subprocess
import tomllib
from collections import defaultdict
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath

from .. import limits, process, redact, rules
from ..models import CheckResult, Eligible, Inventory, Probe, RawFinding, Status, Tools
from . import base

_JS = {"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock"}
_PY = {"poetry.lock", "uv.lock", "pdm.lock", "pipfile.lock", "pylock.toml"}
_MAVEN = {"pom.xml", "gradle.lockfile"}
_GRADLE = {"build.gradle", "build.gradle.kts"}
_MANIFESTS = {"package.json", "pyproject.toml", "pipfile", "setup.py", "setup.cfg", *_GRADLE}
_PNPM = "pnpm-workspace.yaml"
_NOTES = [
    "Counts show projects by folder and ecosystem.",
    "Only package-lock.json, pnpm-lock.yaml, yarn.lock, bun.lock, poetry.lock, uv.lock, "
    "pdm.lock, Pipfile.lock, pylock.toml, requirements*.txt, requirements/*.txt, pom.xml and gradle.lockfile are supported.",
    "A pom.xml names only the packages that the project asks for itself, not the ones that those bring along.",
]
_SENT = "Package names and versions were sent to osv.dev."
_ERRORS = (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError)
type Project = tuple[str, str]


def _wanted(path: str) -> bool:
    folder, _, name = path.lower().rpartition("/")
    return (
        name in _JS or name in _PY or name in _MAVEN or name in _MANIFESTS or name == _PNPM
        or name.endswith(".txt") and (name.startswith("requirements") or "requirements" in folder.split("/"))
    )


def _project(path: str) -> Project:
    folder, _, name = path.rpartition("/")
    if name.lower().endswith(".txt"):
        parts = folder.split("/")
        for i, part in enumerate(parts):
            if part.lower() == "requirements":
                folder = "/".join(parts[:i])
                break
    name = name.lower()
    return folder, "npm" if name in _JS | {"package.json", _PNPM} else "Maven" if name in _MAVEN | _GRADLE else "PyPI"


def _strings(values):
    if not isinstance(values, list) or not all(isinstance(s, str) and s for s in values):
        raise ValueError
    return values


def _pnpm_members(text: str) -> list[str]:
    lines = [line.rstrip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    if not lines or lines[0] != "packages:":
        return []
    patterns = []
    for line in lines[1:]:
        match = re.fullmatch(r""" *- +(['"]?)([!./\w*?@-]+)\1(?: +#.*)?""", line)
        if not match:
            return []
        patterns.append(match[2])
    return patterns


def _matches(path: str, pattern: str) -> bool:
    # Only ** can cross directory boundaries.
    parts = path.split("/")
    positions = {0}
    for glob in pattern.removeprefix("./").rstrip("/").split("/"):
        if glob == "**":
            positions = range(min(positions), len(parts) + 1)
        else:
            positions = {i + 1 for i in positions if i < len(parts) and fnmatchcase(parts[i], glob)}
        if not positions:
            return False
    return len(parts) in positions


def _member(path: str, patterns: list[str]) -> bool:
    included = False
    for pattern in patterns:
        if _matches(path, pattern.removeprefix("!")):
            if pattern.startswith("!"):
                return False
            included = True
    return included


_GRADLE_PACKAGE = re.compile(
    r"(?m)(?:^|[{;])\s*(?:\w*(?:implementation|compileOnly|runtimeOnly|annotationProcessor)|api|compile|testCompile|ksp|kapt)\b\s*[(\s\"']", re.I)


def _manifest(name: str, text: str) -> tuple[bool, list[str], set[str]]:
    """Whether it declares dependencies, its workspace members, and the direct names a pin list must contain."""
    if name == "package.json":
        data = json.loads(text)
        members = data.get("workspaces", [])
        if isinstance(members, dict):
            members = members["packages"]
        keys = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")
        for key in keys:
            if not isinstance(data.get(key, {}), dict):
                raise ValueError
        return any(data.get(k) for k in (*keys, "bundledDependencies", "bundleDependencies")), _strings(members), set()
    if name in _GRADLE:
        return bool(_GRADLE_PACKAGE.search(text)), [], set()
    if name.startswith("setup."):
        text = "\n".join(line.partition("#")[0] for line in text.splitlines())
        text = re.sub(r"\b\w+_require[s]?\s*=\s*(?:\[\s*\]|\(\s*\)|\{\s*\})", "", text)
        return bool(re.search(r"\b(install_requires|extras_require|setup_requires|tests_require)\b", text)), [], set()
    data = tomllib.loads(text)
    if name == "pipfile":
        if not all(isinstance(data.get(k, {}), dict) for k in ("packages", "dev-packages")):
            raise ValueError
        return bool(data.get("packages") or data.get("dev-packages")), [], set()
    project = data.get("project", {})
    tool = data.get("tool", {})
    poetry = tool.get("poetry", {})
    uv = tool.get("uv", {})
    workspace = uv.get("workspace", {})
    members = _strings(workspace.get("members", []))
    exclusions = _strings(workspace.get("exclude", []))
    deps = (
        _strings(project.get("dependencies", []))
        or any(project.get("optional-dependencies", {}).values())
        or {"dependencies", "optional-dependencies"}.intersection(_strings(project.get("dynamic", [])))
        or any(data.get("dependency-groups", {}).values())
        or poetry.get("dependencies", {}).keys() - {"python"}
        or poetry.get("dev-dependencies")
        or any(group.get("dependencies") for group in poetry.get("group", {}).values())
        or tool.get("pdm", {}).get("dev-dependencies")
        or uv.get("dev-dependencies")
    )
    # A dependency with a marker may rightly be absent from a pin list.
    direct = {
        _pypi_name(m[0]) for d in project.get("dependencies", [])
        if ";" not in d and (m := re.match(r"[\w.-]+", d.strip()))
    }
    return bool(deps), members + ["!" + p for p in exclusions], direct


def _pypi_name(name):
    return re.sub(r"[-_.]+", "-", name).lower()


_OPTION = re.compile(
    r"-[cfi]|--(?:constraint|find-links|index-url|extra-index-url|no-index|no-binary|only-binary|prefer-binary"
    r"|pre|require-hashes|trusted-host|use-feature)(?=[\s=]|$)"
)


def _requirements(text: str, path: str, known: set[str]):
    pins = set()
    unpinned = False
    for line in re.sub(r"\\\r?\n", " ", text).splitlines():
        req = line.partition("#")[0].strip()
        if not req or _OPTION.match(req):
            continue
        include = re.fullmatch(r"(?:-r|--requirement)[\s=]*(\S+)", req)
        if include and posixpath.normpath(posixpath.join(posixpath.dirname(path), include[1])) in known:
            continue  # checked as a file of its own
        match = re.match(r"^([\w.-]+)(?:\[[^]]+\])?\s*==\s*([\w+.-]+)(?=[\s;]|$)", req)
        if match:
            pins.add((_pypi_name(match[1]), match[2]))
        else:
            unpinned = True
    return pins, unpinned


def _empty(name: str, text: str) -> bool:
    if name == "pom.xml":
        return not re.search(r"<(?:[\w.-]+:)?dependency[\s>]", text)
    if name == "gradle.lockfile":
        return not re.search(r"(?m)^[^#=\s]+:", text)
    if name == "bun.lock":
        # Bun allows trailing commas. Leave extraction to the scanner.
        return bool(re.search(r'"packages"\s*:\s*\{\s*\}', text))
    if name in {"package-lock.json", "pipfile.lock"}:
        data = json.loads(text)
        if name == "pipfile.lock":
            return not (data.get("default") or data.get("develop"))
        packages = data.get("packages", {})
        return not (packages.keys() - {""} or data.get("dependencies") or any(
            packages.get("", {}).get(k) for k in ("dependencies", "devDependencies", "optionalDependencies")
        ))
    if name in _PY:
        data = tomllib.loads(text)
        return not (data.get("package") or data.get("packages"))
    lines = (line for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#"))
    if name == "pnpm-lock.yaml":
        return all(re.fullmatch(r"lockfileVersion: .*|(?:packages|importers|snapshots): *\{\}", s) for s in lines)
    return not any(lines)


def _local(name: str, text: str) -> set[str]:
    """Packages a Python lockfile takes from the repository itself. They are not published packages."""
    if name not in _PY - {"pipfile.lock"}:
        return set()
    data = tomllib.loads(text)
    found = set()
    for pkg in [*data.get("package", []), *data.get("packages", [])]:
        source = pkg.get("source", {})
        if (source.keys() & {"editable", "virtual", "directory"} or source.get("type") == "directory"
                or pkg.get("editable") or "directory" in pkg):
            found.add(_pypi_name(pkg["name"]))
    return found


def _unversioned(text: str) -> bool:
    data = json.loads(text)
    return any("version" not in pkg and not pkg.keys() & {"path", "editable"}
               for group in ("default", "develop") for pkg in data.get(group, {}).values())


@dataclass
class _Inputs:
    locks: list[str] = field(default_factory=list)
    empty: set[str] = field(default_factory=set)
    pins: dict[str, set[tuple[str, str]]] = field(default_factory=dict)
    local: dict[str, set[str]] = field(default_factory=dict)
    manifests: set[Project] = field(default_factory=set)
    direct: dict[Project, set[str]] = field(default_factory=dict)
    gaps: set[Project] = field(default_factory=set)
    workspaces: dict[Project, list[str]] = field(default_factory=dict)
    pnpm: dict[str, list[str]] = field(default_factory=dict)

    def covered(self, project: Project, resolved: dict[Project, set[str]]) -> bool:
        folder, ecosystem = project
        if project in resolved:
            direct = self.direct.get(project)
            if not direct or not all(lock.endswith(".txt") for lock in resolved[project]):
                return True
            # requirements-docs.txt says nothing about the packages pyproject.toml asks for.
            return direct <= {n for path, pins in self.pins.items() if _project(path) == project for n, _ in pins}
        for parent in PurePosixPath(folder).parents:
            root = "" if str(parent) == "." else str(parent)
            key = root, ecosystem
            relative = folder.removeprefix(root + "/")
            for lock in resolved.get(key, ()):
                if ecosystem == "PyPI" and lock != "uv.lock":
                    continue
                patterns = self.workspaces.get(key, [])
                if lock == "pnpm-lock.yaml":
                    patterns = self.pnpm.get(root, patterns)
                if _member(relative, patterns):
                    return True
        return False


def _add_lock(inputs: _Inputs, path: str, name: str, text: str, known: set[str]) -> None:
    inputs.locks.append(path)
    if name.endswith(".txt"):
        pins, unpinned = _requirements(text, path, known)
        inputs.pins[path] = pins
        if unpinned:
            inputs.gaps.add(_project(path))
        elif not pins:
            inputs.empty.add(path)
    elif _empty(name, text):
        inputs.empty.add(path)
    else:
        inputs.local[path] = _local(name, text)
        # Nobody has looked at what the packages of a pom.xml need. The others OSV-Scanner drops without a word.
        if name == "pom.xml" or name == "pipfile.lock" and _unversioned(text):
            inputs.gaps.add(_project(path))


def _inputs(ctx: base.Context) -> _Inputs:
    inputs = _Inputs(gaps={_project(e.path) for e in ctx.eligible.gaps})
    for entry in ctx.eligible.gaps:
        if entry.path.lower().rsplit("/", 1)[-1] == _PNPM:
            inputs.pnpm[_project(entry.path)[0]] = []
    known = set(ctx.eligible.paths)
    for path in ctx.eligible.paths:
        ctx.cancel.check()
        name = path.rsplit("/", 1)[-1].lower()
        project = _project(path)
        lock = name not in _MANIFESTS and name != _PNPM
        limit = limits.MAX_LOCKFILE if lock else limits.MAX_FILE
        try:
            with (ctx.root / path).open("rb") as f:
                raw = f.read(limit + 1)
            if len(raw) > limit:
                raise ValueError
            text = raw.decode("utf-8-sig")
            if name == _PNPM:
                inputs.pnpm[project[0]] = _pnpm_members(text)
            elif not lock:
                deps, members, inputs.direct[project] = _manifest(name, text)
                if deps:
                    inputs.manifests.add(project)
                if members:
                    inputs.workspaces[project] = members
            else:
                _add_lock(inputs, path, name, text, known)
        except _ERRORS:
            if name == _PNPM:
                inputs.pnpm[project[0]] = []
            inputs.gaps.add(project)
    return inputs


@dataclass
class _Advisory:
    ids: set[str]
    score: float | None
    summary: str = ""
    fixes: set[str] = field(default_factory=set)
    open: set[str] = field(default_factory=set)  # affected from here on, with no fix after it


def _advisories(item, ecosystem, name):
    if ecosystem == "PyPI":
        name = _pypi_name(name)
    if not all(isinstance(item.get(k, []), list) for k in ("groups", "vulnerabilities")):
        raise ValueError
    vulns = {v["id"]: v for v in item.get("vulnerabilities", [])}
    seen = set()
    for group in item.get("groups", []):
        ids = _strings(group["ids"])
        aliases = set(_strings(group.get("aliases", [])))
        raw = group.get("max_severity", "")
        if not isinstance(raw, str):
            raise ValueError
        score = float(raw) if raw else None
        if not ids or score is not None and not 0 <= score <= 10:
            raise ValueError
        advisory = _Advisory(aliases.union(ids), score)
        for vid in ids:
            seen.add(vid)
            vuln = vulns.get(vid)
            if not vuln:
                raise ValueError
            advisory.ids.update(_strings(vuln.get("aliases", [])))
            advisory.summary = advisory.summary or vuln.get("summary", "")
            for affected in vuln.get("affected", []):
                package = affected.get("package", {})
                if package.get("ecosystem") != ecosystem:
                    continue
                target = package.get("name", "")
                if (_pypi_name(target) if ecosystem == "PyPI" else target) != name:
                    continue
                for span in affected.get("ranges", []):
                    if span.get("type") != "GIT":
                        events = {k: _strings([e[k] for e in span["events"] if k in e])
                                  for k in ("introduced", "fixed", "last_affected")}
                        advisory.fixes.update(events["fixed"])
                        # shortcut: a range that ends without a fix counts as open to the end, until a report needs it
                        advisory.open.update(v for v in events["introduced"]
                                             if not any(_release(e) >= _release(v) for e in events["fixed"]))
        if not isinstance(advisory.summary, str) or not all(re.fullmatch(r"[\w.-]+", s) for s in advisory.ids):
            raise ValueError
        yield advisory
    if seen != vulns.keys():
        raise ValueError


def _is_local(pkg: dict, names: set[str]) -> bool:
    """A folder of this repository. Its name may be the name of an unrelated published package."""
    return (
        "source=LOCAL" in pkg.get("purl", "").partition("?")[2].split("&")
        or pkg["ecosystem"] == "npm" and (pkg["version"] == "0.0.0-use.local" or pkg["version"].startswith("workspace:"))
        or pkg["ecosystem"] == "PyPI" and _pypi_name(pkg["name"]) in names
    )


def _parse(result: process.Result, root: Path, paths: list[str], local: dict[str, set[str]]):
    expected = {(root / path).as_posix(): path for path in paths}
    packages = defaultdict(list)
    found = False
    data = json.loads(result.stdout.read_bytes())
    if not isinstance(data["results"], list):
        raise ValueError
    for source in data["results"]:
        path = expected.get(source["source"]["path"])
        if path is None or not isinstance(source["packages"], list):
            raise ValueError
        for item in source["packages"]:
            pkg = item["package"]
            ecosystem, name, version = pkg["ecosystem"], pkg["name"], pkg["version"]
            if not isinstance(version, str) or not isinstance(name, str) or not name or ecosystem not in (_project(path)[1], "GIT"):
                raise ValueError
            if version != version.strip():
                raise ValueError
            groups = list(_advisories(item, ecosystem, name))
            if groups and not version and not _is_local(pkg, local.get(path, set())):
                raise ValueError
            found |= bool(groups)
            rows = packages[path]  # present even if every package is local
            if not _is_local(pkg, local.get(path, set())):
                rows.append(((ecosystem, name, version), groups))
    if found != (result.exit_code == 1):
        raise ValueError
    return packages


def _merge(groups):
    by_id = {}
    for group in groups:
        for alias in list(group.ids):
            other = by_id.get(alias)
            if other is None or other is group:
                continue
            group.ids.update(other.ids)
            group.fixes.update(other.fixes)
            group.open.update(other.open)
            group.summary = group.summary or other.summary
            if other.score is not None and (group.score is None or group.score < other.score):
                group.score = other.score
        for alias in group.ids:
            by_id[alias] = group
    for alias, group in by_id.items():
        if alias == min(group.ids):
            yield group


def _numbers(version):
    parts = list(map(int, version.split(".")))
    while parts and parts[-1] == 0:
        parts.pop()
    return parts


def _release(version):
    """8.0.0-beta.1 -> [8]. Close enough to compare where affected ranges begin and end."""
    return _numbers(m[0]) if (m := re.match(r"[0-9]{1,12}(?:\.[0-9]{1,12})*", version)) else []


def _ordered(versions) -> bool:
    return all(re.fullmatch(r"[0-9]{1,12}(?:\.[0-9]{1,12})*", v) for v in versions)


def _fixes(installed, fixes):
    if _ordered([installed, *fixes]):
        current = _numbers(installed)
        return sorted((v for v in fixes if _numbers(v) > current), key=_numbers), True
    return sorted(fixes), len(fixes) <= 1


def package_key(details: str) -> str | None:
    """One key for all stored findings of a package. Hashed, because a name can be longer than a URL allows."""
    d = json.loads(details)
    if "package" not in d:  # SQLite may ask about a finding of another check before it filters by check
        return None
    name = _pypi_name(d["package"]) if d["ecosystem"] == "PyPI" else d["package"]
    return hashlib.sha256(json.dumps(["osv", d["ecosystem"], name]).encode()).hexdigest()[:16]


def _solves(version, fixes, open_from=()) -> bool:
    """Whether this version has one of the fixes. Fixes with other first numbers belong to other release lines."""
    if any(_release(v) <= _numbers(version) for v in open_from):  # it came back later and has no fix there
        return False

    def line(v):
        return v.split(".")[0].lstrip("0")

    later = [v for v in fixes if _numbers(v) > _numbers(version)]
    if not later:
        return True
    return line(version) in {line(v) for v in fixes if v not in later} and line(version) not in map(line, later)


def common_fix(details: list[dict]) -> str | None:
    """The version that solves all these findings of one package, or None if that is not certain."""
    name = details[0]["package"]
    if redact.HIDDEN in name or name.endswith("…"):  # this can be more than one package
        return None
    fixes = {v for d in details for v in d["fixed_versions"]}
    if not all(d["fixed_versions"] for d in details) or not _ordered(fixes | {d["version"] for d in details}):
        return None
    return next((v for v in sorted(fixes, key=_numbers)
                 if all(_solves(v, d["fixed_versions"], d.get("open_from", ())) for d in details)), None)


def common_remedy(details: list[dict], remedies: set[str]) -> str:
    if fixed := common_fix(details):
        return f"Update {details[0]['package']} to {fixed} or a later fixed version."
    return remedies.pop() if len(remedies) == 1 else "No single version is known to fix all of these. Check each one."


def _findings(packages):
    sources = defaultdict(set)
    groups = defaultdict(list)
    for path, rows in packages.items():
        for key, advisories in rows:
            sources[key].add(path)
            groups[key].extend(advisories)
    for key, items in groups.items():
        ecosystem, name, version = key
        for group in _merge(items):
            canonical = min(group.ids, key=lambda s: (not s.startswith("CVE-"), not s.startswith("GHSA-"), s))
            fixes, ordered = _fixes(version, group.fixes)
            if not fixes:
                remedy = "No fix is published."
            elif ordered:
                remedy = f"Update {name} to {fixes[0]} or a later fixed version."
            else:
                remedy = "Update to a fixed version listed for this advisory."
            yield RawFinding(
                rule_id=f"osv:{canonical}", title="Known vulnerability in a dependency",
                severity=rules.cvss(group.score), confidence="high", path=min(sources[key]),
                message=f"{name} {version} is affected by {canonical}: {group.summary or 'No summary available.'}",
                remediation=remedy, help_url=f"https://osv.dev/vulnerability/{canonical}",
                details=dict(ecosystem=ecosystem, package=name, version=version, advisories=sorted(group.ids),
                             fixed_versions=fixes, sources=sorted(sources[key]),
                             **({"open_from": sorted(group.open)} if fixes and group.open else {})),
                context=f"{ecosystem}|{name}|{canonical}", group=(*key, canonical),
            )


def _args(path: str) -> list[str]:
    parser = "requirements.txt" if path.lower().endswith(".txt") else ""
    return ["--lockfile", f"{parser}:{path}"]


def _batches(prefix, paths):
    def length(args):
        return len(subprocess.list2cmdline(args).encode("utf-16-le")) // 2

    size = start = length(prefix)
    batch = []
    for path in paths:
        extra = 1 + length(_args(path))
        if size + extra >= limits.MAX_COMMAND_CHARS:
            yield batch
            batch, size = [], start
        batch.append(path)
        size += extra
    if batch:
        yield batch


def _scan(ctx: base.Context, exe: Path, locks: list[str]):
    prefix = [
        exe, "scan", "source", "--config", base.TOOLS_DIR / "osv-scanner.toml",
        "--no-call-analysis=go", "--no-call-analysis=rust", "--no-resolve", "--all-packages", "--format", "json",
    ]

    def run(paths):
        ctx.cancel.check()
        args = [arg for path in paths for arg in _args(path)]
        return process.run(prefix + args, cwd=ctx.root, env=ctx.env, out_dir=ctx.scratch,
                           name="osv", cancel=ctx.cancel)

    for batch in _batches(prefix, locks):
        result = run(batch)
        if result.outcome == "exited" and result.exit_code == 127:
            # A single extraction error suppresses stdout for the entire batch.
            for path in batch:
                yield [path], run([path])
        else:
            yield batch, result


def _evaluate(ctx: base.Context, inputs: _Inputs, runs) -> CheckResult:
    gaps = inputs.gaps.copy()
    projects = inputs.manifests | gaps | {_project(p) for p in inputs.locks if p not in inputs.empty}
    packages = {}
    failure = None
    exit_code = None
    for batch, result in runs:
        ctx.cancel.check()
        if stopped := base.not_exited(result, len(projects)):
            return stopped
        exit_code = result.exit_code
        if exit_code == 128 and not inputs.manifests and all(p in inputs.empty for p in batch):
            continue
        try:
            if exit_code not in (0, 1):
                raise ValueError
            packages.update(_parse(result, ctx.root, batch, inputs.local))
        except _ERRORS:
            gaps.update(map(_project, batch))
            failure = base.failed("invalid_output", "OSV-Scanner did not return a usable result.",
                                  eligible=len(projects | gaps), exit_code=exit_code)
    if failure and not packages:
        return failure
    if not projects and not any(packages.values()):
        return CheckResult(Status.not_applicable, "no_dependencies", "No dependencies were declared.",
                           exit_code=exit_code)
    resolved, read = _resolved(ctx, inputs, packages, projects, gaps)
    if not resolved:
        return CheckResult(Status.unavailable, "no_resolved_versions", "No resolved dependency versions were found.",
                           eligible=len(projects), analysed=0, exit_code=exit_code)
    for project in inputs.manifests:
        ctx.cancel.check()
        if not inputs.covered(project, resolved):
            gaps.add(project)
    projects |= gaps
    eligible = Eligible([f"{eco}:{folder}" for folder, eco in projects], [])
    findings = list(_findings(packages))
    ctx.cancel.check()
    result = base.conclude(eligible, len(projects - gaps), findings, problem=_problem(gaps),
                           exit_code=failure.exit_code if failure else exit_code)
    result.read = frozenset(read)
    return result


def _problem(gaps: set[Project]) -> tuple[str, str] | None:
    if not gaps:
        return None
    names = ", ".join(
        f"{redact.HIDDEN if redact.looks_secret(folder) else folder or 'repository root'} ({eco})"
        for folder, eco in sorted(gaps)[:5]
    )
    more = f" and {len(gaps) - 5} more" if len(gaps) > 5 else ""
    return "incomplete_projects", f"Could not fully check {names}{more}."


def _resolved(ctx: base.Context, inputs: _Inputs, packages: dict, projects: set[Project], gaps: set[Project]):
    """The lockfiles with a version for each project, and the files that were read. Adds to `projects` and `gaps`."""
    resolved = defaultdict(set)
    read = set(packages)
    for path in inputs.locks:
        ctx.cancel.check()
        project = _project(path)
        rows = packages.get(path, [])
        if rows:
            projects.add(project)
        if path not in packages and path not in inputs.empty:
            gaps.add(project)
        if path in inputs.pins:
            reported = {(_pypi_name(name), version) for (_, name, version), _ in rows}
            if inputs.pins[path] - reported:
                gaps.add(project)
                read.discard(path)
        for (ecosystem, _, version), _ in rows:
            if version and ecosystem != "GIT":  # advisories for a Git commit are too sparse to prove anything
                resolved[project].add(path.rsplit("/", 1)[-1].lower())
            else:
                gaps.add(project)
    return resolved, read


class OsvCheck:
    key = "osv"
    category = "Dependencies"
    label = "Vulnerabilities"
    tool = "OSV-Scanner"
    nothing = "There are no supported lockfiles or dependency manifests."
    timeout = limits.CHECK_TIMEOUTS[key]

    def __init__(self, tools: Tools):
        self.exe = tools.osv

    def eligible(self, inventory: Inventory) -> Eligible:
        return inventory.select(_wanted)

    def probe(self, cancel: process.Cancel | None = None) -> Probe:
        return base.tool_version(self.exe, "--version", name=self.tool, cancel=cancel)

    def run(self, ctx: base.Context) -> CheckResult:
        try:
            ctx.cancel.check()
            inputs = _inputs(ctx)
            if inputs.locks and not self.exe:
                return CheckResult(Status.unavailable, "tool_missing", "OSV-Scanner is not installed.",
                                   eligible=len(inputs.manifests | inputs.gaps | set(map(_project, inputs.locks))),
                                   notes=_NOTES.copy())
            result = _evaluate(ctx, inputs, _scan(ctx, self.exe, inputs.locks) if inputs.locks else ())
            result.notes.extend(_NOTES)
            if inputs.locks and result.reason_code != "start_failed" and result.status != Status.not_applicable:
                result.notes.append(_SENT)
            return result
        except process.Stopped as stop:
            reason = "The scan was cancelled." if stop.outcome == "cancelled" else "It took too long and was stopped."
            return CheckResult(Status(stop.outcome), stop.outcome, reason, notes=_NOTES.copy())
