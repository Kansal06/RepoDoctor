"""Points out of 100 for seven areas, and one total. The report explains every lost point."""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path

from .checks.readme import LICENSE
from .inventory import language
from .models import GAPS, SEVERITIES, USABLE, CheckResult, Inventory, Status

VERSION = 2
# Share of the total in percent, and the category of the problems behind an area
AREAS = {
    "security": (25, "Security"), "code": (20, "Code quality"), "tests": (15, None), "docs": (15, "Documentation"),
    "packages": (15, "Dependencies"), "upkeep": (5, None), "setup": (5, None),
}
MAX_WITH_GAPS = 89  # what was not checked must not look very good
MAX_WITH_SERIOUS = 79  # and a critical, high or unrated problem must not look good
MAX_LINES = 500

# The worst problem decides the range, the number of problems decides the place in it.
_RANGE = {"critical": (0, 39), "high": (40, 59), "unrated": (40, 59), "medium": (60, 84), "low": (85, 97)}
_WEIGHT = {"critical": 10, "high": 4, "unrated": 4, "medium": 1.5, "low": 0.4}

_LINTED = {"Python", "JavaScript", "TypeScript", "Java"}
_LINTERS = ("ruff", "eslint", "pmd")
_NOT_CODE = {None, "HTML", "CSS", "SCSS", "SQL", "Shell", "PowerShell", "Jupyter Notebook"}
_TEST = re.compile(
    r"(^|/)(tests?|__tests__|specs?|e2e|cypress)/|(^|/)test_[^/]*\.\w+$|_tests?\.\w+$|(^|/)conftest\.py$"
    r"|[._-](test|spec)\.[cm]?[jt]sx?$|(?-i:Tests?\.(java|kt|scala|cs|swift|php))$", re.I)
_HELPER = re.compile(r"(^|/)(conftest|__init__)\.py$")  # stands next to tests, but is none
# Package files that OSV-Scanner could read, but RepoDoctor does not yet
_OTHER_PACKAGES = re.compile(
    r"(^|/)(go\.mod|cargo\.(toml|lock)|composer\.(json|lock)|gemfile(\.lock)?|pubspec\.yaml|mix\.exs"
    r"|package\.swift|packages\.config|[^/]+\.(cs|fs|vb)proj)$", re.I)
_CI = re.compile(
    r"\.github/workflows/[^/]+\.ya?ml|\.gitlab-ci\.yml|\.travis\.yml|\.circleci/config\.yml|azure-pipelines\.yml"
    r"|bitbucket-pipelines\.yml|\.?appveyor\.yml|Jenkinsfile")
_RUNS_TESTS = re.compile(
    rb"\b(?:pytest|unittest|tox|nox|vitest|jest|mocha|playwright|cypress|phpunit|rspec|ctest)\b"
    rb"|\b(?:npm|pnpm|yarn|bun|go|cargo|dotnet|make|deno|mvnw?|gradlew?|hatch|just|task|rake|swift|flutter)\b[^\n#]{0,60}?\b(?:test|tests|verify|check)\b")
_COMMENT = re.compile(rb"(?m)(?:^|(?<=\s))#.*$")
_JUNK = re.compile(
    r"(^|/)(node_modules|__pycache__|\.venv|venv)/|(^|/)(\.env(\.local|\.production)?|\.DS_Store|Thumbs\.db)$|\.(pyc|class)$", re.I)


def calculate(results: dict[str, CheckResult], reasons: dict[str, str | None], safety: dict, root: Path,
              inventory: Inventory, clean) -> dict:
    """`reasons` are the checks' own words, already cleaned. Paths are cleaned here."""
    if safety["critical"] or safety["blocked"]:
        return {"version": VERSION, "total": None, "reason": "There is no score, because the other checks were not run.", "areas": []}
    missing = CheckResult(Status.unavailable)
    results = {k: results.get(k, missing) for k in ("safety", "gitleaks", "history", *_LINTERS, "osv", "readme", "links")}
    reasons = {k: reasons.get(k) for k in results}
    areas = {"security": _security(results, reasons, safety), "code": _code(results, reasons, inventory),
             **_project(results, root, inventory), "docs": _docs(results, reasons), "packages": _packages(results, reasons, inventory)}
    rows = []
    for key, (weight, category) in AREAS.items():
        row = {"key": key, "weight": weight, "category": category, "points": None, "needed": True, "partial": False,
               "reason": None, "items": [], **areas[key]}
        for item in row["items"]:
            item["paths"] = [clean.text(p) for p in item["paths"]]
        rows.append(row)
    points = {r["key"]: r["points"] for r in rows if r["points"] is not None}
    if "security" not in points:
        return {"version": VERSION, "total": None, "areas": rows,
                "reason": "There is no score, because the check for passwords and keys gave no result."}
    limited = any(r["partial"] or r["needed"] and r["points"] is None for r in rows)
    # A serious problem comes first, even when another area has fewer points.
    risky = [k for k in ("security", "packages") if points.get(k, 100) < 60]
    focus = min(risky or points, key=lambda k: points[k])
    return {
        "version": VERSION, "total": _total(points, limited), "reason": None, "limited": limited, "areas": rows,
        "focus": focus, "after": _total({**points, focus: 100}, limited),
    }


def _total(points: dict[str, int], limited: bool) -> int:
    average = sum(p * AREAS[k][0] for k, p in points.items()) / sum(AREAS[k][0] for k in points)
    # The weaker one of these two counts extra, so a good README cannot hide a serious problem.
    weaker = min(points[k] for k in ("security", "packages") if k in points)
    return min(round(0.7 * average + 0.3 * weaker), MAX_WITH_GAPS if limited else 100, MAX_WITH_SERIOUS if weaker < 60 else 100)


def _area(items: list[tuple[str, float, list[str]]], *, partial: bool = False) -> dict:
    """Items are (text, lost points, examples). They are rounded so that together they are what is missing to 100."""
    rows, exact, before = [], 0.0, 0
    for text, lost, paths in items:
        exact = min(100.0, exact + lost)
        now = math.ceil(exact - 1e-6)
        rows.append({"text": text, "ok": lost == 0, "lost": now - before, "paths": paths[:5]})
        before = now
    return {"points": 100 - before, "items": rows, "partial": partial}


def _list(items: list[tuple[int, float, str, str, list[str]]], *, partial: bool = False) -> dict:
    """Items are (weight, how much of it is there from 0 to 1, text when it is there, text when not, examples)."""
    full = sum(weight for weight, *_ in items)
    return _area([(good if there >= 1 else bad, 100 * weight * (1 - min(1, there)) / full, paths)
                  for weight, there, good, bad, paths in items], partial=partial)


def _worst(findings, good: str, one: str, many: str, partial: bool) -> dict:
    counts = Counter(f.severity for f in findings if f.severity != "info")
    if not counts:
        return _area([(good, 0, [])], partial=partial)
    kinds = [s for s in SEVERITIES if counts[s]]
    low, high = _RANGE[kinds[0]]
    size = sum(_WEIGHT[s] * counts[s] for s in kinds) / _WEIGHT[kinds[0]]
    parts = [f"{counts[s]} {'not rated' if s == 'unrated' else s}" for s in kinds]
    text = (", ".join(parts[:-1]) + " and " if parts[1:] else "") + parts[-1]
    return _area([(f"{text} {one if counts.total() == 1 else many}", 100 - round(low + (high - low) / size ** 0.5), [])], partial=partial)


def _security(results, reasons, safety) -> dict:
    if results["gitleaks"].status not in USABLE:
        return {"reason": reasons["gitleaks"]}
    gap = any(results[k].status in GAPS for k in ("gitleaks", "history")) or any(c["status"] in ("limit", "unverified") or c["reason"] for c in safety["controls"])
    return _worst([f for k in ("safety", "gitleaks", "history") for f in results[k].findings],
                  "No passwords, keys or suspicious files found", "problem", "problems", gap)


def _packages(results, reasons, inventory: Inventory) -> dict:
    osv = results["osv"]
    if osv.status is Status.not_applicable:
        if any(_OTHER_PACKAGES.search(p) for p in inventory.by_path):
            return {"reason": "RepoDoctor can only check the packages of Python, JavaScript and Java projects."}
        return {"needed": False, "reason": "There are no package files."}
    if osv.status not in USABLE:
        return {"reason": reasons["osv"]}
    return _worst(osv.findings, "No known security holes", "known security hole", "known security holes", osv.status in GAPS)


def _code(results, reasons, inventory: Inventory) -> dict:
    checks = {k: results[k] for k in _LINTERS if results[k].status is not Status.not_applicable}
    other = sum(n for lang, n in inventory.languages.items() if lang not in _NOT_CODE | _LINTED)
    if not checks:
        if other:
            return {"reason": "RepoDoctor can only check Python, JavaScript and Java code for mistakes."}
        return {"needed": False, "reason": "There is no program code."}
    usable = [r for r in checks.values() if r.status in USABLE]
    findings = [f for r in usable for f in r.findings]
    # A file with a syntax error is not analysed further, but it was looked at.
    broken = {f.path for f in findings if f.rule_id in ("ruff:invalid-syntax", "eslint:syntax")}
    n = sum(r.analysed or 0 for r in usable) + len(broken)
    if not n:
        return {"reason": next(reasons[k] for k in checks)}
    bugs = {f.path for f in findings if f.severity != "low"}
    small = {f.path for f in findings} - bugs
    items = [(f"{len(paths)} of {n} files {'has' if len(paths) == 1 else 'have'} a {kind}", cost * len(paths) / n, [])
             for paths, cost, kind in ((bugs, 100, "likely mistake"), (small, 100 / 3, "small problem")) if paths]
    return _area(items or [(f"No mistakes found in {n} {'file' if n == 1 else 'files'}", 0, [])],
                 # Mostly another language: then these files say little about the project.
                 partial=any(r.status in GAPS for r in checks.values()) or other > sum(inventory.languages.get(k, 0) for k in _LINTED))


def _docs(results, reasons) -> dict:
    readme, links = results["readme"], results["links"]
    if readme.status not in USABLE:
        return {"reason": reasons["readme"]}
    if any(f.rule_id == "readme:missing" for f in readme.findings):
        return _area([("There is no README file", 100, [])])
    if readme.status is Status.partial and not readme.facts.get("sections"):  # it is there, but nobody read it
        return {"reason": reasons["readme"]}
    items = [(30, 1, "There is a README file", "", [])]
    for section, weight, what in (("purpose", 15, "what the project is"), ("usage", 20, "how to use it"),
                                  ("setup", 15, "how to install it"), ("configuration", 10, "the settings")):
        if (there := readme.facts.get("sections", {}).get(section)) is not None:
            items.append((weight, there, f"The README explains {what}", f"The README may not explain {what}", []))
    if links.status in USABLE:
        n = len({(f.path, f.start_line, f.context) for f in links.findings})
        items.append((10, 1 / (1 + n), "The links inside the project work", f"{n} {'link' if n == 1 else 'links'} inside the project "
                      f"{'does' if n == 1 else 'do'} not work", []))
    return _list(items, partial=readme.status in GAPS or links.status in GAPS)


def _project(results, root: Path, inventory: Inventory) -> dict[str, dict]:
    """Testing, maintainability and project setup. The files are only read, nothing is run."""
    def read(path: str) -> bytes:
        try:
            return (root / path).read_bytes() if inventory.by_path[path].written else b""
        except OSError:  # a virus scanner can remove a file at any time
            return b""

    paths = list(inventory.by_path)
    code = [p for p in inventory.lines if language(p) not in _NOT_CODE and not inventory.by_path[p].reason]
    tests = [p for p in code if _TEST.search(p) and not _HELPER.search(p) or p.endswith(".rs") and b"#[cfg(test)]" in read(p)]
    own = [p for p in code if not _TEST.search(p)]
    ci = [p for p in paths if _CI.fullmatch(p)]
    junk = [p for p in paths if _JUNK.search(p) and not _TEST.search(p)]
    n = len(junk)
    setup = [
        (35, any(LICENSE.fullmatch(p) and language(p) in (None, "HTML") for p in paths), "There is a license file", "There is no license file", []),
        (15, not junk, "No files that do not belong in the project",
         f"{n} {'file does' if n == 1 else 'files do'} not belong in the project", junk),
    ]
    if not code:
        none = {"needed": False, "reason": "There is no program code."}
        return {"tests": none, "upkeep": none, "setup": _list(setup)}
    setup[1:1] = [
        (35, bool(ci), "There are automatic checks, such as GitHub Actions", "No automatic checks found, such as GitHub Actions", []),
        (15, any(p.rpartition("/")[2] == ".gitignore" for p in paths), "There is a .gitignore file", "There is no .gitignore file", []),
    ]
    amount = f"{len(tests)} test {'file' if len(tests) == 1 else 'files'} for {len(own)} code {'file' if len(own) == 1 else 'files'}"
    testing = _list([
        (50, bool(tests), "There are tests", "No tests found", []),
        (30, 3 * len(tests) / max(1, len(own)), amount, amount, []),
        # Travis runs the tests without being told how
        (20, bool(tests) and any(p == ".travis.yml" or _RUNS_TESTS.search(_COMMENT.sub(b"", read(p))) for p in ci),
         "The automatic checks run the tests", "No automatic check runs the tests", []),
    ])
    return {"tests": testing, "upkeep": _upkeep(results, inventory, own), "setup": _list(setup)}


def _upkeep(results, inventory: Inventory, own: list[str]) -> dict:
    if not own:
        return {"needed": False, "reason": "There is no program code apart from the tests."}
    checks = [results[k] for k in _LINTERS if results[k].status is not Status.not_applicable]
    total = sum(inventory.lines[p] for p in own)
    long = sorted((p for p in own if inventory.lines[p] > MAX_LINES), key=lambda p: -inventory.lines[p])
    names = set(own)
    hard = sorted({(p, line) for r in checks for p, line in r.facts.get("complicated", ()) if p in names})
    extra = sum(inventory.lines[p] - MAX_LINES for p in long)
    items = [
        (f"{len(long)} {'file is' if len(long) == 1 else 'files are'} longer than {MAX_LINES} lines" if long
         else f"No file is longer than {MAX_LINES} lines", 100 * extra / max(1, total), [f"{p} ({inventory.lines[p]} lines)" for p in long]),
    ]
    if checks:
        items.append((f"{len(hard)} very complicated {'function' if len(hard) == 1 else 'functions'}" if hard
                      else "No very complicated functions found", 20 * len(hard) / max(1, total / 1000), [f"{p}, line {line}" for p, line in hard]))
    return _area(items, partial=any(r.status in GAPS for r in checks))
