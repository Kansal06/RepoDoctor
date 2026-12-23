"""The points: what they reward, what they never hide, and that a gap never adds any."""

import json

import pytest

from repodoctor import score
from repodoctor.checks import ALL
from repodoctor.checks.gitleaks import GitleaksCheck
from repodoctor.checks.readme import ReadmeCheck
from repodoctor.checks.ruff import RuffCheck
from repodoctor.models import CheckResult, FileEntry, Inventory, RawFinding, Status
from repodoctor.redact import Cleaner

NOTHING = {"critical": 0, "blocked": False, "controls": []}
SECTIONS = {"purpose": True, "usage": True, "setup": True}
GOOD = {"LICENSE": "MIT", ".gitignore": "*.pyc", "README.md": "# Demo", "app.py": "x = 1\n", "tests/test_app.py": "x = 1\n",
        ".github/workflows/ci.yml": "steps:\n  - run: python -m pytest -q\n"}


def found(check, severity, n=1, path="app.py", rule="rule"):
    return [RawFinding(f"{check}:{rule}", "Title", severity, "high", "Message", "Fix", path=path, start_line=i + 1) for i in range(n)]


def calculate(tmp_path, files=GOOD, about=NOTHING, reasons=None, **changes):
    root = tmp_path / "repo"
    for path, text in files.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(text)
    entries = [FileEntry(p, len(t), "node_modules" not in p, "vendored" if "node_modules" in p else None) for p, t in files.items()]
    inventory = Inventory(entries, lines={e.path: files[e.path].count("\n") for e in entries if e.written and score.language(e.path)})
    for path, n in inventory.lines.items():
        inventory.languages[score.language(path)] = inventory.languages.get(score.language(path), 0) + n
    code = [p for p in files if p.endswith(".py")]
    results = {
        "safety": CheckResult(Status.passed), "gitleaks": CheckResult(Status.passed), "osv": CheckResult(Status.passed),
        "history": CheckResult(Status.passed), "pmd": CheckResult(Status.not_applicable),
        "ruff": CheckResult(Status.passed, analysed=len(code)) if code else CheckResult(Status.not_applicable),
        "eslint": CheckResult(Status.not_applicable), "links": CheckResult(Status.passed),
        "readme": CheckResult(Status.passed, facts={"sections": SECTIONS}), **changes,
    }
    result = score.calculate(results, reasons or {}, about, root, inventory, Cleaner(()))
    json.dumps(result)
    for area in result["areas"]:
        assert area["points"] is None or 0 <= area["points"] == 100 - sum(i["lost"] for i in area["items"])
        assert all(i["lost"] == 0 for i in area["items"] if i["ok"])
    return result, {a["key"]: a["points"] for a in result["areas"]}


def test_nothing_missing_is_100(tmp_path):
    result, points = calculate(tmp_path)
    assert (result["total"], result["limited"], set(points.values())) == (100, False, {100})
    assert sum(weight for weight, _ in score.AREAS.values()) == 100


@pytest.mark.parametrize(("severity", "one", "many"), [("critical", 39, 4), ("high", 59, 42), ("unrated", 59, 42), ("medium", 84, 62), ("low", 97, 86)])
def test_the_worst_problem_decides_the_range(tmp_path, severity, one, many):
    for check, area in (("gitleaks", "security"), ("history", "security"), ("safety", "security"), ("osv", "packages")):
        assert calculate(tmp_path, **{check: CheckResult(Status.findings, findings=found(check, severity))})[1][area] == one
        assert calculate(tmp_path, **{check: CheckResult(Status.findings, findings=found(check, severity, 100))})[1][area] == many
    # Smaller problems lower it too, but one critical problem is always worse than any number of high ones.
    both = found("osv", severity) + found("osv", "low", 50)
    assert calculate(tmp_path, osv=CheckResult(Status.findings, findings=both))[1]["packages"] < one


def test_limits_that_were_reached_cost_nothing(tmp_path):
    assert calculate(tmp_path, about=NOTHING, gitleaks=CheckResult(Status.findings, findings=found("gitleaks", "info")))[1]["security"] == 100


def test_a_serious_problem_is_not_hidden(tmp_path):
    result, _ = calculate(tmp_path, gitleaks=CheckResult(Status.findings, findings=found("gitleaks", "critical")))
    assert result["total"] == 71 and (result["focus"], result["after"]) == ("security", 100)
    # Tests have fewer points here, but the leaked password still comes first.
    files = {"README.md": "# Demo", "app.py": "x = 1\n"}
    result, points = calculate(tmp_path / "2", files, gitleaks=CheckResult(Status.findings, findings=found("gitleaks", "critical")))
    assert points["tests"] == 0 and result["focus"] == "security" and result["total"] < 60


@pytest.mark.parametrize("safety", [{**NOTHING, "critical": 1}, {**NOTHING, "blocked": True}])
def test_no_score_after_a_threat(tmp_path, safety):
    result, points = calculate(tmp_path, about=safety)
    assert result["total"] is None and result["reason"] and points == {}


@pytest.mark.parametrize("status", [Status.unavailable, Status.failed, Status.timed_out])
def test_what_was_not_checked_never_helps(tmp_path, status):
    gap = CheckResult(status, "x", "Why.")
    result, points = calculate(tmp_path, gitleaks=gap, reasons={"gitleaks": "Why."})
    assert result["total"] is None and "no score" in result["reason"] and points["security"] is None
    for check, area in (("osv", "packages"), ("ruff", "code"), ("readme", "docs")):
        result, points = calculate(tmp_path, reasons={check: "Why."}, **{check: gap})
        assert points[area] is None and result["total"] == 89 and result["limited"]
        assert next(a["reason"] for a in result["areas"] if a["key"] == area) == "Why."
    for control in ({"status": "unverified", "reason": None}, {"status": "limit", "reason": None}, {"status": "passed", "reason": "Partly."}):
        assert calculate(tmp_path, about={**NOTHING, "controls": [control]})[0]["total"] == 89
    for check in ("gitleaks", "osv", "ruff", "readme", "links"):
        partial = CheckResult(Status.partial, "x", "Some.", analysed=1, facts={"sections": SECTIONS})
        assert calculate(tmp_path, **{check: partial})[0]["total"] == 89


def test_a_serious_problem_never_looks_good(tmp_path):
    for severity in ("critical", "high", "unrated"):
        result, _ = calculate(tmp_path, osv=CheckResult(Status.findings, findings=found("osv", severity)))
        assert result["total"] <= 79 and result["after"] == 100
    both = {"osv": CheckResult(Status.findings, findings=found("osv", "high")), "gitleaks": CheckResult(Status.findings, findings=found("gitleaks", "critical"))}
    assert calculate(tmp_path, **both)[0]["after"] == 79  # the other one is still there


def test_other_languages_are_a_gap(tmp_path):
    none = {"ruff": CheckResult(Status.not_applicable), "osv": CheckResult(Status.not_applicable)}
    go = {**{k: v for k, v in GOOD.items() if not k.endswith(".py")}, "go.mod": "", "app.go": "package app\n", "app_test.go": "x\n",
          ".github/workflows/ci.yml": "run: go test ./...\n"}
    result, points = calculate(tmp_path, go, **none)
    assert points["code"] is points["packages"] is None and result["limited"] and result["total"] == 89 and points["tests"] == 100
    result, points = calculate(tmp_path / "2", {**GOOD, "app.go": "x\n" * 50})
    assert points["code"] == 100 and result["total"] == 89  # one Python file says little about a Go project
    result, points = calculate(tmp_path / "3", {"LICENSE": "", "README.md": "", "index.html": "x\n"}, **none)
    assert not result["limited"] and points["code"] is points["packages"] is None


def test_java_is_checked(tmp_path):
    java = {**{k: v for k, v in GOOD.items() if not k.endswith(".py")}, "pom.xml": "", "src/main/App.java": "class App {}\n", "src/test/AppTest.java": "x\n",
            ".github/workflows/ci.yml": "run: mvn -B verify\n"}
    result, points = calculate(tmp_path, java, ruff=CheckResult(Status.not_applicable), pmd=CheckResult(Status.passed, analysed=2))
    assert (result["total"], result["limited"], points["code"], points["packages"]) == (100, False, 100, 100)
    result, points = calculate(tmp_path / "2", java, ruff=CheckResult(Status.not_applicable), pmd=CheckResult(Status.unavailable, "not_installed"),
                               reasons={"pmd": "Not installed."})
    assert points["code"] is None and result["total"] == 89


def test_a_readme_that_nobody_could_read(tmp_path):
    result, points = calculate(tmp_path, readme=CheckResult(Status.partial, "format_not_supported", "Only Markdown."), reasons={"readme": "Only Markdown."})
    assert points["docs"] is None and result["total"] == 89


def test_code_is_the_share_of_files_without_problems(tmp_path):
    findings = found("ruff", "medium", 5, "a.py") + found("ruff", "low", 9, "a.py") + found("ruff", "low", 2, "b.py")
    result, points = calculate(tmp_path, ruff=CheckResult(Status.findings, analysed=20, findings=findings))
    assert points["code"] == 93  # 1 of 20 files, and a third of another one: 6.7
    broken = found("ruff", "medium", 1, "a.py", "invalid-syntax")
    assert calculate(tmp_path, ruff=CheckResult(Status.partial, analysed=0, findings=broken))[1]["code"] == 0
    # One small problem in a very large project still shows.
    assert calculate(tmp_path, ruff=CheckResult(Status.findings, analysed=5000, findings=found("ruff", "low")))[1]["code"] == 99


def test_documentation(tmp_path):
    missing = CheckResult(Status.findings, findings=found("readme", "medium", rule="missing"))
    assert calculate(tmp_path, readme=missing)[1]["docs"] == 0
    some = CheckResult(Status.findings, facts={"sections": {**SECTIONS, "usage": False}})
    result, points = calculate(tmp_path, readme=some, links=CheckResult(Status.not_applicable))
    items = next(a["items"] for a in result["areas"] if a["key"] == "docs")
    assert points["docs"] == 75 and [i["text"] for i in items if not i["ok"]] == ["The README may not explain how to use it"]
    assert not any("settings" in i["text"] for i in items)  # was not asked, so nothing is claimed about it
    assert calculate(tmp_path, links=CheckResult(Status.findings, findings=found("links", "low", 3)))[1]["docs"] == 91


@pytest.mark.parametrize(("files", "tests", "setup"), [
    ({"app.py": ""}, 0, 15),
    ({"app.py": "", "test_app.py": ""}, 80, 15),
    ({**{f"a{i}.py": "" for i in range(30)}, "tests/test_a.py": ""}, 53, 15),
    ({"app.py": "", "test_app.py": "", ".github/workflows/lint.yml": "run: ruff check . # test\n"}, 80, 50),
    ({"app.js": "", "app.test.js": "", ".travis.yml": "language: node_js\n"}, 100, 50),
    ({"src/lib.rs": "#[cfg(test)]\nmod tests {}\n", ".github/workflows/x.yaml": "run: cargo test --all\n"}, 100, 50),
    ({"app.py": "", "test_app.py": "", ".github/workflows/x.yml": "on: push\n# run: npm test\nrun: deploy # pytest\n"}, 80, 50),
    ({"app.py": "", "conftest.py": "", "tests/__init__.py": ""}, 0, 15),
    ({"math.c": "", "test_math.c": "", "Latest.java": "", "UserTests.cs": ""}, 80, 15),
    ({"app.py": "", "LICENSE.md": "", "web/.gitignore": ""}, 0, 65),
    ({"app.py": "", "web/node_modules/a/test/index.js": "", "web/.env": ""}, 0, 0),
    ({"app.py": "", "tests/app/.env": "", "tests/test_a.py": "", ".env.example": ""}, 80, 15),
    ({"notes.md": "", "LICENSE": ""}, None, 100),
    ({"index.html": "", "deploy.sh": ""}, None, 30),
])
def test_tests_and_setup_come_from_the_files(tmp_path, files, tests, setup):
    points = calculate(tmp_path, files)[1]
    assert (points["tests"], points["setup"]) == (tests, setup)


def test_maintainability(tmp_path):
    files = {**GOOD, "app.py": "x = 1\n" * 1000, "b.py": "x = 1\n" * 1000}
    result, points = calculate(tmp_path, files, ruff=CheckResult(Status.passed, analysed=3, facts={"complicated": [("b.py", 7), ("tests/test_app.py", 1)]}))
    area = next(a for a in result["areas"] if a["key"] == "upkeep")
    assert points["upkeep"] == 40 and [i["lost"] for i in area["items"]] == [50, 10]
    assert area["items"][0]["paths"] == ["app.py (1000 lines)", "b.py (1000 lines)"] and area["items"][1]["paths"] == ["b.py, line 7"]
    assert calculate(tmp_path / "2", {"a.java": "int x;\n"})[1]["upkeep"] == 100


def test_paths_are_cleaned(tmp_path):
    name = "AKIA" + "Q3EGXWZKPLRTNVBM"
    result, _ = calculate(tmp_path, {**GOOD, f"{name}/.env": ""})
    assert name not in json.dumps(result) and any(i["paths"] for a in result["areas"] for i in a["items"])


COMPLICATED = "def f(x):\n" + "".join(f"    if x == {i}:\n        return {i}\n" for i in range(20))


def test_saved_with_the_scan(lab, repo):
    repo.commit({**GOOD, "app.py": COMPLICATED, "web.js": COMPLICATED.replace("def f(x):", "export function f(x) {").replace(":\n", ") {\n")
                 .replace("if x ==", "if (x ===") + "}\n"})
    made = lab([RuffCheck, GitleaksCheck, ReadmeCheck])
    scan = made.wait(made.submit()["id"])
    # A complicated function is not a problem in the report. It only costs points.
    assert scan["state"] == "completed" and not any(f["rule_id"] == "ruff:C901" for f in made.client.get(f"/api/scans/{scan['id']}/findings").json()["items"])
    areas = {a["key"]: a for a in scan["score"]["areas"]}
    assert areas["upkeep"]["points"] == 80 and areas["upkeep"]["items"][1]["paths"] == ["app.py, line 1"]
    assert areas["tests"]["points"] == 100 and areas["packages"]["points"] is None and scan["score"]["total"] <= 89
    listed = made.client.get("/api/repositories").json()["items"][0]["scan"]
    assert listed["score"] == scan["score"]["total"]


def test_every_check_of_the_score_exists():
    assert {c.key for c in ALL} == {"ruff", "eslint", "pmd", "gitleaks", "history", "osv", "readme", "links"}


def test_eslint_counts_complicated_functions(tmp_path, tools):
    from repodoctor import process
    from repodoctor.checks.base import Context
    from repodoctor.checks.eslint import EslintCheck

    root = tmp_path / "repo"
    root.mkdir()
    body = "".join(f"  if (x === {i}) return {i};\n" for i in range(20))
    (root / "a.js").write_text(f"export function f(x) {{\n{body}}}\n// eslint-disable-next-line complexity\nexport function g(x) {{\n{body}}}\n")
    inventory, check = Inventory([FileEntry("a.js", 900, True)]), EslintCheck(tools)
    result = check.run(Context(root, tmp_path / "out", inventory, check.eligible(inventory), process.Cancel().within(60),
                               process.clean_env(tmp_path / "home")))
    assert (result.status, result.findings, result.suppressed) == (Status.passed, [], 0)
    assert result.facts["complicated"] == [("a.js", 1)]
