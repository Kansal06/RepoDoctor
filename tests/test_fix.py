"""The Fix button: what it changes, what it leaves alone, and what it must never do."""

import io
import json
import time
import tomllib
import zipfile
from dataclasses import replace

import pytest
from conftest import Lab, fake_github_token

from repodoctor import fix, process
from repodoctor.checks import ALL, gitleaks, links, ruff
from repodoctor.models import CheckResult, FileEntry, Inventory, Probe, RawFinding, Status


def osv_finding(name="pkg", version="1.2.0", fixed=("1.2.5",), source="package-lock.json", vuln="CVE-1", ecosystem="npm"):
    return RawFinding(
        f"osv:{vuln}", "Known vulnerability in a dependency", "high", "high", "m", "r", path=source,
        details=dict(package=name, version=version, ecosystem=ecosystem, fixed_versions=list(fixed), sources=[source]),
        context=f"{ecosystem}|{name}|{vuln}", group=(ecosystem, name, version, vuln))


class FakeOsv:
    """Reports every package that has version 1.2.0 in a package-lock.json, and `after` for any other version."""

    key, category, label, tool, nothing = "osv", "Dependencies", "Vulnerabilities", "fake", "Nothing."

    def __init__(self, after=()):
        self.after = after

    def eligible(self, inventory):
        return inventory.select(lambda p: p.endswith("package-lock.json"))

    def probe(self, cancel=None):
        return Probe("1")

    def run(self, ctx):
        found = []
        for path in ctx.eligible.paths:
            data = json.loads((ctx.root / path).read_text("utf-8"))
            for key, entry in data["packages"].items():
                if entry["version"] == "1.2.0" and key:
                    found.append(osv_finding(key.rpartition("/")[2], source=path))
                elif key:
                    found += self.after
        return CheckResult(Status.findings if found else Status.passed, eligible=1, analysed=1, findings=found,
                           read=frozenset(ctx.eligible.paths))


def wait(lab, scan):
    end = time.monotonic() + 60
    while time.monotonic() < end:
        view = lab.client.get(f"/api/scans/{scan}/fix").json()
        if view["state"] != "running":
            return view
        time.sleep(0.05)
    raise AssertionError("the repair did not end")


def scanned(lab):
    scan = lab.submit()["id"]
    lab.worker.start()
    end = time.monotonic() + 90
    while lab.get(scan)["state"] in ("queued", "running"):
        assert time.monotonic() < end
        time.sleep(0.05)
    assert lab.get(scan)["state"] == "completed", lab.get(scan)
    return scan


@pytest.fixture
def lab(tmp_path, repo, tools):
    made = []

    def make(files, checks=(links.LinksCheck, ruff.RuffCheck, gitleaks.GitleaksCheck), tools=tools):
        repo.commit(files)
        made.append(Lab(tmp_path / "lab", {"octo/demo": repo.path}, tools, list(checks)))
        return made[0]

    (tmp_path / "lab").mkdir()
    yield make
    for one in made:
        one.worker.stop()


def test_repairs_links_and_code_and_nothing_else(lab, repo):
    token = fake_github_token()
    readme = (f"# Demo\r\n\r\n[me](github.com/me) and [list](#Fun)\r\n\r\n[old](github.com/old) {token}\r\n\r\n"
              "[gone](lost.txt)\r\n\r\n## Fun/Tools\r\n")
    app = lab({
        "README.md": readme, "a.py": "import os\nimport sys\n\n\ndef f(x=[]):\n    print(sys.argv, x)\n",
        "keeps.py": "import json\n", "uses.py": "from keeps import json\n\nprint(json)\n",
        "keeps2.py": "import json\n", "uses2.py": "import keeps2 as k\n\nprint(k.json)\n",
        "conftest.py": "import os\n", "evil.py": "import os\nopen('ran', 'w')\n", "plug.py": "import a\nimport os\n",
    })
    scan = scanned(app)
    assert app.get(scan)["fixable"] is True
    assert app.client.get(f"/api/scans/{scan}/fix").json()["state"] == "none"
    assert app.client.post(f"/api/scans/{scan}/fix").status_code == 202
    view = wait(app, scan)
    assert view["state"] == "done", view
    result = view["result"]
    assert result["fixed"] == {"links": 3, "ruff": 2} and result["new"] == [] and result["unchecked"] == []
    left = {(x["what"], x["path"]): x["count"] for x in result["left"]}
    assert left[("Broken link", "README.md")] == 1 and ("Unused import", "keeps.py") in left and ("Unused import", "conftest.py") in left
    assert ("Unused import", "keeps2.py") in left
    assert left[("Unused import", "plug.py")] == 2  # importing a module of the project can switch something on
    assert any("4 Python files keep" in n for n in result["notes"]) and any("did not open" in n for n in result["notes"])

    reply = app.client.get(f"/api/scans/{scan}/fix/files")
    assert reply.headers["content-disposition"] == 'attachment; filename="demo-fixed-files.zip"'
    files = zipfile.ZipFile(io.BytesIO(reply.content))
    assert sorted(files.namelist()) == ["README.md", "a.py", "evil.py"]
    # Byte for byte the same file, line endings and token included, except for the three links.
    assert files.read("README.md").decode() == readme.replace("(github.com", "(https://github.com").replace("#Fun", "#funtools")
    assert files.read("a.py").decode().startswith("import sys\n") and "x=[]" in files.read("a.py").decode()

    # The page shows every change, but never the secret next to one.
    assert token not in json.dumps(view)
    shown = {f["path"]: f["changes"] for f in result["files"]}
    assert shown["README.md"][0] == {"line": 3, "old": "[me](github.com/me) and [list](#Fun)",
                                     "new": "[me](https://github.com/me) and [list](#funtools)"}
    assert "withheld" in shown["README.md"][1]["old"] and "withheld" in shown["README.md"][1]["new"]
    assert shown["a.py"] == [{"line": 1, "old": "import os", "new": None}]
    end = time.monotonic() + 10
    while any(p.name.startswith("fix") for p in (app.folder / "w").iterdir()):
        assert time.monotonic() < end
        time.sleep(0.05)

    # A later commit: changed files made from the old one would undo it.
    repo.commit({"README.md": "# New\n"})
    app.client.post(f"/api/scans/{scan}/fix")
    assert wait(app, scan)["error"]["code"] == "project_changed"
    assert app.client.get(f"/api/scans/{scan}/fix/files").status_code == 404


def test_nothing_stays_after_the_repository_is_deleted(lab):
    app = lab({"README.md": "[me](github.com/me)\n"})
    scan = scanned(app)
    app.client.post(f"/api/scans/{scan}/fix")
    wait(app, scan)
    repository = app.get(scan)["repository"]["id"]
    assert app.client.delete(f"/api/repositories/{repository}").status_code == 204
    assert app.client.get(f"/api/scans/{scan}/fix").status_code == 404
    assert app.client.get(f"/api/scans/{scan}/fix/files").status_code == 404


def test_a_report_without_a_repair_has_no_button(lab):
    app = lab({"README.md": "[gone](lost.txt)\n"})
    scan = scanned(app)
    assert app.get(scan)["fixable"] is False
    assert app.client.get(f"/api/scans/{scan}/steps").json()["items"][0]["fixable"] is False
    assert app.client.post(f"/api/scans/{scan}/fix").json()["error"]["code"] == "nothing_to_fix"


LOCK = {"lockfileVersion": 3, "packages": {
    "": {"name": "demo", "version": "1.0.0"},
    "node_modules/pkg": {"version": "1.2.0", "resolved": "https://registry.npmjs.org/pkg/-/pkg-1.2.0.tgz"}}}


@pytest.fixture
def npm(tmp_path, tools):
    """npm(version) -> tools with an npm that writes this version, and remembers how it was called."""

    def make(version, code=0):
        script = tmp_path / "npm-cli.js"
        script.write_text(
            "const fs = require('fs'); const f = 'package-lock.json'; const d = JSON.parse(fs.readFileSync(f));"
            f"fs.writeFileSync({json.dumps(str(tmp_path / 'called.json'))}, JSON.stringify([process.argv.slice(2), fs.readdirSync('.')]));"
            f"d.packages['node_modules/pkg'].version = '{version}'; fs.writeFileSync(f, JSON.stringify(d)); process.exit({code})")
        return replace(tools, npm=script)

    return make


def test_npm_sees_only_its_own_files_and_the_result_is_checked_again(lab, npm, tmp_path):
    app = lab({"package.json": '{"name": "demo"}', "package-lock.json": json.dumps(LOCK), ".npmrc": "registry=http://127.0.0.1:1/",
               "index.js": "x"}, [FakeOsv([osv_finding(version="1.2.5", vuln="CVE-2")])], npm("1.2.5"))
    scan = scanned(app)
    app.client.post(f"/api/scans/{scan}/fix")
    result = wait(app, scan)["result"]
    assert result["fixed"] == {"osv": 1}
    assert result["files"][0]["packages"] == [{"name": "pkg", "from": ["1.2.0"], "to": ["1.2.5"]}]
    assert [n["what"] for n in result["new"]] == ["pkg 1.2.5"]  # the new version has a problem of its own
    args, seen = json.loads((tmp_path / "called.json").read_text())
    assert seen == ["package-lock.json", "package.json"]
    assert args[-2:] == ["--", "pkg"] and {"--ignore-scripts", "--package-lock-only", "--allow-git=none", "--allow-remote=none"} <= set(args)


@pytest.mark.parametrize("again", [
    CheckResult(Status.failed, "offline", "No connection.", eligible=1),
    CheckResult(Status.partial, "incomplete_projects", "Could not fully check it.", eligible=1, analysed=1),  # as before, but without this file
])
def test_nothing_is_offered_that_could_not_be_checked_again(lab, npm, again):
    class Once(FakeOsv):
        def run(self, ctx):
            result = super().run(ctx)
            return result if result.findings else again

    app = lab({"package.json": "{}", "package-lock.json": json.dumps(LOCK)}, [Once()], npm("1.2.5"))
    scan = scanned(app)
    app.client.post(f"/api/scans/{scan}/fix")
    view = wait(app, scan)
    assert view["error"]["code"] == "fix_unverified" and view["result"] is None


def work(tmp_path, tools, files):
    root = tmp_path / "src"
    for path, text in files.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_bytes(text.encode())
    return fix._Repo(root, tmp_path / "t", tools, Inventory([FileEntry(p, 1, True) for p in files]), process.Cancel())


def with_entry(**values):
    entry = {**LOCK["packages"]["node_modules/pkg"], **values}
    return {**LOCK, "packages": {**LOCK["packages"], "node_modules/pkg": entry}}


@pytest.mark.parametrize(("lock", "version", "code", "why"), [
    ({**LOCK, "lockfileVersion": 1}, "1.2.5", 0, "old format"),
    (with_entry(resolved="git+ssh://git@github.com/x/y.git#1"), "1.2.5", 0, "outside the npm registry"),
    ({**LOCK, "packages": {**LOCK["packages"], "other": {"version": "1.0.0"}}}, "1.2.5", 0, "package.json"),
    ({**LOCK, "packages": {**LOCK["packages"], "node_modules/x": {"link": True, "resolved": "../../x"}}}, "1.2.5", 0, "could not read"),
    ({**LOCK, "packages": {**LOCK["packages"], "node_modules/../../x": {"version": "1.0.0"}}}, "1.2.5", 0, "could not read"),
    (with_entry(dependencies={"x": "http://127.0.0.1:1/x.tgz"}), "1.2.5", 0, "outside the npm registry"),
    (LOCK, "2.0.0", 0, "another major version"),
    (LOCK, "1.2.5", 1, "could not update"),
])
def test_npm_refuses(tmp_path, npm, lock, version, code, why):
    repo = work(tmp_path, npm(version, code), {"package.json": "{}", "package-lock.json": json.dumps(lock)})
    fix._packages(repo, [osv_finding()])
    assert why in repo.why["package-lock.json"] and repo.before == {}


@pytest.mark.parametrize(("manifest", "why"), [
    ({"workspaces": ["../../**"]}, "workspaces"), ({"workspaces": {"packages": ["{.,x}./{.,x}./a"]}}, "workspaces"),
    ({"workspaces": ["C:/Users/**"]}, "workspaces"), ({"dependencies": {"x": "file:../../x"}}, "outside the npm registry"),
    ({"dependencies": {"x": "me/repo"}}, "outside the npm registry"), ({"overrides": {"a": {"b": "git+ssh://x/y"}}}, "outside the npm registry"),
    ({"dependencies": {"x": "npm:file:../x"}}, "outside the npm registry"),
    ({"workspaces": ["packages/*", "!packages/old"], "dependencies": {"x": "npm:@a/b@^1.2.0", "y": "~1.2 || >=3 <4", "z": "latest"}}, None),
])
def test_npm_is_never_led_out_of_its_folder(tmp_path, npm, manifest, why):
    repo = work(tmp_path, npm("1.2.5"), {"package.json": json.dumps(manifest), "package-lock.json": json.dumps(LOCK)})
    fix._packages(repo, [osv_finding()])
    assert (why or "") in repo.why.get("package-lock.json", "") and bool(repo.before) == (tmp_path / "called.json").exists() == (why is None)


UV_LOCK = """version = 1
requires-python = ">=3.12"

[[package]]
name = "app"
version = "1"
source = { virtual = "." }
dependencies = [{ name = "near" }]

[[package]]
name = "near"
version = "3.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "pkg" }]

[[package]]
name = "pkg"
version = "1.2.0"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "old" }
"""


@pytest.mark.parametrize(("needs", "accept", "why"), [("", 0, None), ("", 2, "did not accept"), ("extra", 0, "do not fit")])
def test_uv_lock_changes_only_the_entry_of_the_package(tmp_path, tools, fake_exe, needs, accept, why):
    answer = UV_LOCK.replace('"1.2.0"', '"1.2.6"').replace('"old"', '"new"')
    answer += f'dependencies = [{{ name = "{needs}" }}]\n' if needs else ""
    uv = fake_exe("uv", f"""
import json, os, sys
from pathlib import Path
here = Path.cwd()
assert "--no-build" in sys.argv and os.environ["UV_PYTHON"] and not (here / ".python-version").exists()
if "--check" in sys.argv:
    assert "--offline" in sys.argv and "1.2.6" in (here / "uv.lock").read_text("utf-8")
    sys.exit({accept})
asked = (here / "pyproject.toml").read_text("utf-8")
assert '"pkg>=1.2.5,<2", "near==3.0"' in asked and "app" not in asked, asked
(here / "uv.lock").write_text({answer!r}, "utf-8", newline="\\n")
""")
    old = UV_LOCK.replace("\n", "\r\n")
    repo = work(tmp_path, replace(tools, uv=uv), {"uv.lock": old, "pyproject.toml": "[project]\n", ".python-version": "x"})
    fix._packages(repo, [osv_finding(source="uv.lock", ecosystem="PyPI")])
    if why:
        assert why in repo.why["uv.lock"] and repo.before == {}
    else:
        assert repo.why == {}
        assert (repo.root / "uv.lock").read_bytes().decode() == old.replace('"1.2.0"', '"1.2.6"').replace('"old"', '"new"')
        assert repo.packages["uv.lock"] == [{"name": "pkg", "from": ["1.2.0"], "to": ["1.2.6"]}]


@pytest.mark.parametrize(("toml", "fine"), [
    ('[tool.uv.workspace]\nmembers = ["../../**"]', False), ('[tool.uv.workspace]\nmembers = ["libs/*"]\nexclude = ["libs/old"]', True),
    ('[tool.uv.sources]\nx = { path = "//127.0.0.1/share/x" }', False), ('[tool.uv.sources]\nx = { path = "../x" }', False),
    ("[tool.uv.sources]\nx = { path = '\\\\127.0.0.1\\share' }", False), ('[tool.uv.sources]\nx = { git = "https://127.0.0.1/x" }', False),
    ('[tool.uv.sources]\nx = [{ index = "cpu", marker = "sys_platform == \'win32\'" }]', True), ('[[tool.uv.index]]\nurl = "C:/Users"', False),
    ('[project]\ndependencies = ["x @ file:///C:/x.whl"]', False), ('[dependency-groups]\ndev = ["x>=1,<2 ; python_version > \'3\'"]', True),
])
def test_uv_is_never_led_out_of_its_folder(toml, fine):
    if fine:
        fix._uv_only(tomllib.loads(toml))
    else:
        with pytest.raises(fix._Refused):
            fix._uv_only(tomllib.loads(toml))


@pytest.mark.parametrize("source", ['{ git = "https://127.0.0.1/x" }', '{ registry = "//127.0.0.1/share" }', '{ editable = "../../x" }'])
def test_uv_never_sees_a_lockfile_that_leads_away(tmp_path, tools, source):
    lock = UV_LOCK.replace('{ virtual = "." }', source)
    repo = work(tmp_path, replace(tools, uv=tools.python), {"uv.lock": lock, "pyproject.toml": ""})
    fix._packages(repo, [osv_finding(source="uv.lock", ecosystem="PyPI")])
    assert "another folder or address" in repo.why["uv.lock"] and not (tmp_path / "t").exists()


@pytest.mark.parametrize("name", ["x @ http://127.0.0.1:1/x.whl", "-r evil"])
def test_uv_never_sees_a_name_that_is_an_address(tmp_path, tools, name):
    lock = UV_LOCK.replace('name = "near"\nversion', f"name = {json.dumps(name)}\nversion")
    repo = work(tmp_path, replace(tools, uv=tools.python), {"uv.lock": lock, "pyproject.toml": ""})
    fix._packages(repo, [osv_finding(source="uv.lock", ecosystem="PyPI")])
    assert "could not read" in repo.why["uv.lock"] and not (tmp_path / "t").exists()


@pytest.mark.parametrize(("start", "bad", "why", "note"), [
    ("", "", None, False), ("", "1.2.5", "do not fit", False), ("", "other", None, True),
    ("--index-url http://127.0.0.1:1/\n-r more.txt\n", "", None, True), ("evil @ http://127.0.0.1:1/x.whl\n", "", None, True),
])
def test_requirements_keep_everything_but_the_version(tmp_path, tools, fake_exe, start, bad, why, note):
    uv = fake_exe("uv", f"import sys\nfrom pathlib import Path\nt = Path('pins.in').read_text()\n"
                        f"assert 'http' not in t and '-r' not in t and 'other>=3,<4' in t and 'Pkg[a,b] ==' in t\nsys.exit({bad!r} != '' and {bad!r} in t)")
    text = start + "Pkg[a,b] == 1.2.0 ; python_version > '3'  # why\r\npkg-two==1.2.0\nother>=3,<4\n"
    repo = work(tmp_path, replace(tools, uv=uv), {"requirements.txt": text})
    fix._packages(repo, [osv_finding("pkg", source="requirements.txt", ecosystem="PyPI")])
    assert (repo.root / "requirements.txt").read_bytes().decode() == (text if why else text.replace("== 1.2.0 ;", "== 1.2.5 ;"))
    assert (why or "") in repo.why.get("requirements.txt", "") and bool(repo.notes) == note


@pytest.mark.parametrize(("check", "rule", "details", "expected"), [
    ("ruff", "ruff:F401", {}, True), ("ruff", "ruff:B006", {}, False), ("eslint", "eslint:no-empty", {}, False),
    ("links", "links:missing-file", {}, True), ("links", "links:missing-file", {"fixable": False}, False),
    ("osv", "osv:x", osv_finding().details, True), ("osv", "osv:x", osv_finding(fixed=("2.0.0",)).details, False),
    ("osv", "osv:x", osv_finding(version="0.6.4", fixed=("0.7.1",)).details, False), ("osv", "osv:x", osv_finding(fixed=()).details, False),
    ("osv", "osv:x", osv_finding(source="yarn.lock").details, False),
    ("osv", "osv:x", {"package": "pkg", "version": "1.2.0", "fixed_versions": ["1.2.5"]}, False),
])
def test_the_button_is_offered_only_for_what_it_can_try(check, rule, details, expected):
    assert fix.can_try(check, rule, json.dumps(details)) is expected


def test_one_line_per_package_that_needs_a_big_step(tmp_path, tools):
    repo = work(tmp_path, tools, {"package-lock.json": "{}"})
    rows = fix._open(repo, [osv_finding(fixed=("2.0.0", "3.0.0-rc.1", "3.0.2")), osv_finding(fixed=("10.0.0-rc.1", "2.0.10"), vuln="CVE-2")],
                     fix.redact.Cleaner())
    assert [(r["what"], r["count"]) for r in rows] == [("pkg 1.2.0", 2)] and "version 2.0.10." in rows[0]["why"]
    assert fix._open(repo, [osv_finding(fixed=())], fix.redact.Cleaner())[0]["why"] == "No fix is published yet."


def link(path, line, target, better):
    return RawFinding("links:missing-file", "t", "low", "high", "m", "r", path=path, start_line=line, context=target, better=better)


@pytest.mark.parametrize(("text", "line", "count", "expected"), [
    ("x\n[a](b.com/c) and <a href='b.com/c'>\n", 2, 2, "x\n[a](https://b.com/c) and <a href='https://b.com/c'>\n"),
    ("`[a](b.com/c)` is a link, [a](b.com/c)\n", 1, 1, None),  # not certain which one the check means
    ("[a][r]\n\n[r]: b.com/c\n", 1, 1, "[a][r]\n\n[r]: https://b.com/c\n"),
    ("[a][r] `[a](b.com/c)`\n\n[r]: b.com/c\n", 1, 1, None),
    ("one\rtwo\n[a](b.com/c)\n", 3, 1, None),
])
def test_only_the_link_itself_is_changed(tmp_path, tools, text, line, count, expected):
    repo = work(tmp_path, tools, {"a.md": text})
    fix._links(repo, [link("a.md", line, "b.com/c", "https://b.com/c")] * count)
    assert repo.read("a.md") == (expected or text) and repo.links == (count if expected else 0)


def test_every_check_it_uses_exists():
    assert set(fix.CHECKS) <= {c.key for c in ALL}
