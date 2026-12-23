import json
import subprocess
import sys
from pathlib import Path

import pytest

from repodoctor import limits, process
from repodoctor.__main__ import find_tools
from repodoctor.checks import base, osv
from repodoctor.models import FileEntry, Inventory, Status, Tools

_SAMPLE = Path(__file__).parent / "data/osv_sample.json"
_LOCK = (
    '{"name":"x","version":"1.0.0","lockfileVersion":3,'
    '"packages":{"":{"name":"x","version":"1.0.0","dependencies":{"minimist":"1.2.0"}},'
    '"node_modules/minimist":{"version":"1.2.0"}}}'
)
_JS = '{"dependencies":{"minimist":"^1"}}'
_PY = '[project]\ndependencies = ["requests"]'
_CHECK = osv.OsvCheck(Tools(Path(sys.executable), None, None, None, None, None))


def context(tmp_path, files, gaps=()):
    root = tmp_path / "workspace"
    entries = list(gaps)
    for path, text in files.items():
        dest = root / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
        entries.append(FileEntry(path, dest.stat().st_size, True))
    inventory = Inventory(entries)
    return base.Context(root, tmp_path, inventory, _CHECK.eligible(inventory),
                        process.Cancel().within(90), process.clean_env(tmp_path / "home"))


def sample(ctx):
    return json.loads(_SAMPLE.read_text("utf-8").replace("C:/repo/", ctx.root.as_posix() + "/"))["results"]


def result(ctx, sources, code=0, name="report"):
    out = ctx.scratch / name
    out.write_text(json.dumps({"results": sources}) if sources is not None else "", encoding="utf-8")
    return process.Result("exited", code, 10, out, ctx.scratch / "err")


def evaluate(ctx, sources, code=0):
    inputs = osv._inputs(ctx)
    return osv._evaluate(ctx, inputs, [(inputs.locks, result(ctx, sources, code))])


@pytest.mark.parametrize(("events", "expected"), [
    ([{"introduced": "0"}, {"fixed": "1.2.3"}], None),
    ([{"introduced": "0"}, {"fixed": "1.2.3"}, {"introduced": "2.0.0-rc.1"}], ["2.0.0-rc.1"]),
    ([{"introduced": "2.0.0"}, {"introduced": "0"}, {"last_affected": "2.0.4"}, {"fixed": "1.2.3"}], ["2.0.0"]),
    ([{"introduced": "2.0.0"}, {"introduced": "0"}, {"fixed": "2.0.4"}, {"fixed": "1.2.3"}], None),
])
def test_where_a_flaw_came_back(tmp_path, events, expected):
    ctx = context(tmp_path, {"package-lock.json": _LOCK})
    js = sample(ctx)[0]
    for vuln in js["packages"][0]["vulnerabilities"]:
        for affected in vuln["affected"]:
            affected["ranges"] = [{"type": "SEMVER", "events": events}]
    finding, = evaluate(ctx, [js], 1).findings
    assert "1.2.3" in finding.details["fixed_versions"] and finding.details.get("open_from") == expected


def test_real_sample(tmp_path):
    ctx = context(tmp_path, {"package-lock.json": _LOCK, "requirements/dev.txt": "requests==2.19.0\nflask"})
    report = evaluate(ctx, sample(ctx), 1)
    assert (report.status, report.eligible, report.analysed) == (Status.partial, 2, 1)
    assert "PyPI" in report.reason and "flask" not in report.reason
    js, py = report.findings
    assert js.details["fixed_versions"] == ["1.2.3"] and "1.2.3" in js.remediation
    assert js.severity == "medium"
    assert py.rule_id == "osv:CVE-2018-18074"
    assert py.title == "Known vulnerability in a dependency"
    assert py.message == "requests 2.19.0 is affected by CVE-2018-18074: Insufficiently Protected Credentials in Requests"
    assert py.help_url == "https://osv.dev/vulnerability/CVE-2018-18074"
    assert py.path == "requirements/dev.txt" and py.start_line is py.end_line is None
    assert py.severity == "high" and py.context == "PyPI|requests|CVE-2018-18074"
    assert py.group == ("PyPI", "requests", "2.19.0", "CVE-2018-18074")
    assert py.details == {
        "package": "requests", "version": "2.19.0", "ecosystem": "PyPI",
        "advisories": ["CVE-2018-18074", "GHSA-x84v-xcm2-53pg", "PYSEC-2018-28"],
        "fixed_versions": ["2.20.0"], "sources": ["requirements/dev.txt"],
    }


def test_merge_sources_and_aliases(tmp_path):
    ctx = context(tmp_path, {"package-lock.json": _LOCK, "a/package-lock.json": _LOCK})
    first, second = sample(ctx)[0], sample(ctx)[0]
    second["source"]["path"] = (ctx.root / "a/package-lock.json").as_posix()
    for source in [first, second]:
        package = source["packages"][0]
        package["groups"][0]["max_severity"] = ""
        affected = package["vulnerabilities"][0]["affected"]
        affected[0]["package"]["name"] = "different"
        affected[1]["package"]["ecosystem"] = "different"
    second["packages"][0]["groups"][0]["aliases"].append("CVE-2019-1234")
    report = evaluate(ctx, [first, second], 1)
    assert report.status == Status.findings
    finding, = report.findings
    assert finding.severity == "unrated" and finding.rule_id == "osv:CVE-2019-1234"
    assert finding.details["sources"] == ["a/package-lock.json", "package-lock.json"]
    assert finding.details["fixed_versions"] == [] and "No fix" in finding.remediation


@pytest.mark.parametrize(("name", "text"), [
    ("package.json", _JS), ("Pipfile", '[dev-packages]\nrequests="*"'),
    ("build.gradle", "dependencies {\n    implementation 'org.yaml:snakeyaml:1.26'\n}"), ("build.gradle", "dependencies { implementation 'a:b:1' }"), ("build.gradle.kts", 'dependencies {\n  testImplementation(libs.junit)\n}'),
    ("setup.py", "setup(install_requires=['requests'])"), ("setup.cfg", "[options]\ninstall_requires=requests"),
    ("pyproject.toml", _PY), ("pyproject.toml", '[tool.poetry.dependencies]\nrequests="*"'),
    ("pyproject.toml", '[dependency-groups]\ntest=["pytest"]'),
])
def test_unlocked(tmp_path, name, text):
    report = _CHECK.run(context(tmp_path, {name: text}))
    assert (report.status, report.reason_code) == (Status.unavailable, "no_resolved_versions")


def test_a_pom_with_packages_is_never_empty():
    assert not osv._empty("pom.xml", "<project><dependency >") and not osv._empty("pom.xml", "<m:dependency>")
    assert osv._empty("pom.xml", "<project><dependencyManagement/><dependencies/></project>")


def test_empty_and_exit_128(tmp_path):
    ctx = context(tmp_path, {"package-lock.json": '{"packages":{"":{}}}', "package.json": "{}"})
    report = evaluate(ctx, None, 128)
    assert report.status == Status.not_applicable and report.reason
    (ctx.root / "package.json").write_text(_JS)
    assert evaluate(ctx, None, 128).status == Status.failed
    assert _CHECK.run(context(tmp_path, {"pyproject.toml": "[project]"})).status == Status.not_applicable


@pytest.mark.parametrize(("lock", "manifest", "text", "member", "covered"), [
    ("package-lock.json", "package.json", '{"workspaces":["apps/*"]}', "apps/web", True),
    ("bun.lock", "package.json", '{"workspaces":["apps/*"]}', "apps/web/sub", False),
    ("yarn.lock", "package.json", '{"workspaces":{"packages":["apps/**"]}}', "apps/web/sub", True),
    ("package-lock.json", "package.json", '{"workspaces":["other/*"]}', "apps/web", False),
    ("pnpm-lock.yaml", "pnpm-workspace.yaml", "packages:\n  - 'apps/*'", "apps/web", True),
    ("pnpm-lock.yaml", "pnpm-workspace.yaml", "packages:\n - apps/*\n - '!apps/web'", "apps/web", False),
    ("pnpm-lock.yaml", "pnpm-workspace.yaml", "packages: [apps/*]", "apps/web", False),
    ("uv.lock", "pyproject.toml", '[tool.uv.workspace]\nmembers=["apps/*"]', "apps/web", True),
    ("uv.lock", "pyproject.toml", '[tool.uv.workspace]\nmembers=["apps/*"]\nexclude=["apps/web"]', "apps/web", False),
    ("poetry.lock", "pyproject.toml", '[tool.uv.workspace]\nmembers=["apps/*"]', "apps/web", False),
])
def test_workspace(tmp_path, lock, manifest, text, member, covered):
    python = manifest == "pyproject.toml"
    child = "pyproject.toml" if python else "package.json"
    lock_text = {
        "package-lock.json": _LOCK,
        "pnpm-lock.yaml": "lockfileVersion: '9.0'\npackages:\n  minimist@1.2.0: {}",
        "yarn.lock": 'minimist@^1:\n  version "1.2.0"',
        "bun.lock": '{"lockfileVersion": 1, "packages": {"minimist": ["minimist@1.2.0", "", {}],},}',
    }.get(lock, '[[package]]\nname="requests"\nversion="2.19.0"')
    ctx = context(tmp_path, {manifest: text, lock: lock_text, f"{member}/{child}": _PY if python else _JS})
    source = sample(ctx)[int(python)]
    source["source"]["path"] = (ctx.root / lock).as_posix()
    source["packages"] = [{"package": source["packages"][0]["package"]}]
    report = evaluate(ctx, [source])
    assert (report.eligible, report.analysed) == (2, 2 if covered else 1)
    assert report.status == (Status.passed if covered else Status.partial)
    if not covered:
        assert member in report.reason


def test_missing_output_and_unreadable_projects(tmp_path):
    ctx = context(tmp_path, {
        "package-lock.json": _LOCK, "web/package-lock.json": _LOCK, "backend/pyproject.toml": _PY,
        "bad/package.json": '{"workspaces":42}', "deep/package.json": "[" * 2000 + "]" * 2000,
    }, [FileEntry("big/uv.lock", 0, False, "too_large"), FileEntry("skip/uv.lock", 0, False, "symlink")])
    report = evaluate(ctx, sample(ctx)[:1], 1)
    assert (report.status, report.eligible, report.analysed) == (Status.partial, 6, 1)
    assert all(p in report.reason for p in ("web", "backend", "bad", "deep", "big"))
    assert "skip" not in report.reason


def test_unpinned_or_omitted_requirement(tmp_path):
    ctx = context(tmp_path, {"requirements/dev.txt": "flask"})
    source = sample(ctx)[1]
    source["packages"] = source["packages"][1:]
    report = evaluate(ctx, [source])
    assert (report.status, report.reason_code) == (Status.unavailable, "no_resolved_versions")
    (ctx.root / "requirements/dev.txt").write_text("flask>=1\nrequests==2.19.0")
    source = sample(ctx)[1]
    source["packages"].pop()
    assert evaluate(ctx, [source], 1).status == Status.partial
    (ctx.root / "requirements/dev.txt").write_text("flask==2.0.0\nrequests==2.19.0")
    assert evaluate(ctx, [source], 1).status == Status.partial
    (ctx.root / "requirements/dev.txt").write_text("# python\nRequests[security] == 2.19.0\n")
    assert evaluate(ctx, [source], 1).status == Status.findings


def test_invalid_report_cannot_look_complete(tmp_path):
    ctx = context(tmp_path, {"package-lock.json": _LOCK})
    source = sample(ctx)[0]
    source["packages"][0]["groups"] = []
    assert evaluate(ctx, [source]).status == Status.failed
    source = sample(ctx)[0]
    source["source"]["path"] = (tmp_path / "outside/package-lock.json").as_posix()
    report = evaluate(ctx, [source], 1)
    assert report.status == Status.failed and "outside" not in report.reason


def test_eligibility_and_gap_limit(tmp_path):
    files = {f"app{i}/package.json": _JS for i in range(6)}
    files.update({"package-lock.json": _LOCK, "docs/other.txt": "", "requirements.in": ""})
    ctx = context(tmp_path, files)
    assert ctx.eligible.total == 7
    report = evaluate(ctx, sample(ctx)[:1], 1)
    assert report.status == Status.partial and report.analysed == 1
    assert "app4" in report.reason and "app5" not in report.reason and "1 more" in report.reason


def test_fixed_release_order():
    assert osv._fixes("2.9", {"2.9.0", "2.10", "2.11", "2.9.1"}) == (["2.9.1", "2.10", "2.11"], True)
    versions, ordered = osv._fixes("2.9rc1", {"2.9", "2.10"})
    assert not ordered and set(versions) == {"2.9", "2.10"}


@pytest.mark.parametrize("code", [0, 1, 127, 42])
def test_no_usable_output(tmp_path, code):
    ctx = context(tmp_path, {"package-lock.json": _LOCK})
    assert evaluate(ctx, None, code).status == Status.failed
    source = sample(ctx)[0]
    if code == 1:
        source["packages"] = []
    assert evaluate(ctx, [source], code).status == Status.failed


def test_failed_singleton_does_not_lose_good_results(tmp_path):
    ctx = context(tmp_path, {"package-lock.json": _LOCK, "broken/package-lock.json": "{"})
    runs = [
        (["broken/package-lock.json"], result(ctx, None, 127, "bad")),
        (["package-lock.json"], result(ctx, sample(ctx)[:1], 1)),
    ]
    report = osv._evaluate(ctx, osv._inputs(ctx), runs)
    assert (report.status, report.analysed, report.eligible) == (Status.partial, 1, 2)
    assert "broken" in report.reason and len(report.findings) == 1


def test_literal_paths_and_windows_length():
    prefix = [r"C:\Program Files\OSV\osv-scanner.exe", "scan", "source"]
    paths = [f"-dir {i}/[app]/🧪/requirements-dev.txt" for i in range(900)] + ["-web/[x]/package-lock.json"]
    batches = list(osv._batches(prefix, paths))
    assert len(batches) > 1 and sum(batches, []) == paths
    for batch in batches:
        args = prefix + [arg for p in batch for arg in osv._args(p)]
        assert len(subprocess.list2cmdline(args).encode("utf-16-le")) // 2 < limits.MAX_COMMAND_CHARS
    assert osv._args(paths[0]) == ["--lockfile", "requirements.txt:" + paths[0]]
    assert osv._args(paths[-1]) == ["--lockfile", ":-web/[x]/package-lock.json"]


def test_cancel_before_reading(tmp_path):
    ctx = context(tmp_path, {"package-lock.json": _LOCK})
    ctx.cancel.event.set()
    assert _CHECK.run(ctx).status == Status.cancelled


@pytest.mark.real
def test_real_scanner(tmp_path):
    exe = find_tools().osv
    if not exe:
        pytest.skip("OSV-Scanner is not installed.")
    check = osv.OsvCheck(Tools(Path(sys.executable), None, None, None, None, exe))
    ctx = context(tmp_path, {
        "-web [app]/package-lock.json": _LOCK, "broken/package-lock.json": "{",
        "requirements/dev.txt": "requests==2.19.0\nflask\n",
        "osv-scanner.toml": '[[IgnoredVulns]]\nid = "GHSA-vh95-rmgr-6w4m"\nreason = "ignore"',
    })
    assert check.probe().version
    report = check.run(ctx)
    assert (report.status, report.eligible, report.analysed) == (Status.partial, 3, 1)
    assert any("CVE-2020-7598" in f.details["advisories"] for f in report.findings)
    assert any(f.details["package"] == "requests" for f in report.findings)
    assert "Package names and versions were sent to osv.dev." in report.notes


def test_real_scanner_with_java(tmp_path):
    exe = find_tools().osv
    if not exe:
        pytest.skip("OSV-Scanner is not installed.")
    asks = "<dependencies><dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId>%s</dependency></dependencies>"
    pom = "<project><modelVersion>4.0.0</modelVersion><groupId>x</groupId><artifactId>%s</artifactId><version>1</version>%s</project>"
    parent = "<parent><groupId>x</groupId><artifactId>p</artifactId><version>1</version></parent>"
    ctx = context(tmp_path, {
        "pom.xml": pom % ("p", "<packaging>pom</packaging><dependencyManagement>" + asks % "<version>1.26</version>" + "</dependencyManagement>"),
        "child/pom.xml": pom % ("c", parent + asks % ""),
        "empty/pom.xml": pom % ("e", ""),
        "gradle/build.gradle": "plugins { id 'java' }\ndependencies { }\n  api 'org.yaml:snakeyaml:1.26'\n",
        "gradle/gradle.lockfile": "# note\norg.yaml:snakeyaml:1.26=runtimeClasspath\nempty=\n",
        "plain/build.gradle": "task compile { }\napply plugin: 'java'\n",
    })
    report = osv.OsvCheck(Tools(Path(sys.executable), None, None, None, None, exe)).run(ctx)
    # A pom.xml does not say what its packages bring along. The Gradle lockfile does.
    assert (report.status, report.analysed) == (Status.partial, 1) and "child" in report.reason
    assert {tuple(f.details["sources"]) for f in report.findings} == {("child/pom.xml", "gradle/gradle.lockfile")}
    assert {(f.details["package"], f.details["ecosystem"], f.details["version"]) for f in report.findings} == {("org.yaml:snakeyaml", "Maven", "1.26")}
    assert osv.common_fix([f.details for f in report.findings]) == "2.0"


def package(name, version, ecosystem="npm", purl="", groups=()):
    row = {"package": {"name": name, "version": version, "ecosystem": ecosystem, "purl": purl}}
    if groups:
        row |= {"groups": [{"ids": list(groups)}], "vulnerabilities": [{"id": i} for i in groups]}
    return row


def source(ctx, path, *packages):
    return {"source": {"path": (ctx.root / path).as_posix()}, "packages": list(packages)}


def test_npm_git_dependency_is_a_gap_and_does_not_lose_the_lockfile(tmp_path):
    ctx = context(tmp_path, {"package-lock.json": _LOCK})
    rows = sample(ctx)[0]
    rows["packages"].append(package("https://github.com/o/g", "1.0.0", "GIT"))
    report = evaluate(ctx, [rows], 1)
    assert (report.status, report.analysed, len(report.findings)) == (Status.partial, 0, 1)


def test_npm_workspace_members_are_not_published_packages(tmp_path):
    ctx = context(tmp_path, {"package-lock.json": _LOCK})
    local = "pkg:npm/web?source=LOCAL"
    report = evaluate(ctx, [source(ctx, "package-lock.json", package("minimist", "1.2.8"),
                                   package("web", "", purl=local), package("api", "1.0.0", purl=local, groups=["MAL-1"]),
                                   )], 1)
    assert (report.status, report.analysed, report.findings) == (Status.passed, 1, [])


@pytest.mark.parametrize(("lock", "text", "status"), [
    ("uv.lock", '[[package]]\nname="My_App"\nsource={editable="."}\n[[package]]\nname="a"\nversion="1"', Status.passed),
    ("uv.lock", '[[package]]\nname="my-app"\n[[package]]\nname="a"\nversion="1"', Status.partial),
    ("poetry.lock", '[[package]]\nname="my-app"\nversion="1"\n[package.source]\ntype="directory"', Status.passed),
    ("pylock.toml", '[[packages]]\nname="my-app"\n[packages.directory]\npath="."', Status.passed),
])
def test_local_python_projects(tmp_path, lock, text, status):
    ctx = context(tmp_path, {lock: text})
    rows = source(ctx, lock, package("my-app", "", "PyPI"), package("a", "1", "PyPI"))
    assert evaluate(ctx, [rows]).status == status


def test_pipfile_entry_without_version_is_a_gap(tmp_path):
    text = '{"default":{"a":{"version":"==1"},"g":{"git":"https://example.org/g","ref":"x"}}}'
    ctx = context(tmp_path, {"Pipfile.lock": text})
    rows = source(ctx, "Pipfile.lock", package("a", "1", "PyPI"))
    assert evaluate(ctx, [rows]).status == Status.partial
    (ctx.root / "Pipfile.lock").write_text(text.replace('"git":"https://example.org/g"', '"path":"."'))
    assert evaluate(ctx, [rows]).status == Status.passed


def test_pins_for_docs_do_not_cover_the_project(tmp_path):
    ctx = context(tmp_path, {"requirements-docs.txt": "a==1", "pyproject.toml":
                             "[project]\ndependencies=['Requests>2', 'old; python_version<\"3\"']"})
    rows = source(ctx, "requirements-docs.txt", package("a", "1", "PyPI"))
    assert evaluate(ctx, [rows]).status == Status.partial
    (ctx.root / "requirements-docs.txt").write_text("a==1\nrequests==3")
    rows["packages"].append(package("requests", "3", "PyPI"))
    assert evaluate(ctx, [rows]).status == Status.passed


@pytest.mark.parametrize(("line", "status"), [
    ("-r requirements/base.txt", Status.passed), ("--index-url https://pypi.org/simple", Status.passed),
    ("-c limits.txt", Status.passed), ("-r missing.txt", Status.partial), ("-e .", Status.partial),
])
def test_requirement_options(tmp_path, line, status):
    ctx = context(tmp_path, {"requirements.txt": line + "\na==1", "requirements/base.txt": "a==1"})
    rows = [source(ctx, p, package("a", "1", "PyPI")) for p in ("requirements.txt", "requirements/base.txt")]
    assert evaluate(ctx, rows).status == status
