import json
import shutil
import sys
from pathlib import Path

import pytest

from repodoctor import process
from repodoctor.checks import base, eslint
from repodoctor.models import Eligible, FileEntry, Inventory, Status, Tools


def check(node=None):
    return eslint.EslintCheck(Tools(Path(sys.executable), None, node, None, None, None))


@pytest.fixture
def scanner():
    node = shutil.which("node.exe")
    if not node:
        pytest.skip("Node.js is missing.")
    for package in ("eslint", "@eslint/js", "typescript-eslint", "typescript"):
        if not (base.TOOLS_DIR / "eslint" / "node_modules" / package / "package.json").is_file():
            pytest.skip(f"The {package} package is missing.")
    tool = check(Path(node))
    assert tool.probe().version == "10.17.0"
    return tool


def context(tmp_path, scanner, files, extra=()):
    root = tmp_path / "project with spaces"
    root.mkdir()
    entries = []
    for name, source in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        size = path.write_bytes(source.encode() if isinstance(source, str) else source)
        entries.append(FileEntry(name, size, True))
    inventory = Inventory([*entries, *extra])
    return base.Context(
        root, tmp_path / "out", inventory, scanner.eligible(inventory),
        process.Cancel().within(scanner.timeout), process.clean_env(tmp_path / "home"),
    )


def test_selection_and_missing_node():
    gap = FileEntry("missing.ts", 20, False, "too_large")
    inventory = Inventory([
        gap, FileEntry("app.JSX", 8, True), FileEntry("app.js", 8, True, "generated"),
        FileEntry("lib.js", 8, False, "vendored"), FileEntry("test.vue", 8, True),
    ])
    assert check().eligible(inventory) == Eligible(["app.JSX"], [gap])
    assert check().probe().reason_code == "not_installed"


@pytest.mark.real
def test_valid_files(tmp_path, scanner):
    files = {
        "view.jsx": "import Card from './Card'; export default <Card />;",
        "app/[slug]/page.tsx": "import Page from './Page'; export default () => <Page />;",
        ".prettierrc.cjs": "module.exports = {};",
        "bom.ts": "\ufeffexport const café: string = 'é';\r\n",
        "empty.mts": "",
        "bin.mjs": "#!/usr/bin/env node\nrun();",
        "index.d.ts": "export declare function getName(id: number): string;",
        "index.cts": "export const size: number = 3;",
        "component.ts": "@Component({}) export default class View extends Vue { @Prop() label!: string; }",
        "args.js": """export function copy(obj, unused) {
            const { skip, ...rest } = obj;
            try { return read(rest); } catch (error) { return null; }
        }""",
    }
    result = scanner.run(context(tmp_path, scanner, files))
    assert result.status == Status.passed
    assert result.eligible == result.analysed == len(files)
    assert not result.findings


@pytest.mark.real
def test_hostile_configuration(tmp_path, scanner):
    ctx = context(tmp_path, scanner, {
        "app.ts": """/* eslint no-debugger: "off", "@typescript-eslint/no-unused-vars": "off" */
// eslint-disable-next-line no-debugger
debugger;
debugger;
const unused = 1;
/* eslint-disable unknown/missing */
""",
        "other.js": "/* eslint no-debugger: off */\ndebugger;",
        "quiet.js": "/* eslint-disable no-debugger */ debugger; /* eslint-enable no-debugger */",
        "literal.js": "export default '/* eslint no-debugger: off */'; // eslint-disable-line no-debugger",
        "plugin.ts": "// eslint-disable-next-line other/missing\nexport const x = 1;",
    })
    for index, name in enumerate((
        "eslint.config.js", ".eslintrc.js", "node_modules/eslint-formatter-json/index.js",
        "node_modules/eslint/index.js", "node_modules/typescript/index.js",
        "node_modules/typescript-eslint/index.js", "node_modules/@eslint/js/index.js", "trap.js",
    )):
        path = ctx.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        marker = json.dumps(str(tmp_path / f"executed-{index}"))
        path.write_text(f"process.getBuiltinModule('fs').writeFileSync({marker}, 'ran');")
    (ctx.root / "package.json").write_text(json.dumps({
        "type": "module", "name": "eslint", "exports": {".": "./trap.js", "./*": "./trap.js"},
        "imports": {"#*": "./trap.js"}, "main": "./trap.js", "eslintConfig": {"rules": {"no-debugger": 0}},
    }))
    (ctx.root / "tsconfig.json").write_text(json.dumps({
        "extends": "./trap.js", "compilerOptions": {"plugins": [{"name": "./trap.js"}]},
    }))
    (ctx.root / ".eslintcache").write_text("keep")
    (ctx.root / ".eslintignore").write_text("*")
    (ctx.root / ".gitignore").write_text("*")
    (ctx.root / "eslint-suppressions.json").write_text('{"app.ts":{"no-debugger":{"count":2}}}')
    result = scanner.run(ctx)
    assert not list(tmp_path.glob("executed-*"))
    assert (ctx.root / ".eslintcache").read_text() == "keep"
    assert result.status == Status.findings
    assert result.analysed == 5
    assert result.suppressed == 2
    assert [(f.path, f.rule_id, f.start_line) for f in result.findings] == [
        ("app.ts", "eslint:no-debugger", 4),
        ("app.ts", "eslint:@typescript-eslint/no-unused-vars", 5),
        ("other.js", "eslint:no-debugger", 2),
    ]
    unused = result.findings[1]
    assert (unused.title, unused.confidence, unused.severity) == ("Disallow unused variables", "medium", "low")
    assert unused.help_url == "https://typescript-eslint.io/rules/no-unused-vars/"


@pytest.mark.real
def test_parse_error_and_ascii_report(tmp_path, scanner):
    ctx = context(tmp_path, scanner, {
        "bad.ts": "export const x =\r\n;\r\n",
        "café.js": "\ufeff// omitted comment\r\nconst café = 123;\r\nexport {};\r\n",
    })
    (ctx.root / "package.json").write_text("{broken")
    result = scanner.run(ctx)
    assert (result.status, result.analysed, result.eligible) == (Status.partial, 1, 2)
    syntax, unused = result.findings
    assert (syntax.rule_id, syntax.title, syntax.confidence) == ("eslint:syntax", "Syntax error", "high")
    assert syntax.start_line == syntax.end_line == unused.start_line == 2
    assert unused.path == "café.js" and "café" in unused.message
    raw = (ctx.scratch / "eslint.out").read_text(encoding="ascii")
    assert "omitted comment" not in raw and '"source"' not in raw and '"output"' not in raw
    assert json.loads(raw)["eslint"] == scanner.probe().version == "10.17.0"


@pytest.mark.real
def test_ignored_missing_and_unreadable(tmp_path, scanner):
    ctx = context(tmp_path, scanner, {
        "good.js": "", "node_modules/ignored.js": "debugger;", "bad.ts": b"//\xff",
    }, [FileEntry("missing.js", 3, True), FileEntry("large.js", 5, False, "too_large")])
    result = scanner.run(ctx)
    assert (result.status, result.analysed, result.eligible) == (Status.partial, 1, 5)
    assert result.findings == []


@pytest.mark.real
def test_many_literal_paths(tmp_path, scanner):
    files = {f"src/{'long' * 21}/file{i}.ts": "" for i in range(350)}
    files["app/[slug]/page.tsx"] = "debugger;"
    files[".prettierrc.cjs"] = "debugger;"
    result = scanner.run(context(tmp_path, scanner, files))
    assert (result.status, result.analysed) == (Status.findings, len(files))
    assert [f.path for f in result.findings] == ["app/[slug]/page.tsx", ".prettierrc.cjs"]


@pytest.mark.parametrize("change", [
    {"line": True}, {"column": 0}, {"endLine": 1}, {"fatal": 0}, {"message": []},
    {"rule": "unknown"}, {"fatal": True}, {"source": "extra"},
])
def test_invalid_message(change):
    msg = {"rule": "no-debugger", "line": 2, "column": 1, "endLine": 2, "message": "Test", "fatal": False}
    report = {
        "eslint": "10.17.0",
        "rules": {"no-debugger": {"title": "Test", "url": "https://eslint.org/docs/latest/rules/no-debugger"}},
        "files": [{"path": "a.js", "messages": [msg], "suppressed": 0}],
    }
    eligible = Eligible(["a.js"], [])
    assert eslint._parse(report, "10.17.0", eligible).status == Status.findings
    msg.update(change)
    with pytest.raises(ValueError, match="Invalid ESLint report"):
        eslint._parse(report, "10.17.0", eligible)


def test_coverage_requires_distinct_requested_paths():
    eligible = Eligible(["a.js", "b.js"], [])
    file = {"path": "a.js", "messages": [], "suppressed": 0}
    report = {"eslint": "10.17.0", "rules": {}, "files": [file]}
    partial = eslint._parse(report, "10.17.0", eligible)
    assert (partial.status, partial.analysed) == (Status.partial, 1)
    for invalid in (file, {**file, "path": "../b.js"}, {**file, "path": "b.js", "suppressed": False}):
        report["files"] = [file, invalid]
        with pytest.raises(ValueError, match="Invalid ESLint report"):
            eslint._parse(report, "10.17.0", eligible)


@pytest.mark.real
def test_normal_code_is_not_reported(tmp_path, scanner):
    result = scanner.run(context(tmp_path, scanner, {
        "types.ts": """export function f(a: string): void;
export function f(a: number): void;
export function f(a: any) { g(a); }
export type X = string;
export const X = 1;
export interface I { a: 1 }
export interface I { b: 1 }""",
        "page.js": "var counter = 0;\nfunction onClick() { alert(1); }",
        "env.js": "/* eslint-env node, jest */\nrun();",
    }))
    assert (result.status, result.analysed, result.findings) == (Status.passed, 3, [])


@pytest.mark.real
def test_unused_and_redeclared_are_still_found(tmp_path, scanner):
    result = scanner.run(context(tmp_path, scanner, {
        "a.js": "function f() { var inner = 1; }",
        "b.js": "const fs = require('fs');",
        "c.js": "const x = 1;\nexport {};",
        "d.js": "var a = 1; run(a); var a = 2; run(a);",
    }))
    assert [(f.path, f.rule_id.rpartition("/")[2]) for f in result.findings] == [
        ("a.js", "no-unused-vars"), ("b.js", "no-unused-vars"), ("c.js", "no-unused-vars"),
        ("d.js", "eslint:no-redeclare"),
    ]


@pytest.mark.real
def test_one_unparseable_file_does_not_cost_the_others(tmp_path, scanner):
    result = scanner.run(context(tmp_path, scanner, {
        "deep.js": "x=" + "[" * 20000 + "]" * 20000,
        "flow.js": "/* @flow */\ntype T = {| a: 1 |};",
        "ok.js": "debugger;",
    }))
    assert (result.status, result.analysed, result.eligible) == (Status.partial, 1, 3)
    assert [f.path for f in result.findings] == ["ok.js"]
