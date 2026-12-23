import sys
from pathlib import Path

import pytest

from repodoctor import limits, process
from repodoctor.checks.base import Context
from repodoctor.checks.readme import ReadmeCheck, analyse
from repodoctor.models import FileEntry, Inventory, Status, Tools

CHECK = ReadmeCheck(Tools(Path(sys.executable), None, None, None, None, None))


def run(tmp_path, files, skipped=()):
    root = tmp_path / "repo"
    root.mkdir()
    entries = []
    for path, text in files.items():
        data = text.encode() if isinstance(text, str) else text
        (root / path).parent.mkdir(exist_ok=True)
        (root / path).write_bytes(data)
        entries.append(FileEntry(path, len(data), True))
    inventory = Inventory(entries + list(skipped))
    ctx = Context(root, tmp_path / "out", inventory, CHECK.eligible(inventory),
                  process.Cancel().within(limits.CHECK_TIMEOUTS["readme"]), process.clean_env(tmp_path / "home"))
    return CHECK.run(ctx)


def test_missing_is_one_finding(tmp_path):
    result = run(tmp_path, {"other/README.md": "# Project"})
    assert (result.status, result.eligible, result.analysed) == (Status.findings, 1, 1)
    finding, = result.findings
    assert (finding.rule_id, finding.severity, finding.path) == ("readme:missing", "medium", None)


def test_github_precedence_and_badges(tmp_path):
    result = run(tmp_path, {
        ".GiTHub/ReadMe.MD": "# Tool\n\n[![many words here](image)](site)\n\n<!-- Real text here. -->",
        "README.md": "# Overview\n## Usage\n## License",
        "docs/README.md": "# Usage",
        "api/package.json": "{}",
        ".env.example": "PORT=9000",
    })
    assert result.status == Status.findings
    assert {f.context for f in result.findings} == {"purpose", "usage", "setup", "license", "configuration"}
    assert len({f.title for f in result.findings}) == 1
    for f in result.findings:
        assert (f.path, f.rule_id, f.severity) == (".GiTHub/ReadMe.MD", "readme:section", "low")
        assert f.group == (f.context,)


def test_top_paragraph_and_license_in_tree(tmp_path):
    result = run(tmp_path, {
        "DOCS/ReadMe.markdown": "\ufeff# Tool\n\nThis tool counts files.\n\n## Examples",
    }, [FileEntry("LICENSE.txt", 4, False, "too_large")])
    assert (result.status, result.analysed, result.findings) == (Status.passed, 1, [])


def test_conditional_sections_and_synonyms(tmp_path):
    source = tmp_path / "app.py"
    source.write_text('port = os.environ["PORT"]')
    doc = tmp_path / "README.md"
    job = {"paths": [doc.name], "tree": [doc.name, source.name], "sources": [source.name], "source_gap": False}
    doc.write_text("# About\n## **How to use**\n## Licence")
    assert analyse(tmp_path, job)["findings"] == ["configuration"]
    job["tree"].append("pyproject.toml")
    doc.write_text("# Introduction\n## Environment variables\n## Usage\n## Licensing")
    assert analyse(tmp_path, job)["findings"] == ["setup"]
    doc.write_text("# Overview\n## Getting started\n## Configuration\n## Examples\n## License")
    assert analyse(tmp_path, job) == {"analysed": [doc.name], "findings": [], "reason_code": None,
                                      "there": ["purpose", "setup", "usage", "license"]}


@pytest.mark.parametrize(("path", "content", "reason"), [
    ("README.rst", "Project", "format_not_supported"),
    ("README", "Project", "format_not_supported"),
    ("README.md", "# Project\n\n这个小工具可以快速统计文件数量。", "language_not_supported"),
    ("README.md", b"\xff", "files_not_analysed"),
])
def test_presence_only(tmp_path, path, content, reason):
    result = run(tmp_path, {path: content})
    assert (result.status, result.reason_code, result.analysed) == (Status.partial, reason, 0)
    assert result.reason and not result.findings


def test_unwritten_primary_readme_is_a_gap(tmp_path):
    result = run(tmp_path, {"README.md": "# Introduction\n## Usage\n## License"},
                 [FileEntry(".github/README.md", 4, False, "case_collision")])
    assert (result.status, result.eligible, result.analysed) == (Status.partial, 1, 0)
    assert result.reason_code == "files_not_read" and not result.findings


GOOD = "# Tool\n\nThis tool counts files.\n\n## Usage\n"


@pytest.mark.parametrize("files", [
    {"README.md": GOOD + "## License", "README.de.md": "# Werkzeug"},
    {"README.md": GOOD + "## License", ".github/readme.png": "x"},
    {"README.md": "<h1>Tool</h1>\n<p>This tool counts files.</p>\n\n<h2>Usage</h2>\n<h2>License</h2>"},
    {"README.md": "# Tool\n\n> This tool counts files.\n\n## Usage\n## License"},
    {"README.md": GOOD, "LICENSE-MIT": ""},
    {"README.md": GOOD, "COPYING": ""},
    {"README.md": GOOD, "UNLICENSE": ""},
    {"README.md": GOOD + "## License", "a.js": "if (process.env.NODE_ENV === 'production') run();"},
])
def test_common_layouts_pass(tmp_path, files):
    result = run(tmp_path, files)
    assert (result.status, result.findings) == (Status.passed, [])


def test_a_source_file_is_neither_readme_nor_license(tmp_path):
    finding, = run(tmp_path, {"readme.py": "x = 1"}).findings
    assert finding.rule_id == "readme:missing"
    (tmp_path / "b").mkdir()
    finding, = run(tmp_path / "b", {"README.md": GOOD, "license-check.js": ""}).findings
    assert finding.context == "license"


def test_other_latin_language_is_not_judged(tmp_path):
    result = run(tmp_path, {"README.md": "# Rechner\n\n" + "Dieses Programm berechnet die Summe aller Dateien. " * 6
                            + "\n\n## Verwendung\n\n## Lizenz\n"})
    assert (result.status, result.reason_code, result.findings) == (Status.partial, "language_not_supported", [])


def test_settings_and_setup_do_not_need_an_exact_heading(tmp_path):
    (tmp_path / "app.py").write_text('import os\nos.environ["PORT"]\n', "utf-8")
    text = "# Demo\n\nShows trains on a map.\n\n## Get started in 30 seconds\n\n{}\n\n## Usage\n\nRun it.\n"
    job = {"paths": ["README.md"], "tree": ["README.md", "app.py", "pyproject.toml", "LICENSE"],
           "sources": ["app.py"], "source_gap": False}
    for body, missing in [("Install it.", ["configuration"]), ("```\ninit  # writes PORT to .env\n```", [])]:
        (tmp_path / "README.md").write_text(text.format(body), "utf-8")
        assert analyse(tmp_path, job)["findings"] == missing
