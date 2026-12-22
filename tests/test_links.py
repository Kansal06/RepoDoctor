import sys
from pathlib import Path

import pytest

from repodoctor import limits, process
from repodoctor.checks.base import Context
from repodoctor.checks.links import LinksCheck, analyse
from repodoctor.models import FileEntry, Inventory, Status, Tools

CHECK = LinksCheck(Tools(Path(sys.executable), None, None, None, None, None))


def context(tmp_path, files, skipped=()):
    root = tmp_path / "repository"
    root.mkdir()
    entries = []
    for path, text in files.items():
        data = text.encode() if isinstance(text, str) else text
        (root / path).parent.mkdir(exist_ok=True)
        (root / path).write_bytes(data)
        entries.append(FileEntry(path, len(data), True))
    inventory = Inventory(entries + list(skipped))
    return Context(root, tmp_path / "out", inventory, CHECK.eligible(inventory),
                   process.Cancel().within(limits.CHECK_TIMEOUTS["links"]), process.clean_env(tmp_path / "home"))


def test_tree_resolution_and_lines(tmp_path):
    ctx = context(tmp_path, {
        "docs/start.MD": """# Start

[root](/) [parent](../) [folder](/docs/) [file](../a%20b.png?size=1#anything)
[up](../../issues) [module](/lib/sub/other.md#usage) [line](#L10-L20) [single](#L10)
[bad case](/docs/Start.md)
[bad](gone.md?print=1#intro)

`[code](not-real)`

    [indented](not-real)

~~~
[ignored](not-real)
~~~
""",
        "markdown_it.py": "raise RuntimeError()",
    }, [FileEntry("a b.png", 8, False, "binary"), FileEntry("lib/sub", 0, False, "submodule")])
    result = CHECK.run(ctx)
    assert (result.status, result.eligible, result.analysed, result.exit_code) == (Status.findings, 1, 1, 0)
    case, missing = result.findings
    assert (case.path, case.start_line, case.context) == ("docs/start.MD", 5, "/docs/Start.md")
    assert "case" in case.message
    assert (missing.start_line, missing.context) == (6, "gone.md?print=1#intro")
    assert case.title == missing.title and "case" not in missing.message
    assert (missing.rule_id, missing.severity) == ("links:missing-file", "low")
    assert (ctx.scratch / "links.out").read_bytes().isascii()


def test_slugs_and_explicit_anchors(tmp_path):
    ctx = context(tmp_path, {
        "guide.markdown": """# **Café** [東京](#fixed) `foo_Bar()`-a 🚀
# Same
# Same
# Same
# Same-1

<div id="fixed">
<a name="legacy"></a>
</div>

Here <span id="inline">is an anchor</span>.
""",
        "index.mdown": """[unicode](guide.markdown#caf%C3%A9-東京-foo_bar-a-)
[same](guide.markdown#same) [dup](guide.markdown#same-1) [again](guide.markdown#same-2)
[collision](guide.markdown#same-1-1) [id](guide.markdown#user-content-fixed)
[name](guide.markdown#legacy) [inline](guide.markdown#inline)
[prefixed](guide.markdown#user-content-same)
[wrong](guide.markdown#same-3)
""",
    })
    result = CHECK.run(ctx)
    assert (result.status, result.analysed) == (Status.findings, 2)
    finding, = result.findings
    assert (finding.rule_id, finding.context, finding.start_line) == (
        "links:missing-anchor", "guide.markdown#same-3", 6,
    )


def test_references_images_html_and_external_count(tmp_path):
    result = CHECK.run(context(tmp_path, {"page.mkd": """[guide][ref]
![img][picture]

[ref]: missing.md
[picture]: image.png

<div>
<a href="bad.html">here</a>
<img src='absent.png'>
</div>

Also <img src="inline.png"> and [![badge](badge.svg)](https://example.org).
[email](mailto:local@example.org) [host](//example.org) <ftp://example.org>
"""}))
    assert result.status == Status.findings
    assert result.notes == ["4 external links were not checked in this version."]
    assert [(f.context, f.start_line) for f in result.findings] == [
        ("missing.md", 1), ("image.png", 2), ("bad.html", 8),
        ("absent.png", 9), ("inline.png", 12), ("badge.svg", 12),
    ]


def test_unreadable_and_skipped(tmp_path):
    ctx = context(tmp_path, {"ok.md": "[file](bad.md) [image](unwritten.md)", "bad.md": b"\xff"}, [
        FileEntry("unwritten.md", 5, False, "case_collision"),
        FileEntry("vendor.md", 0, False, "vendored"),
        FileEntry("generated.md", 4, True, "generated"),
    ])
    result = CHECK.run(ctx)
    assert (result.status, result.eligible, result.analysed) == (Status.partial, 3, 1)
    assert not result.findings and result.reason


def test_multiline_targets_and_repeated_references(tmp_path):
    path = tmp_path / "page.md"
    path.write_text("""[bad](
missing.md)

<div>
<a
 href="gone" id="here">link</a>
</div>

[ok](#here) [bad][ref]
[again][ref]

[ref]: absent
""")
    data = analyse(tmp_path, {"paths": [path.name], "tree": [path.name], "submodules": []})
    assert [(row[1], row[2]) for row in data["findings"]] == [
        (2, "missing.md"), (6, "gone"), (9, "absent"), (10, "absent"),
    ]


def test_unverified_fragment_and_nesting_limit(tmp_path):
    ctx = context(tmp_path, {"deep.md": "> " * 100 + "[skip](bad)", "page.md": "[jump](other.md#intro)"},
                  [FileEntry("other.md", 3, False, "vendored")])
    result = CHECK.run(ctx)
    assert (result.status, result.analysed, result.findings) == (Status.partial, 0, [])


@pytest.mark.parametrize(("target", "better"), [
    ("github.com/x", "https://github.com/x"), ("www.nice.in/a?b=1#c", "https://www.nice.in/a?b=1#c"),
    ("slate.rs", "https://slate.rs"), ("nice.in", None), ("notes.txt", None), ("data.ai", None),  # the tree has another .ai file
    ("DOCS/guide.md#Set-Up", "docs/Guide.md#set-up"), ("DOCS/guide.md#nothing", None), ("LOGO.ai?raw=true", "logo.ai?raw=true"),
    ("example.com/docs.md", "Example.com/Docs.md"), ("a%23b.txt", "A%23B.txt"),
    ("/docs/guide.md", "/docs/Guide.md"),
    ("docs/Guide.md#Set-Up", "docs/Guide.md#set-up"), ("#Text-Processing", "#text-processingnlp"), ("#fun", "#funtools"),
    ("#install", None), ("#same", None), ("#nothing", None),
])
def test_suggests_a_target_only_when_it_is_clear(tmp_path, target, better):
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs/Guide.md").write_text("# Set up\n")
    (tmp_path / "a.md").write_text(f"[x]({target})\n\n# Text Processing/NLP\n# Fun/Tools\n# Installation\n# Same one\n# Same two\n")
    data = analyse(tmp_path, {"paths": ["a.md", "docs/Guide.md"], "submodules": [],
                              "tree": ["a.md", "docs/Guide.md", "logo.ai", "Example.com/Docs.md", "A#B.txt"]})
    assert [row[5] for row in data["findings"]] == [better]


def test_sparse_table_and_many_identical_headings(tmp_path):
    path = tmp_path / "page.md"
    path.write_text("# Same\n" * 2000 + "\n" + "| h " * 1000 + "|\n" + "|---" * 1000 + "|\n"
                    + "| [jump](#same-1999) |\n" * 1000 + "| [bad](#same-2000) |\n")
    data = analyse(tmp_path, {"paths": [path.name], "tree": [path.name], "submodules": []})
    assert data["analysed"] == [path.name]
    assert data["findings"] == [[path.name, 3004, "#same-2000", "missing-anchor", False, None]]


def test_child_cancel_and_pass(tmp_path):
    ctx = context(tmp_path, {"ok.md": "[self](ok.md)"})
    assert CHECK.run(ctx).status == Status.passed
    ctx.cancel.event.set()
    assert CHECK.run(ctx).status == Status.cancelled


@pytest.mark.parametrize(("exit_code", "output"), [
    (1, '{"analysed":["ok.md"],"findings":[],"external":0}'),
    (0, '{"analysed":'),
    (0, '{"analysed":["other.md"],"findings":[],"external":0}'),
    (0, '{"analysed":["ok.md","ok.md"],"findings":[],"external":0}'),
    (0, '{"analysed":["ok.md"],"findings":[["ok.md",1,"target","unknown",false]],"external":0}'),
])
def test_bad_child_output_fails(tmp_path, exit_code, output):
    ctx = context(tmp_path, {"ok.md": ""})
    stdout, stderr = tmp_path / "stdout", tmp_path / "stderr"
    stdout.write_text(output)
    stderr.write_text("private text")
    result = CHECK.finish(ctx.eligible, process.Result("exited", exit_code, 5, stdout, stderr))
    assert (result.status, result.exit_code) == (Status.failed, exit_code)
    assert result.reason and "private text" not in result.reason and "ok.md" not in result.reason


def test_github_anchors_and_footnotes_are_not_broken_links(tmp_path):
    result = CHECK.run(context(tmp_path, {
        "README.md": """[top](#top) [readme](#readme) [html](#usage) [two](#html-two) [code](a.md#L3C1-L5C2) [bad](#gone)

<h2>Usage</h2>
<h3 align="center">
  HTML <b>Two</b>
</h3>

Note[^1] and[^2].

[^1]: [guide](a.md) [missing](no.md)
[^2]: Word
""",
        "a.md": "",
    }))
    assert [(f.context, f.start_line) for f in result.findings] == [("#gone", 1), ("no.md", 10)]


def test_issue_templates_link_to_github_pages(tmp_path):
    (tmp_path / "x").mkdir()
    result = CHECK.run(context(tmp_path / "x", {
        "pull_request_template.md": "[ok](../blob/main/a.md)",
        "ISSUE_TEMPLATE/bug.md": "[ok](../blob/main/a.md) [bad](gone.md)",
        "docs/guide.md": "[bad](../blob/main/a.md)",
    }))
    assert [(f.path, f.context) for f in result.findings] == [
        ("ISSUE_TEMPLATE/bug.md", "gone.md"), ("docs/guide.md", "../blob/main/a.md"),
    ]


def test_folders_are_found_without_a_list_of_folders(tmp_path):
    (tmp_path / "a.md").write_text("[1](docs) [2](docs/x/) [3](doc) [4](Docs/X) [5](docs/x/y.py/z) [6](docs/x.md#a)")
    data = analyse(tmp_path, {"paths": ["a.md"], "tree": ["a.md", "docs-old/a", "docs/x.md/b", "docs/x/y.py"],
                              "submodules": []})
    assert [(f[2], f[4]) for f in data["findings"]] == [("doc", False), ("Docs/X", True), ("docs/x/y.py/z", False)]
