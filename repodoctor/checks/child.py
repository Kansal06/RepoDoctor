"""Run the built-in Markdown checks outside the worker."""

import json
import re
import sys
from html.parser import HTMLParser
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    try:
        from repodoctor.checks import links, readme

        job = json.load(sys.stdin.buffer)
        analyse = {"readme": readme.analyse, "links": links.analyse}[job["check"]]
        json.dump(analyse(Path(job["root"]), job), sys.stdout, ensure_ascii=True)
    except Exception:
        sys.exit(1)
    sys.exit(0)

import markdown_it

from .. import process
from ..models import CheckResult, Eligible, Probe, Tools
from . import base

MARKDOWN = (".md", ".markdown", ".mdown", ".mkd")


class HTMLText(HTMLParser):
    """Headings and other text of a raw HTML block."""

    def __init__(self):
        super().__init__()
        self.headings, self.prose, self._heading = [], [], None

    def handle_starttag(self, tag, attrs):
        if re.fullmatch("h[1-6]", tag):
            self._heading = []

    def handle_endtag(self, tag):
        if self._heading is not None and re.fullmatch("h[1-6]", tag):
            self.headings.append("".join(self._heading))
            self._heading = None

    def handle_data(self, data):
        (self.prose if self._heading is None else self._heading).append(data)


def parse(root: Path, path: str, parser: markdown_it.MarkdownIt):
    try:
        text = (root / path).read_text(encoding="utf-8-sig")
        # CommonMark would read a GitHub footnote as a link definition.
        text = re.sub(r"^( {0,3}\[\^[^\]\n]+\]):", r"\1 :", text, flags=re.M)
        tokens = parser.parse(text)
    except (OSError, UnicodeError, RecursionError):
        return None
    # markdown-it silently skips the rest of a block at its nesting limit.
    if any(t.level + t.nesting >= parser.options.maxNesting for t in tokens):
        return None
    return tokens


class Builtin:
    category = "Documentation"
    tool = "built in"
    nothing = "There are no Markdown files."
    key: str

    def __init__(self, tools: Tools):
        self.python = tools.python

    def probe(self, cancel: process.Cancel | None = None) -> Probe:
        return Probe(markdown_it.__version__)

    def run(self, ctx: base.Context) -> CheckResult:
        inventory = ctx.inventory
        job = {
            "check": self.key, "root": str(ctx.root), "paths": ctx.eligible.paths,
            "tree": list(inventory.by_path), **self.inputs(inventory),
        }
        result = process.run(
            [self.python, "-I", Path(__file__).resolve()], stdin=json.dumps(job).encode("ascii"),
            cwd=ctx.root, env=ctx.env, out_dir=ctx.scratch, name=self.key, cancel=ctx.cancel,
        )
        return self.finish(ctx.eligible, result)

    def finish(self, eligible: Eligible, result: process.Result) -> CheckResult:
        total = eligible.total
        if stopped := base.not_exited(result, total):
            return stopped
        if result.exit_code != 0:
            return base.failed("check_failed", "The check stopped before it finished.",
                               eligible=total, exit_code=result.exit_code)
        try:
            data = json.loads(result.stdout.read_text(encoding="ascii"))
            analysed = data["analysed"]
            if (not isinstance(analysed, list) or len(set(analysed)) != len(analysed)
                    or not set(analysed).issubset(eligible.paths)
                    or not isinstance(data["findings"], list)):
                raise ValueError
            return self.conclude(eligible, data)
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            return base.failed("invalid_output", "The check returned an invalid result.",
                               eligible=total, exit_code=0)
