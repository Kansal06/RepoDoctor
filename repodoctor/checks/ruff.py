"""Python code quality, using Ruff with our own rules only."""

from __future__ import annotations

import os
import re
import sys

from .. import process, rules, sarif
from ..models import CheckResult, Eligible, Inventory, Probe, RawFinding, Tools
from . import base

_OPENED = re.compile(r"\[ruff::diagnostics\]\[DEBUG\] Checking: (.+)")


class RuffCheck:
    key = "ruff"
    category = "Code quality"
    label = "Python code"
    tool = "Ruff"
    nothing = "There are no .py or .pyi files. Jupyter notebooks are not covered."

    def __init__(self, tools: Tools) -> None:
        self.exe = tools.ruff

    def eligible(self, inventory: Inventory) -> Eligible:
        return inventory.select(lambda p: p.lower().endswith((".py", ".pyi")))

    def probe(self, cancel: process.Cancel | None = None) -> Probe:
        return base.tool_version(self.exe, "--version", name=self.tool, cancel=cancel)

    def run(self, ctx: base.Context) -> CheckResult:
        paths, total = ctx.eligible.paths, ctx.eligible.total
        if not paths:
            return base.failed("files_not_read", "None of the Python files could be read.", eligible=total)
        listing = ctx.scratch / "files.txt"
        # "./" so that a file name can never be read as an option.
        listing.write_text("".join(f"./{p}\n" for p in paths), "utf-8", newline="\n")
        done = process.run(
            [self.exe, "check", "--config", base.TOOLS_DIR / "ruff.toml", "--no-cache",
             "--no-respect-gitignore", "--verbose", "--output-format", "sarif", f"@{listing}"],
            cwd=ctx.root, env=ctx.env, out_dir=ctx.scratch, name="ruff", cancel=ctx.cancel,
        )
        if stopped := base.not_exited(done, total):
            return stopped
        if done.exit_code not in (0, 1):
            return base.failed("tool_error", "Ruff stopped with an error.", eligible=total, exit_code=done.exit_code)
        try:
            report = sarif.parse(done.stdout, ctx.root, ctx.inventory.by_path)
        except ValueError:
            return base.failed("invalid_output", "Ruff returned a report that could not be read.",
                               eligible=total, exit_code=done.exit_code)
        if (done.exit_code == 1) != bool(report.results or report.outside):
            return base.failed("invalid_output", "Ruff's exit code and its report disagree.",
                               eligible=total, exit_code=done.exit_code)

        findings, complicated, unread, broken = [], [], set(), set()
        for r in report.results:
            if r.rule_id == "E902":  # could not be opened or decoded: a gap, not a defect
                unread.add(r.path)
                continue
            if r.rule_id == "C901":  # not a problem, but the score counts it
                complicated.append((r.path, r.start_line))
                continue
            # Ruff also reports a command that is a fixed text, and says itself that it seems safe.
            if rules.left_out(f"ruff:{r.rule_id}", r.path) or "seems safe" in (r.message or ""):
                continue
            if r.rule_id == "invalid-syntax":
                broken.add(r.path)
            title = _title(r.rule_id, r.rule_url)
            findings.append(RawFinding(
                rule_id=f"ruff:{r.rule_id}", title=title, severity=rules.severity(f"ruff:{r.rule_id}"),
                confidence="high" if r.rule_id == "invalid-syntax" else "low" if r.rule_id == "S608" else "medium",
                message=r.message or title, remediation=_FIX.get(r.rule_id, _GENERAL),
                path=r.path, start_line=r.start_line, end_line=r.end_line, help_url=r.rule_url,
                details={"fixable": _removable(r.message or "")} if r.rule_id == "F401" else {},
            ))
        # The verbose log names every file Ruff opened, which is the proof of coverage.
        with open(done.stderr, encoding="utf-8", errors="replace") as log:
            opened = {_same(m[1]) for line in log if (m := _OPENED.search(line))}
        requested = {_same(str(ctx.root / p)) for p in paths}
        problem = None
        if report.outside or report.tool_errors:
            problem = ("tool_warning", "Ruff reported something about files that are not in this scan.")
        elif opened != requested:
            problem = ("coverage_unverified", f"Ruff opened {len(opened & requested)} of {len(paths)} files.")
        notes = ["Rules: likely bugs, unused code and security mistakes. Style is not checked."]
        if any(p.lower().endswith(".ipynb") for p in ctx.inventory.by_path):
            notes.append("Jupyter notebooks are not covered.")
        result = base.conclude(
            ctx.eligible, len(requested & opened) - len(unread | broken), findings,
            problem=problem, exit_code=done.exit_code, notes=notes,
        )
        result.facts["complicated"] = complicated
        return result


def _same(path: str) -> str:
    """One spelling per file, whatever slashes, letter case or \"./\" Ruff prints."""
    return os.path.normpath(path.strip()).casefold()


def _removable(message: str) -> bool:
    """Whether this unused import is of Python itself. Any other one can run code that the program needs, such as a plugin."""
    name = re.match(r"`(\w+)", message)
    return name is not None and name[1] in sys.stdlib_module_names - {"antigravity", "readline", "rlcompleter", "this"}


def _title(rule_id: str, url: str | None) -> str:
    if rule_id == "invalid-syntax":
        return "Syntax error"
    # Ruff's rule addresses end in the rule's name, for example /rules/unused-import
    slug = (url or "").rstrip("/").rpartition("/")[2]
    return slug.replace("-", " ").capitalize() if re.fullmatch(r"[a-z0-9-]+", slug) else f"Ruff rule {rule_id}"


_GENERAL = "Read the linked rule, then change the code or mark the line with a noqa comment if it is intended."
_FIX = {
    "invalid-syntax": "Fix the syntax. Python cannot run this file as it is.",
    "F401": "Remove the import, or use it.",
    "F821": "Define or import the name, or correct its spelling.",
    "F841": "Remove the variable, or use it.",
    "F811": "Remove or rename one of the two definitions.",
    "F541": "Remove the f prefix. The string has no placeholders.",
    "B006": "Use None as the default and create the value inside the function.",
    "B904": "Raise with \"from err\", or \"from None\", so the original cause is clear.",
    "B905": "Pass strict=True or strict=False to zip().",
    "S113": "Pass a timeout, or the program can wait forever.",
    "S301": "Only load data that your own program wrote. For everything else use a format such as JSON.",
    "S307": "Use ast.literal_eval() for simple values, or read the value in another way.",
    "S324": "Use SHA-256. If this is not about security, pass usedforsecurity=False.",
    "S501": "Remove verify=False, so the program notices a false server.",
    "S506": "Use yaml.safe_load().",
    "S602": "Pass the command as a list and remove shell=True.",
    "S608": "Pass the values as parameters. Names of tables may only come from your own fixed list.",
}
