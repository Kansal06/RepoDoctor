"""Java code quality, using PMD with our own rules only. PMD reads the source and never builds or runs it."""

from __future__ import annotations

import json
import re

from .. import limits, process, rules
from ..models import CheckResult, Eligible, Inventory, Probe, RawFinding, Tools
from . import base

_FIX = {
    "EmptyCatchBlock": "Handle the error or log it. If it can be ignored, say why in a comment.",
    "PreserveStackTrace": "Pass the first exception to the new one as its cause.",
    "UnnecessaryImport": "Remove the import.",
    "UnusedLocalVariable": "Remove the variable, or use it.",
    "UnusedPrivateField": "Remove the field, or use it.",
    "UnusedPrivateMethod": "Remove the method, or use it.",
    "SqlInjection": "Use a PreparedStatement with ? in the SQL, and set the values.",
    "CommandInjection": "Use a ProcessBuilder with a list of arguments.",
    "UseEqualsToCompareStrings": "Use equals(). With ==, two equal texts can count as different.",
}
_GENERAL = "Read the linked rule, then change the code or mark the line with a NOPMD comment if it is intended."


class PmdCheck:
    key = "pmd"
    category = "Code quality"
    label = "Java code"
    tool = "PMD"
    nothing = "There are no .java files."

    def __init__(self, tools: Tools) -> None:
        self.java, self.pmd = tools.java, tools.pmd

    @property
    def _start(self) -> list:
        # The simple compiler and collector: one short run, and less memory.
        return [self.java, "-Xmx1g", "-XX:+UseSerialGC", "-XX:TieredStopAtLevel=1", "-Dstdout.encoding=UTF-8",
                "-cp", f"{self.pmd / 'conf'};{self.pmd / 'lib'}\\*", "net.sourceforge.pmd.cli.PmdCli"]

    def eligible(self, inventory: Inventory) -> Eligible:
        return inventory.select(lambda p: p.lower().endswith(".java"))

    def probe(self, cancel: process.Cancel | None = None) -> Probe:
        if not self.java or not self.pmd:
            return Probe(None, "not_installed", "The Java check is not installed. Start the RepoDoctor installer again to add it.")
        return base.tool_version(*self._start, "--version", name=self.tool, cancel=cancel)

    def run(self, ctx: base.Context) -> CheckResult:
        paths, total = ctx.eligible.paths, ctx.eligible.total
        if not paths:
            return base.failed("files_not_read", "None of the Java files could be read.", eligible=total)
        listing, report = ctx.scratch / "files.txt", ctx.scratch / "pmd.json"
        listing.write_text("".join(f"./{p}\n" for p in paths), "utf-8", newline="\n")
        done = process.run(
            [*self._start, "check", "--file-list", listing, "--force-language", "java", "--rulesets", base.TOOLS_DIR / "pmd.xml", "--format", "json",
             "--report-file", report, "--show-suppressed", "--no-cache", "--no-progress"],
            cwd=ctx.root, env=ctx.env, out_dir=ctx.scratch, name="pmd", cancel=ctx.cancel,
            watch=lambda: report.exists() and report.stat().st_size > limits.OUTPUT_CAP,
        )
        if stopped := base.not_exited(done, total):
            return stopped
        if done.exit_code not in (0, 4, 5):  # nothing, problems, files that could not be read
            return base.failed("tool_error", "PMD stopped with an error.", eligible=total, exit_code=done.exit_code)
        try:
            read, rows, suppressed, broken = _parse(json.loads(report.read_bytes()), paths)
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            return base.failed("invalid_output", "PMD returned a report that could not be read.", eligible=total, exit_code=done.exit_code)
        problem = ("tool_warning", "PMD could not use one of its rules.") if broken else None
        findings = [_finding(path, row) for path, row in rows if row["rule"] != "CyclomaticComplexity" and not rules.left_out(f"pmd:{row['rule']}", path)]
        result = base.conclude(
            ctx.eligible, len(read), findings, problem=problem, exit_code=done.exit_code, suppressed=suppressed,
            notes=["Rules: likely bugs, unused code and security mistakes. Style is not checked. The code is not built, so a mistake "
                   "that depends on another library can be missed."],
        )
        result.facts["complicated"] = [(path, row["beginline"]) for path, row in rows if row["rule"] == "CyclomaticComplexity"]
        return result


def _parse(data: dict, paths: list[str]) -> tuple[set[str], list[tuple[str, dict]], int, bool]:
    """The files that were read, (path, problem), how many problems comments hide, and whether a rule was broken."""
    names = {p.casefold(): p for p in paths}

    def known(name: str) -> str:
        return names[name.replace("\\", "/").removeprefix("./").casefold()]

    rows, hidden = ([(known(f["filename"]), r) for f in data[k] for r in f["violations"]] for k in ("files", "suppressedViolations"))
    unread = {known(e["filename"]) for e in data["processingErrors"]}
    for _, r in rows:
        if type(r["beginline"]) is not int or type(r["endline"]) is not int or not isinstance(r["description"], str):
            raise ValueError
    # Our rule "Read" has one result for each file.
    read = {path for path, r in (*rows, *hidden) if r["rule"] == "Read"} - unread
    return (read, [(p, r) for p, r in rows if r["rule"] != "Read"],
            sum(r["rule"] not in ("Read", "CyclomaticComplexity") for _, r in hidden), bool(data["configurationErrors"]))


def _finding(path: str, row: dict) -> RawFinding:
    rule = row["rule"]
    words = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", rule).split()
    return RawFinding(
        rule_id=f"pmd:{rule}", title=" ".join([words[0], *(w.lower() for w in words[1:])]), severity=rules.severity(f"pmd:{rule}"),
        confidence="medium", message=row["description"], remediation=_FIX.get(rule, _GENERAL), path=path,
        start_line=row["beginline"], end_line=row["endline"], help_url=row.get("externalInfoUrl"),
    )
