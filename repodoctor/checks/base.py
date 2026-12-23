"""The contract every check follows, and the one place that decides passed / findings / partial."""

from __future__ import annotations

import re
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from .. import process
from ..models import CheckResult, Eligible, Inventory, Probe, RawFinding, Status, Tools

TOOLS_DIR = Path(__file__).resolve().parents[2] / "tools"


@dataclass(frozen=True)
class Context:
    root: Path  # the workspace: the repository's files, hostile
    scratch: Path  # this check's own folder, outside the workspace, deleted with the scan
    inventory: Inventory
    eligible: Eligible  # what eligible() returned
    cancel: process.Cancel  # already limited to this check's timeout
    env: dict[str, str]  # clean environment; copy it to add variables
    source: tuple | None = None  # (intake.Git, address, commit), only for the check that needs more than the files


class Check(Protocol):
    key: str  # ruff, eslint, pmd, gitleaks, history, osv, readme, links
    category: str  # one of models.CATEGORIES
    label: str  # shown in the "What was checked" table
    tool: str  # display name, "built in" for our own
    nothing: str  # the reason shown when the repository has nothing for this check to read

    def __init__(self, tools: Tools) -> None: ...

    def eligible(self, inventory: Inventory) -> Eligible: ...

    def probe(self, cancel: process.Cancel | None = None) -> Probe: ...

    def run(self, ctx: Context) -> CheckResult: ...


def failed(code: str, reason: str, *, eligible: int = 0, exit_code: int | None = None) -> CheckResult:
    return CheckResult(Status.failed, code, reason, eligible=eligible, exit_code=exit_code)


def not_exited(result: process.Result, eligible: int) -> CheckResult | None:
    """Turn a process that did not finish by itself into a check result. None if it did finish."""
    texts = {
        "timed_out": (Status.timed_out, "timed_out", "It took too long and was stopped."),
        "cancelled": (Status.cancelled, "cancelled", "The scan was cancelled."),
        "output_limit": (Status.failed, "output_limit", "It produced too much output and was stopped."),
        "cpu_limit": (Status.failed, "cpu_limit", "It used too much processor time and was stopped."),
        "memory_limit": (Status.failed, "memory_limit", "It needed more memory than allowed and was stopped."),
        "disk_limit": (Status.failed, "disk_limit", "The disk was almost full, so it was stopped."),
        "start_failed": (Status.failed, "start_failed", "The tool could not be started."),
    }
    if result.outcome == "exited":
        return None
    status, code, reason = texts[result.outcome]
    return CheckResult(status, code, reason, eligible=eligible)


def conclude(
    eligible: Eligible,
    analysed: int | None,
    findings: list[RawFinding],
    *,
    problem: tuple[str, str] | None = None,
    exit_code: int | None = None,
    suppressed: int | None = None,
    notes: list[str] | None = None,
) -> CheckResult:
    """Decide the status after valid output. `analysed` is how many eligible files were fully read,
    None if the tool does not say. `problem` is a (reason_code, sentence) that forces `partial`."""
    total = eligible.total
    if total == 0:
        raise ValueError("a check with no eligible files must not run")
    if problem is None and eligible.gaps:
        n = len(eligible.gaps)
        problem = ("files_not_read", f"{n} {'file' if n == 1 else 'files'} could not be read.")
    if problem is None and analysed is None:
        problem = ("coverage_unverified", "The tool did not show that it read every file.")
    if problem is None and analysed != total:
        n = total - analysed
        problem = ("files_not_analysed", f"{n} {'file was' if n == 1 else 'files were'} not fully analysed.")
    if problem:
        status = Status.partial
    else:
        status = Status.findings if findings else Status.passed
    code, reason = problem or (None, None)
    return CheckResult(
        status, code, reason, eligible=total, analysed=analysed, findings=findings,
        suppressed=suppressed, exit_code=exit_code, notes=notes or [],
    )


def tool_version(exe: Path | None, *args: str, name: str, cancel: process.Cancel | None = None) -> Probe:
    """Run `exe args` in an empty folder and read a version number from its output."""
    missing = Probe(None, "not_installed", f"{name} is not installed on this computer.")
    if exe is None or not exe.exists():
        return missing
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        tmp = Path(folder)
        result = process.run(
            [exe, *args], cwd=tmp, env=process.clean_env(tmp / "home"), out_dir=tmp / "out",
            name="version", cancel=(cancel or process.Cancel()).within(15),
        )
        if result.outcome == "exited" and result.exit_code == 0:
            found = re.search(r"\d+\.\d+(\.\d+)?", result.stdout.read_text("utf-8", "replace"))
            if found:
                return Probe(found[0])
        if result.outcome.endswith("_limit"):
            stopped = not_exited(result, 0)
            return Probe(None, stopped.reason_code, stopped.reason)
    return Probe(None, "not_working", f"{name} is installed but did not start.")
