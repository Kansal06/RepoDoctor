"""Possible secrets in earlier versions: what was removed from the files is still in the Git history.

Gitleaks reads what every commit added. A fake secret in a commit of our own shows that it read them all:
that commit is dated 1970, so Git lists it last.
"""

from __future__ import annotations

import json
import secrets

from .. import intake, limits, process, rules
from ..models import CheckResult, Eligible, Inventory, Probe, RawFinding, ScanError, Status, Tools
from . import base, gitleaks

_REMEDIATION = (
    "If this is a real credential, revoke it and create a new one. After that, nobody can use the old one. "
    "To remove it from the history too, use a tool such as git filter-repo. Other people can still have a copy."
)
_NOTES = [
    "What a commit added is read, not what a merge changed by itself. Files over 2 MB, archives and other branches are not read.",
    "A credential that you have already revoked is still reported, because RepoDoctor never tries one.",
]


class HistoryCheck:
    key = "history"
    category = "Security"
    label = "Secrets in old versions"
    tool = "Gitleaks"
    nothing = "This repository has only one version."

    def __init__(self, tools: Tools) -> None:
        self.exe = tools.gitleaks

    def eligible(self, inventory: Inventory) -> Eligible:
        return Eligible(["history"], [])  # how many versions there are is known after the download

    def probe(self, cancel: process.Cancel | None = None) -> Probe:
        return base.tool_version(self.exe, "version", name=self.tool, cancel=cancel)

    def run(self, ctx: base.Context) -> CheckResult:
        git, url, sha = ctx.source
        try:
            versions, all_of_them = intake.fetch_history(git, url, sha, ctx.cancel)
        except ScanError as exc:
            return CheckResult(Status.unavailable, exc.code, exc.message, eligible=1)
        except process.Stopped as stop:
            return base.not_exited(process.Result(stop.outcome, None, 0, ctx.scratch, ctx.scratch), 1)
        total = len(versions)
        if total == 1:
            return CheckResult(Status.not_applicable, "one_version", self.nothing)

        planted = intake.add_commit(git, f"rd-{secrets.token_hex(8)}.txt", f'a = "{gitleaks.fake_key()}"\n'.encode())
        report = ctx.scratch / "history.json"
        exe = git.base[0]
        done = process.run(
            # Without --redact: the values are compared with the current files, and this file is deleted with the scan.
            [self.exe, "git", git.repo, "--config", gitleaks.CONFIG, "--exit-code", "42", "--ignore-gitleaks-allow",
             "--no-banner", "--no-color", "--log-level", "info", "--report-format", "json", "--report-path", report,
             "--log-opts", f"--full-history --diff-filter=tuxdb {sha} {planted}"],
            cwd=ctx.scratch, out_dir=ctx.scratch, name="history", cancel=ctx.cancel,
            env={**git.env, "PATH": f"{exe.parent};{git.env['PATH']}", "GIT_DIR": str(git.repo),
                 # A larger file is not compared line by line, so a small download cannot become a huge text.
                 "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.bigFileThreshold", "GIT_CONFIG_VALUE_0": str(limits.MAX_FILE)},
            watch=lambda: report.exists() and report.stat().st_size > limits.OUTPUT_CAP,
        )
        if stopped := base.not_exited(done, total):
            return stopped
        if done.exit_code not in (0, 42):
            return base.failed("tool_error", "Gitleaks stopped with an error.", eligible=total, exit_code=done.exit_code)
        try:
            proven, old = _read(report, versions, planted)
        except (OSError, ValueError, KeyError, TypeError):
            return base.failed("invalid_output", "Gitleaks returned a report that could not be read.",
                               eligible=total, exit_code=done.exit_code)
        if not proven:
            return base.failed("self_test_failed", "Gitleaks missed a fake secret that RepoDoctor planted, "
                               "so its result cannot be trusted.", eligible=total, exit_code=done.exit_code)
        _drop_current(ctx, old)

        problem = None
        if gitleaks.warned(done.stderr):
            problem = ("tool_warning", "Gitleaks reported a problem while reading the old versions.")
        elif not all_of_them:
            problem = ("history_too_long", f"Only the newest {total:,} versions were checked.")
        return base.conclude(Eligible(versions, []), total, [_finding(*k, r) for k, r in old.items()],
                             problem=problem, exit_code=done.exit_code, notes=_NOTES.copy())


def _read(report, versions: list[str], planted: str) -> tuple[bool, dict[tuple[str, str], dict]]:
    """Whether the planted secret was found, and (rule, secret) -> the first version that has it."""
    age = {sha: i for i, sha in enumerate(versions)}
    proven, old = False, {}
    for row in json.loads(report.read_bytes()):
        if not all(isinstance(row[k], str) for k in ("RuleID", "Secret", "Match", "File", "Commit", "Date")) or type(row["StartLine"]) is not int:
            raise ValueError
        if row["Commit"] == planted:
            proven = True
            continue
        same = old.get(key := (row["RuleID"], row["Secret"]))
        if not same or age[row["Commit"]] > age[same["Commit"]]:
            old[key] = row
    return proven, old


def _drop_current(ctx: base.Context, old: dict[tuple[str, str], dict]) -> None:
    """The check of the current files reports what is still there."""
    for path in ctx.inventory.select(lambda p: not gitleaks.skips(p), generated=True).paths:
        if not old:
            return
        ctx.cancel.check()
        data = (ctx.root / path).read_bytes()
        for key in [k for k in old if k[1].encode() in data]:
            del old[key]


def _finding(rule: str, secret: str, row: dict) -> RawFinding:
    severity, confidence = rules.old_secret(rule, row["File"])
    sha, date = row["Commit"], row["Date"][:10]
    return RawFinding(
        rule_id=f"history:{rule}", title=f"{gitleaks.title(rule)} in old versions", severity=severity, confidence=confidence,
        message=f"Version {sha[:7]} of {date} added it. The current files do not have it any more, but the history does.",
        remediation=_REMEDIATION, path=row["File"], details={"commit": sha, "line": row["StartLine"]},
        context=f"{sha}:{row['StartLine']}", is_secret=True, values=(secret, *gitleaks.values(rule, row["Match"])),
    )
