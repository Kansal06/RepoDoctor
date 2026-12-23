"""One scan from address to report. Knows nothing about HTTP or storage."""

from __future__ import annotations

import logging
import threading
import time
import traceback
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from . import intake, limits, process, redact, score
from .checks.base import Check, Context
from .models import (
    POLICY_SKIPS,
    CheckResult,
    Inventory,
    Probe,
    ScanError,
    Stage,
    Status,
    Target,
    Tools,
)
from .safety import gate

log = logging.getLogger("repodoctor")


class Listener(Protocol):
    def stage(self, stage: Stage) -> None: ...

    def commit(self, sha: str) -> None: ...

    def check(self, key: str, **values) -> None: ...


@dataclass(frozen=True)
class Report:
    branch: str
    sha: str
    metadata: dict | None
    inventory: dict | None  # None when the safety gate stopped the scan
    checks: list[dict]
    safety: dict
    findings: list[redact.SafeFinding]
    severities: dict[str, int]  # every detected finding, including those cut by the storage limit
    comparable: bool
    score: dict


def run_scan(
    target: Target, folder: Path, tools: Tools, remote, checks: list[Check],
    cancel: process.Cancel, listener: Listener,
) -> Report:
    """Raises ScanError when no report is possible, process.Stopped("cancelled") when cancelled."""
    try:
        return _run(target, folder, tools, remote, checks, cancel, listener)
    except process.Stopped as stop:
        if stop.outcome == "cancelled" or cancel.cancelled:
            raise process.Stopped("cancelled") from None
        raise intake.stopped(stop.outcome) or ScanError("scan_timeout", "This repository took too long to scan.") from None
    except (EOFError, OSError) as exc:
        cancel_state = cancel.outcome()
        if cancel_state == "cancelled":
            raise process.Stopped("cancelled") from None
        log.error("intake failed: %s", type(exc).__name__)
        raise ScanError("intake_failed", "The repository could not be read. Try scanning it again.") from None


def _run(target, folder, tools, remote, checks, cancel, listener) -> Report:
    if tools.git is None:
        raise ScanError("git_missing", "Git is not installed on this computer, so nothing can be downloaded.")
    git = intake.Git(tools.git, folder / "g", remote.protocol, remote.key)
    url = remote.url(target)
    root = folder / "src"

    listener.stage(Stage.resolving)
    commit = intake.resolve(git, url, target.requested_ref, cancel)
    # The branch name waits for the report: only then is it known which text must be withheld.
    listener.commit(commit.sha)
    metadata = remote.metadata(target, git.key)
    cancel.check()

    listener.stage(Stage.fetching)
    commit = intake.fetch(git, url, target.requested_ref, commit, cancel)
    listener.commit(commit.sha)

    # First, before a file is written or any other tool reads the repository.
    listener.stage(Stage.safety)
    safety = gate.run(git, commit.sha, folder / "safety", tools, cancel)
    if safety.blocked:
        inventory = Inventory([])
        blocked = CheckResult(Status.unavailable, "blocked", safety.blocked)
        done = {c.key: (blocked, Probe(None), 0) for c in checks}
    else:
        listener.stage(Stage.inventory)
        inventory = intake.write_workspace(git, commit.sha, root, cancel)

        listener.stage(Stage.checking)
        done = run_checks(folder, root, inventory, checks, cancel, listener, (git, url, commit.sha))
        gate.add_checks(safety, {c.key: (c.label, done[c.key][0]) for c in checks})
    if cancel.cancelled:
        raise process.Stopped("cancelled")

    listener.stage(Stage.finalizing)
    about = {c.key: {"category": c.category, "tool": c.tool, "version": done[c.key][1].version} for c in checks}
    about[gate.KEY] = {"category": gate.CATEGORY, "tool": "RepoDoctor", "version": safety.versions}
    results = {gate.KEY: safety.result, **{k: r for k, (r, _, _) in done.items()}}
    safe = redact.finalize(results, about, root, inventory, cancel.check)
    severities = Counter(f.severity for r in results.values() for f in r.findings)
    rows = [_check_row(c.key, *done[c.key], safe.clean) for c in checks]
    about_safety = safety.as_json()
    return Report(
        branch=safe.clean.text(commit.branch), sha=commit.sha, metadata=safe.clean.data(metadata),
        inventory=None if safety.blocked else _summary(inventory, safe.clean), safety=about_safety,
        checks=rows, findings=safe.findings, severities=dict(severities), comparable=safe.comparable,
        score=score.calculate(results, {r["key"]: r["reason"] for r in rows}, about_safety, root, inventory, safe.clean),
    )


def run_checks(folder, root, inventory, checks, cancel, listener, source=None) -> dict[str, tuple[CheckResult, Probe, int]]:
    end = (cancel.deadline or time.monotonic() + limits.SCAN_DEADLINE) - limits.FINALIZE_RESERVE
    done: dict[str, tuple[CheckResult, Probe, int]] = {}
    pool = ThreadPoolExecutor(len(checks), thread_name_prefix=str(folder))
    try:
        started = time.monotonic()
        futures = {c.key: pool.submit(_one, c, folder, root, inventory, cancel, end, listener, source) for c in checks}
        for c in checks:
            try:
                # A second of grace: the process is stopped at `end`, then its thread returns.
                done[c.key] = futures[c.key].result(max(0.1, end + 1 + limits.KILL_WAIT - time.monotonic()))
            except FutureTimeout:
                took = int((time.monotonic() - started) * 1000)
                done[c.key] = (CheckResult(Status.timed_out, "timed_out", "It took too long and was stopped."),
                               Probe(None), took)
    finally:
        pool.shutdown(wait=False)
    return done


def wait_for_checks(folder: Path, seconds: float) -> bool:
    """False when a check of the scan in `folder` is still running after this time."""
    end = time.monotonic() + seconds
    threads = [t for t in threading.enumerate() if t.name.startswith(f"{folder}_")]
    for t in threads:
        t.join(max(0.0, end - time.monotonic()))
    return not any(t.is_alive() for t in threads)


def _one(check: Check, folder: Path, root: Path, inventory: Inventory, cancel: process.Cancel,
         end: float, listener: Listener, source: tuple | None) -> tuple[CheckResult, Probe, int]:
    started = time.monotonic()
    probe = Probe(None)
    try:
        eligible = check.eligible(inventory)
        if eligible.total == 0:
            result = CheckResult(Status.not_applicable, "nothing_to_check", check.nothing)
        else:
            probe = check.probe(cancel.within(max(0.0, end - time.monotonic())))
            listener.check(check.key, status=Status.running, tool_version=probe.version, eligible=eligible.total)
            if probe.version is None:
                result = CheckResult(Status.unavailable, probe.reason_code, probe.reason, eligible=eligible.total)
            else:
                scratch = folder / "s" / check.key
                scratch.mkdir(parents=True)
                seconds = min(limits.CHECK_TIMEOUTS[check.key], max(0.0, end - time.monotonic()))
                result = check.run(Context(
                    root, scratch, inventory, eligible, cancel.within(seconds),
                    process.clean_env(scratch / "home"), source,
                ))
    except Exception as exc:
        # The message may quote source code, so only our own file names and lines are logged.
        frames = " < ".join(f"{Path(f.filename).name}:{f.lineno}" for f in reversed(traceback.extract_tb(exc.__traceback__)))
        log.error("check %s crashed: %s at %s", check.key, type(exc).__name__, frames)
        result = CheckResult(Status.failed, "internal_error", "RepoDoctor made a mistake while running this check.")
    if result.status in (Status.timed_out, Status.cancelled, Status.failed, Status.unavailable):
        result.findings, result.analysed = [], None
    took = int((time.monotonic() - started) * 1000)
    log.info("check %s: %s exit=%s %d ms", check.key, result.status, result.exit_code, took)
    # Reasons can name files, so they are stored only after redaction.
    listener.check(check.key, status=result.status, tool_version=probe.version, eligible=result.eligible,
                   analysed=result.analysed, finding_count=len(result.findings), duration_ms=took)
    return result, probe, took


def _check_row(key: str, result: CheckResult, probe: Probe, took: int, clean: redact.Cleaner) -> dict:
    return {
        "key": key, "status": str(result.status), "tool_version": probe.version,
        "reason_code": result.reason_code, "reason": None if result.reason is None else clean.text(result.reason),
        "eligible": result.eligible, "analysed": result.analysed, "finding_count": len(result.findings),
        "suppressed_count": result.suppressed, "exit_code": result.exit_code, "duration_ms": took,
        "notes": [clean.text(n) for n in result.notes],
    }


def _summary(inventory: Inventory, clean: redact.Cleaner) -> dict:
    """What the page says about the files: totals, languages, and everything that was skipped."""
    skipped: dict[str, dict] = {}
    for e in inventory.entries:
        if e.reason:
            s = skipped.setdefault(e.reason, {"reason": e.reason, "gap": e.reason not in POLICY_SKIPS,
                                              "count": 0, "examples": []})
            s["count"] += 1
            if len(s["examples"]) < limits.MAX_EXCLUSION_EXAMPLES:
                s["examples"].append(clean.text(e.path))
    return {
        "files": len(inventory.entries),
        "languages": sorted(inventory.languages.items(), key=lambda kv: -kv[1]),
        "skipped": sorted(skipped.values(), key=lambda s: (not s["gap"], -s["count"])),
    }
