"""Runs the safety child and ClamAV, and turns what they saw into findings and one status per control."""

from __future__ import annotations

import json
import logging
import shutil
import time
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from .. import intake, limits, process, rules
from ..models import CheckResult, RawFinding, Status, Tools
from . import CONTROLS, LIMIT, SUSPICIOUS, THREAT, Hit, Log, clamav

log = logging.getLogger("repodoctor")

KEY, CATEGORY = "safety", "Security"
_CHILD = Path(__file__).resolve().with_name("child.py")
_ORDER = (THREAT, SUSPICIOUS, LIMIT, "unverified", "passed", "not_applicable")  # worst first
_STOPPED = {
    "timed_out": "The safety check took too long and was stopped.",
    "cpu_limit": "The safety check used too much processor time and was stopped.",
    "memory_limit": "The safety check used too much memory and was stopped.",
    "disk_limit": "The disk was almost full, so the safety check was stopped.",
    "output_limit": "The safety check produced too much output and was stopped.",
}
_RESOURCE_FIX = (
    "Look at this file before you use the repository. A very large or unusual file is the most likely reason."
)


@dataclass
class Outcome:
    result: CheckResult
    controls: list[dict]
    usage: dict | None
    blocked: str | None = None  # why no other check may run
    versions: str = ""

    @property
    def status(self) -> str:
        return min((c["status"] for c in self.controls), key=_ORDER.index)

    def as_json(self) -> dict:
        kinds = Counter(f.details["kind"] for f in self.result.findings)
        return {"status": self.status, "blocked": self.blocked is not None, "critical": kinds[THREAT],
                "suspicious": kinds[SUSPICIOUS], "controls": self.controls, "usage": self.usage}


@dataclass
class _Seen:
    """The child's answer, or what is known when it did not finish."""

    log: Log = field(default_factory=Log)
    names: dict[str, str] = field(default_factory=dict)
    stopped: str | None = None


def run(git: intake.Git, sha: str, folder: Path, tools: Tools, cancel: process.Cancel) -> Outcome:
    started, ended = time.monotonic(), None
    scratch, export = folder / "scratch", folder / "copies"
    scratch.mkdir(parents=True)
    export.mkdir()
    # As for the checks: a threat that is proven just before the deadline must still reach the report.
    cancel = process.Cancel(cancel.deadline and cancel.deadline - limits.FINALIZE_RESERVE, cancel.event)
    virus = clamav.probe(tools.clamscan, cancel)
    seen, done = _inspect(git, sha, scratch, export if virus.version else None, tools, cancel)
    if virus.version is None:
        seen.log.gap("malware", f"{virus.reason} Known malware was not looked for, only suspicious patterns.")
    elif any(h.kind == THREAT for h in seen.log.hits):
        seen.log.gap("malware", "ClamAV was not run, because another confirmed threat was already found.")
    elif seen.names and not seen.stopped:
        ended = clamav.scan(tools.clamscan, export, seen.names, scratch=scratch / "clamav",
                            env=process.clean_env(scratch / "home"), cancel=cancel, log=seen.log)
        if virus.reason:  # it works, but its signatures are old or incomplete
            seen.log.gap("malware", virus.reason)
    shutil.rmtree(export, ignore_errors=True)  # not needed any more; the scan's folder is deleted anyway
    if cancel.cancelled:
        raise process.Stopped("cancelled")
    usage = {"duration_ms": int((time.monotonic() - started) * 1000), "cpu_ms": done.cpu_ms,
             "peak_memory": done.peak_memory}
    outcome = _conclude(seen, usage)
    if ended in _STOPPED:
        _exhausted(outcome, clamav.STOPPED[ended])
    outcome.versions = "built in" if virus.version is None else f"built in, ClamAV {virus.version}"
    log.info("%s", json.dumps({
        "event": "safety", "status": outcome.status, "blocked": outcome.blocked is not None, **usage,
        "controls": {c["key"]: c["status"] for c in outcome.controls},
    }))
    return outcome


def _inspect(git, sha, scratch, export, tools, cancel) -> tuple[_Seen, process.Result]:
    names = [n for n in vars(limits) if n.isupper() and isinstance(getattr(limits, n), int)]
    job = {
        "git": [str(a) for a in (*git.base, "--git-dir", git.repo)], "commit": sha, "cwd": str(git.folder),
        "scratch": str(scratch if export is None else scratch.parent), "export": export and str(export),
        "limits": {n: getattr(limits, n) for n in names},
    }
    done = process.run(
        [tools.python, "-I", _CHILD], stdin=json.dumps(job).encode("ascii"), cwd=scratch, env=git.env,
        out_dir=scratch / "out", name="safety", cancel=cancel.within(limits.SAFETY_TIMEOUT), memory=limits.SAFETY_MEMORY, cpu=limits.SAFETY_CPU,
    )
    if done.outcome == "cancelled":
        raise process.Stopped("cancelled")
    stopped = _STOPPED.get(done.outcome, "The safety check stopped before it finished.")
    if done.outcome == "exited" and done.exit_code == 0:
        try:
            return _answer(json.loads(done.stdout.read_text("ascii"))), done
        except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
            stopped = "The safety check returned an invalid result."
    seen = _Seen(stopped=stopped)
    if done.outcome in ("timed_out", "cpu_limit", "memory_limit"):
        seen.log.hit("resources", LIMIT, "resource-limit", "Inspection stopped at a resource limit",
                     f"{seen.stopped} The rest of the repository was not inspected.", _RESOURCE_FIX, _last(done.stderr))
    seen.log.hits += _threats(done.stderr)
    return seen, done


def _last(path: Path) -> str | None:
    """The file that was being inspected at the end."""
    with path.open("rb") as file:
        file.seek(max(0, path.stat().st_size - 65536))
        tail = file.read().decode("ascii", "replace")
    for line in reversed(tail.splitlines()):
        if line.startswith('"'):
            try:
                return json.loads(line)
            except ValueError:
                continue
    return None


def _threats(path: Path) -> list[Hit]:
    """What the inspector had already proven before it was stopped."""
    found = []
    with path.open(encoding="ascii", errors="replace") as lines:
        for line in lines:
            if line.startswith("{"):
                try:
                    found.append(_hit(json.loads(line)))
                except (ValueError, TypeError, KeyError, RecursionError):
                    continue
    return found


def _short(text: str | None) -> str | None:
    """Names can have thousands of characters. Cleaning thousands of them would use up the scan's time."""
    return text if text is None or len(text) <= 500 else text[:499] + "…"


def _hit(data: Mapping) -> Hit:
    details = {k: _short(v) if isinstance(v, str) else v for k, v in data["details"].items()}
    hit = Hit(**{**data, "details": details, "path": _short(data["path"]), "message": _short(data["message"])})
    if hit.control not in CONTROLS or hit.kind not in (THREAT, SUSPICIOUS, LIMIT):
        raise ValueError
    return hit


def _answer(data: Mapping) -> _Seen:
    seen = _Seen(names=dict(data["names"]))
    seen.log.hits = [_hit(h) for h in data["hits"]]
    seen.log.dropped = int(data["dropped"])
    seen.log.checked.update(data["checked"])
    seen.log.gaps = {k: {**gap, "count": int(gap["count"]), "reason": str(gap["reason"])} for k, gap in data["gaps"].items()}
    if not all(type(n) is int for n in seen.log.checked.values()):
        raise ValueError
    return seen


def _conclude(seen: _Seen, usage: dict) -> Outcome:
    if not seen.stopped:
        seen.log.checked["resources"] += 1
    controls = [_control(key, seen) for key in CONTROLS]
    findings = [_finding(h) for h in seen.log.hits]
    gaps = any(c["status"] in (LIMIT, "unverified") for c in controls)
    status = Status.partial if gaps else Status.findings if findings else Status.passed
    outcome = Outcome(CheckResult(status, findings=findings, lines_trusted=False), controls, usage)
    if any(h.kind == THREAT for h in seen.log.hits):
        outcome.blocked = "Not run, because the safety check found a confirmed threat."
    elif any(h.control == "file_count" for h in seen.log.hits):
        outcome.blocked = "Not run, because this repository has more files than RepoDoctor reads."
    return outcome


def _control(key: str, seen: _Seen) -> dict:
    label, group = CONTROLS[key]
    hits = [h for h in seen.log.hits if h.control == key]
    checked, gap = seen.log.checked[key], seen.log.gaps.get(key)
    reason = None
    if gap:
        reason = " ".join([gap["reason"], *gap.get("others", ())])
        if gap["count"] > 1 and "others" not in gap:
            reason += f" This happened {gap['count']:,} times."
    if hits:
        status = min((h.kind for h in hits), key=_ORDER.index)
    elif seen.stopped:
        status, reason = "unverified", seen.stopped
    elif gap:
        status = "unverified"
    elif checked:
        status = "passed"
    else:
        status = "not_applicable"
    return {"key": key, "label": label, "group": group, "status": status, "count": len(hits),
            "checked": checked or None, "reason": reason}


def _finding(hit: Hit) -> RawFinding:
    return RawFinding(
        rule_id=f"safety:{hit.rule}", title=hit.title, severity=rules.safety(hit.kind, hit.strong),
        confidence="high" if hit.kind != SUSPICIOUS else "medium" if hit.strong else "low",
        message=hit.message, remediation=hit.fix, path=hit.path,
        details={"kind": hit.kind, "control": hit.control, **hit.details},
        context=json.dumps([hit.path, hit.details.get("member")]), own_words=True,
    )


def add_checks(outcome: Outcome, results: Mapping[str, tuple[str, CheckResult]]) -> None:
    """Abnormal resource use in a later check belongs to the same control. results: key -> (label, result)"""
    stopped = [f"{label}: {r.reason}" for label, r in results.values() if r.reason_code in _STOPPED]
    if stopped:
        _exhausted(outcome, " ".join(stopped))


def _exhausted(outcome: Outcome, reason: str) -> None:
    control = next(c for c in outcome.controls if c["key"] == "resources")
    control.update(status=min(LIMIT, control["status"], key=_ORDER.index),
                   reason=f"{control['reason']} {reason}" if control["reason"] else reason)
