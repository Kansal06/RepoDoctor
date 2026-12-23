"""Types shared by the pipeline, the checks, storage and the API."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path


class ScanState(StrEnum):
    queued = "queued"
    running = "running"
    completed = "completed"
    failed = "failed"
    cancelled = "cancelled"


class Stage(StrEnum):
    resolving = "resolving"
    fetching = "fetching"
    safety = "safety"
    inventory = "inventory"
    checking = "checking"
    finalizing = "finalizing"


class Status(StrEnum):
    pending = "pending"
    running = "running"
    passed = "passed"
    findings = "findings"
    partial = "partial"
    not_applicable = "not_applicable"
    unavailable = "unavailable"
    failed = "failed"
    timed_out = "timed_out"
    cancelled = "cancelled"


GAPS = frozenset({Status.partial, Status.unavailable, Status.failed, Status.timed_out})
USABLE = frozenset({Status.passed, Status.findings, Status.partial})

SEVERITIES = ("critical", "high", "unrated", "medium", "low", "info")  # display order
CATEGORIES = ("Code quality", "Security", "Dependencies", "Documentation")

# Skipped by policy: not a gap. Any other reason is a gap for a check that would have read the file.
POLICY_SKIPS = frozenset(
    {"vendored", "generated", "binary", "symlink", "submodule", "scanner_control_file"}
)


class ScanError(Exception):
    """No report is possible. `message` is shown to the user, so it never quotes tool output."""

    def __init__(self, code: str, message: str):
        super().__init__(code)
        self.code, self.message = code, message


@dataclass(frozen=True)
class FileEntry:
    """One entry of the Git tree. `path` is the POSIX path exactly as Git lists it."""

    path: str
    size: int
    written: bool  # exists in the workspace
    reason: str | None = None  # why it was skipped; "generated" files are written AND have a reason


@dataclass(frozen=True)
class Eligible:
    """What one check should read."""

    paths: list[str]  # written files the check must read
    gaps: list[FileEntry]  # files it would have read but intake could not write

    @property
    def total(self) -> int:
        return len(self.paths) + len(self.gaps)


@dataclass
class Inventory:
    entries: list[FileEntry]
    languages: dict[str, int] = field(default_factory=dict)  # language -> lines
    lines: dict[str, int] = field(default_factory=dict)  # path of a file in one of these languages -> lines

    def __post_init__(self) -> None:
        self.by_path = {e.path: e for e in self.entries}

    def select(self, wanted: Callable[[str], bool], *, generated: bool = False) -> Eligible:
        """Files whose path is `wanted`, split into readable files and gaps."""
        paths, gaps = [], []
        for e in self.entries:
            if not wanted(e.path):
                continue
            if e.written and (e.reason is None or (generated and e.reason == "generated")):
                paths.append(e.path)
            elif not e.written and e.reason not in POLICY_SKIPS:
                gaps.append(e)
        return Eligible(paths, gaps)


@dataclass
class RawFinding:
    """May contain secrets. Held in memory only; redact.finalize() turns it into a SafeFinding."""

    rule_id: str  # "ruff:F401"
    title: str  # fixed text per rule, never built from repository content
    severity: str  # one of SEVERITIES
    confidence: str  # high | medium | low
    message: str
    remediation: str
    path: str | None = None
    start_line: int | None = None  # 1-based
    end_line: int | None = None
    help_url: str | None = None
    details: dict[str, object] = field(default_factory=dict)
    context: str | None = None  # fingerprint context when it is not source lines (links, README, OSV)
    group: tuple[str, ...] = ()  # extra group_key parts (OSV package identity, README section)
    is_secret: bool = False  # the flagged lines hold a secret: withhold them everywhere
    own_words: bool = False  # the message is ours and quotes only names and numbers, so it is never withheld
    better: str | None = None  # links only: the right target. Never stored, like the target itself
    # secrets only, also old ones: the text to withhold wherever it appears. Never stored, never shown in a repr.
    values: tuple[str, ...] = field(default=(), repr=False)


@dataclass
class CheckResult:
    status: Status
    reason_code: str | None = None
    reason: str | None = None  # one plain sentence for the user
    eligible: int = 0
    analysed: int | None = None
    findings: list[RawFinding] = field(default_factory=list)
    suppressed: int | None = None
    exit_code: int | None = None
    notes: list[str] = field(default_factory=list)  # limits of the check, shown in its detail row
    # Secret check only: every line holding a detected secret is known, so excerpts may be stored.
    lines_trusted: bool = False
    # For the score only, and never stored: "complicated" functions as (path, line), README "sections" that are there.
    facts: dict[str, object] = field(default_factory=dict)
    # Package check only: the lockfiles that were read completely.
    read: frozenset[str] = frozenset()


@dataclass(frozen=True)
class Probe:
    version: str | None  # None means the tool cannot be used
    reason_code: str | None = None
    reason: str | None = None


@dataclass(frozen=True)
class Target:
    """What was asked for. Every part is validated; nothing here is raw user input."""

    owner: str
    repo: str
    requested_ref: str | None = None  # None means the default branch

    @property
    def key(self) -> str:
        return f"{self.owner}/{self.repo}".lower()


@dataclass(frozen=True)
class Commit:
    branch: str
    sha: str


@dataclass(frozen=True)
class Tools:
    """Absolute paths resolved once at startup. None means not installed."""

    python: Path
    git: Path | None
    node: Path | None
    ruff: Path | None
    gitleaks: Path | None
    osv: Path | None
    clamscan: Path | None = None  # optional: without it, known malware is reported as not verified
    npm: Path | None = None  # npm-cli.js. Optional, like uv: only the Fix button uses them
    uv: Path | None = None
    java: Path | None = None  # java.exe and the folder of PMD. Optional: the installer asks
    pmd: Path | None = None
