"""The first gate: a static look at every object of a commit, before any other tool reads it.

Nothing from the repository is ever run. The inspectors run in one child process (child.py) with its own
memory, processor and time limits, and they unpack archives only in memory. ClamAV, when it is installed,
gets copies of the files under neutral names, and unpacks archives in a temporary folder of its own.
This module holds what the inspectors share. It imports nothing from the web or storage side.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from dataclasses import asdict, dataclass, field

THREAT = "threat"  # proven by measuring it, or a known malware signature. Stops the scan.
SUSPICIOUS = "suspicious"  # looks wrong, a person must decide
LIMIT = "limit"  # larger than RepoDoctor reads. Says nothing about intent.

# key -> (label, group). The order is the order on the page.
CONTROLS = {
    "decompression": ("Decompression bombs", "bombs"),
    "nested_archive": ("Nested archives", "bombs"),
    "xml": ("XML bombs", "bombs"),
    "folders": ("Recursive folders", "bombs"),
    "sparse": ("Sparse files", "bombs"),
    "malware": ("Malware and programs", "malware"),
    "install_scripts": ("Install scripts", "malware"),
    "signature": ("File type mismatch", "files"),
    "archive_paths": ("Unsafe archive paths", "files"),
    "symlinks": ("Unsafe symbolic links", "files"),
    "file_size": ("Oversized files", "limits"),
    "file_count": ("Number of files", "limits"),
    "git_objects": ("Large Git objects", "limits"),
    "resources": ("Resource use", "limits"),
}


class OverBudget(Exception):
    """The repository unpacks to more than the limit."""


class Budget:
    """Bytes that may still be unpacked, shared by every archive of the repository."""

    def __init__(self, left: int):
        self.left = left

    def spend(self, size: int) -> None:
        self.left -= size
        if self.left < 0:
            raise OverBudget


@dataclass(frozen=True)
class Blob:
    """One file, or one member of an archive. Always small enough for memory: larger ones are never read."""

    path: str  # the path in the repository, also for members
    data: bytes
    member: str | None = None  # "inner.zip > dir/a.txt" for a member
    depth: int = 0  # how many archives are around it

    @property
    def name(self) -> str:
        """The last part of the innermost name, in lower case."""
        return (self.member or self.path).rpartition(" > ")[2].replace("\\", "/").rpartition("/")[2].lower()


@dataclass(frozen=True)
class Hit:
    control: str
    kind: str  # THREAT, SUSPICIOUS or LIMIT
    rule: str  # kebab-case, such as "zip-bomb"
    title: str  # fixed text per rule
    message: str  # one or two sentences in our own words. Numbers and file names only, never file content.
    fix: str
    path: str | None = None
    strong: bool = False  # a suspicious hit that is hard to explain innocently: high instead of medium
    details: dict = field(default_factory=dict)  # small JSON values


class Log:
    """Collects what the inspectors saw. Goes from the child process to the gate as JSON."""

    MAX_SAME = 100  # for each rule, so that a noisy rule cannot push out another one

    def __init__(self) -> None:
        self.hits: list[Hit] = []
        self.dropped = 0
        self.kept: Counter[tuple[str, bool]] = Counter()
        self.checked: Counter[str] = Counter()  # control -> things it really examined
        self.gaps: dict[str, dict] = {}  # control -> {"reason", "count"} and maybe "others"

    def hit(self, control: str, kind: str, rule: str, title: str, message: str, fix: str,
            blob: Blob | str | None = None, *, strong: bool = False, **details) -> None:
        path = blob.path if isinstance(blob, Blob) else blob
        if isinstance(blob, Blob) and blob.member:
            details["member"] = blob.member
        hit = Hit(control, kind, rule, title, message, fix, path, strong, details)
        if hit in self.hits[-50:]:
            return
        if self.kept[rule, strong] < self.MAX_SAME:
            self.kept[rule, strong] += 1
            self.hits.append(hit)
        else:
            self.dropped += 1
            self.gap(control, "There were more findings than RepoDoctor keeps.")

    def gap(self, control: str, reason: str) -> None:
        """Something this control should have examined but could not. The first few reasons are shown."""
        gap = self.gaps.setdefault(control, {"reason": reason, "count": 0})
        gap["count"] += 1
        if reason != gap["reason"] and reason not in (others := gap.get("others", [])) and len(others) < 3:
            gap["others"] = [*others, reason]

    def dump(self) -> dict:
        return {"hits": [asdict(h) for h in self.hits], "dropped": self.dropped,
                "checked": dict(self.checked), "gaps": self.gaps}


# An inspector looks at one blob. `visit` runs every inspector on a member of an archive.
Visit = Callable[[Blob], None]
Inspector = Callable[[Blob, Log, Budget, Visit], None]
