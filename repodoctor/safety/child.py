"""The isolated half of the gate: reads Git objects and inspects them. Runs as `python -I child.py`.

It gets a job as JSON on stdin and answers with JSON on stdout. gate.py starts it in a Job Object with
memory, processor and time limits. The audit hook below is a second barrier for the case that hostile
content finds a bug in a parser: Python code gets no network, no new process and no writes elsewhere.
This is not a sandbox. Native code does not ask the hook.
"""

import json
import os
import sys
import traceback
from dataclasses import asdict
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from repodoctor.safety import child

    sys.exit(child.main())

from .. import limits
from . import THREAT, Blob, Budget, Log, archives, filetype, installs, patterns, tree, xml_entities
from .objects import Objects

# (inspector, the controls that are unverified for a file when the inspector fails on it)
INSPECTORS = (
    (archives.inspect, ("decompression", "nested_archive", "archive_paths", "sparse")),
    (xml_entities.inspect, ("xml",)),
    (filetype.inspect, ("signature", "malware")),
    (patterns.inspect, ("malware",)),
    (installs.inspect, ("install_scripts",)),
)


class _Log(Log):
    """Tells each threat at once: a later file that exhausts a limit must not hide what is already proven."""

    def hit(self, control: str, kind: str, *args, **more) -> None:
        before = len(self.hits)
        super().hit(control, kind, *args, **more)
        if kind == THREAT and len(self.hits) > before:
            print(json.dumps(asdict(self.hits[-1])), file=sys.stderr, flush=True)


# Rules of tree.py for files that are never opened. Their content is a gap for every inspector.
_UNOPENED = ("git-bomb", "file-count", "folder-depth", "path-too-long", "oversized-file", "large-object")


def main() -> int:
    job = json.load(sys.stdin.buffer)
    for name, value in job["limits"].items():
        setattr(limits, name, value)
    objects = Objects(job["git"], cwd=job["cwd"])
    _lock_down(job["scratch"])
    log = _Log()
    files = tree.walk(objects, objects.root(job["commit"]), log)
    readable = tree.inspect(files, objects, log)
    budget = Budget(limits.SAFETY_MAX_UNPACKED)
    names, seen, exported = {}, set(), 0
    for file, size in readable:
        # The gate reads this to name the file that was being inspected when a limit stopped us.
        print(json.dumps(file.path), file=sys.stderr, flush=True)
        data = objects.blob(file.oid, size)
        look(Blob(file.path, data), log, budget)
        if job["export"] and file.oid not in seen:
            seen.add(file.oid)
            exported += size
            if exported > limits.SAFETY_MAX_UNPACKED:
                log.gap("malware", "The repository is larger than the limit for the malware scan, "
                                   "so ClamAV did not get every file.")
                continue
            name = f"{len(names):06}.bin"
            # Neutral names, so that nothing on Windows opens or runs one by accident.
            try:
                Path(job["export"], name).write_bytes(data)
                names[name] = file.path
            except OSError:
                log.gap("malware", "Windows did not let RepoDoctor write a file for ClamAV. "
                                   "Its own virus protection may have blocked it.")
    installs.finish(log)
    if any(h.rule in _UNOPENED for h in log.hits):
        for control in sorted({c for _, controls in INSPECTORS for c in controls}):
            log.gap(control, "Not every file was opened, because of a limit." if files else "The files were not opened.")
    if files and "decompression" in log.gaps:
        log.gap("malware", "Some archives could not be opened, so their content was not inspected.")
    objects.close()
    json.dump({**log.dump(), "files": len(files), "names": names}, sys.stdout, ensure_ascii=True)
    return 0


def look(blob: Blob, log: Log, budget: Budget) -> None:
    """Run every inspector. A crash in one is a gap for its controls, never a pass."""
    def visit(member: Blob) -> None:
        look(member, log, budget)

    for inspect, controls in INSPECTORS:
        try:
            inspect(blob, log, budget, visit)
        except MemoryError:
            raise
        except Exception as exc:
            # Only our own file names and lines: the message could quote the repository.
            place = traceback.extract_tb(exc.__traceback__)[-1]
            print(f"{type(exc).__name__} at {Path(place.filename).name}:{place.lineno}", file=sys.stderr)
            for control in controls:
                log.gap(control, "A file could not be inspected, because RepoDoctor made a mistake.")


def _lock_down(scratch: str) -> None:
    allowed = os.path.normcase(os.path.realpath(scratch)) + os.sep
    writing = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND

    def hook(event: str, args: tuple) -> None:
        if event == "open":
            path, _, flags = args
            if isinstance(path, (str, bytes)) and os.fsdecode(path).replace("/", "\\").startswith("\\\\"):
                raise PermissionError("network folders are not allowed here")
            if isinstance(path, (str, bytes)) and isinstance(flags, int) and flags & writing:
                if not os.path.normcase(os.path.realpath(os.fsdecode(path))).startswith(allowed):
                    raise PermissionError("writing is not allowed here")
        elif event.startswith(("socket.", "subprocess.", "_winapi.CreateProcess", "winreg.", "ctypes.", "sqlite3.",
                               "os.truncate", "os.mkdir", "os.chmod", "os.utime", "os.system", "os.exec", "os.spawn",
                               "os.startfile", "os.remove", "os.rename", "os.rmdir", "os.link", "os.symlink",
                               "shutil.", "webbrowser.")):
            raise PermissionError(event + " is not allowed here")

    sys.addaudithook(hook)
