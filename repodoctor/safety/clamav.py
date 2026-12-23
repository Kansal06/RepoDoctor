"""Known malware, using ClamAV when it is installed. Runs in the parent process, not in the child."""

from __future__ import annotations

import re
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from .. import limits, process
from ..models import Probe
from . import SUSPICIOUS, THREAT, Log

_OLD = timedelta(days=14)
_VERSION = re.compile(r"^ClamAV (\d+\.\d+[^\s/]*)(?:/\d+/(.+))?$", re.M)
_VERDICT = re.compile(r"(?:.*[\\/])?([^\\/:]+): (?:(OK|Empty file)|(\S{1,200}) FOUND)")
_SUMMARY = re.compile(r"-+ SCAN SUMMARY -+")
# Progress bars, and the banner about signatures older than a week: probe() reports the age.
_NOISE = re.compile(r"(?:Loading|Compiling): .*|LibClamAV Warning: \*+"
                    r"(?:\s+(?:The virus database is older than 7 days!|Please update it as soon as possible\.)\s+\*+)?")
_TEST = re.compile(r"\beicar\b|\.Test\.|\bEicar", re.I)
STOPPED = {
    "timed_out": "ClamAV took too long and was stopped.",
    "cancelled": "The scan was cancelled before ClamAV finished.",
    "output_limit": "ClamAV produced too much output and was stopped.",
    "start_failed": "ClamAV could not be started.",
    "cpu_limit": "ClamAV used too much processor time and was stopped.",
    "memory_limit": "ClamAV used too much memory and was stopped.",
    "disk_limit": "The disk was almost full, so ClamAV was stopped.",
}


def _database(exe: Path) -> list[str]:
    """The folder next to the program if it holds signatures, otherwise ClamAV's own default."""
    folder = exe.parent / "database"
    found = any(folder.glob("*.cvd")) or any(folder.glob("*.cld"))
    return [f"--database={folder}"] if found else []


def probe(exe: Path | None, cancel: process.Cancel | None = None) -> Probe:
    """Old signatures still find most malware, so then the version is set and `reason` holds a note."""
    if exe is None or not exe.exists():
        return Probe(None, "not_installed", "ClamAV is not installed on this computer.")
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        tmp = Path(folder)
        done = process.run(
            [exe, "--version", *_database(exe)], cwd=tmp, env=process.clean_env(tmp / "home"),
            out_dir=tmp / "out", name="version", cancel=(cancel or process.Cancel()).within(15),
        )
        text = done.stdout.read_text("utf-8", "replace") if done.exit_code == 0 else ""
    found = _VERSION.search(text)
    if not found:
        return Probe(None, "not_working", "ClamAV is installed but did not start.")
    version, built = found[1], found[2]
    if not built:
        return Probe(None, "no_signatures", "ClamAV is installed but has no signatures. Run freshclam to download them.")
    # An interrupted download leaves only some of the files, and ClamAV gives the date of one of them.
    if _database(exe) and not all(any((exe.parent / "database" / f"{part}.{kind}").exists() for kind in ("cvd", "cld"))
                                  for part in ("main", "daily", "bytecode")):
        return Probe(f"{version}, signatures incomplete", "incomplete_signatures",
                     "Some of ClamAV's signatures are not there, so known malware can be missed. Run freshclam to download them.")
    try:
        date = datetime.strptime(built.strip(), "%a %b %d %H:%M:%S %Y")
    except ValueError:
        return Probe(f"{version}, signatures of unknown date", "old_signatures",
                     "The date of ClamAV's signatures could not be read. Run freshclam to update them.")
    day = f"{date.day} {date:%b %Y}"
    version = f"{version}, signatures of {day}"
    if datetime.now() - date > _OLD:
        return Probe(version, "old_signatures",
                     f"ClamAV's signatures are from {day}, so newer malware can be missed. Run freshclam to update them.")
    return Probe(version)


@dataclass
class _Output:
    """What ClamAV said about each file, and its summary."""
    seen: set[str] = field(default_factory=set)
    found: set[str] = field(default_factory=set)
    cut: set[str] = field(default_factory=set)
    empty: set[str] = field(default_factory=set)
    summary: dict[str, str] = field(default_factory=dict)
    strange: bool = False

    def number(self, key: str) -> int:
        text = self.summary.get(key, "")
        return int(text) if re.fullmatch(r"[0-9]{1,12}", text) else -1


def _read(text: str, names: dict[str, str], log: Log) -> _Output:
    out = _Output()
    in_summary = False
    for line in text.splitlines():
        line = line.strip()
        if in_summary:
            key, _, value = line.partition(": ")
            out.summary[key] = value
        elif _SUMMARY.fullmatch(line):
            in_summary = True
        elif (m := _VERDICT.fullmatch(line)) and m[1] in names:
            name, plain, signature = m.groups()
            if signature:
                out.found.add(name)
                if signature.startswith("Heuristics.Limits.Exceeded"):
                    out.cut.add(name)
                else:
                    _report(signature, names[name], log)
            (out.empty if plain == "Empty file" else out.seen).add(name)
        elif line and not _NOISE.fullmatch(line):
            out.strange = True
    return out


def _problem(done: process.Result, out: _Output) -> str | None:
    """Why the results cannot be trusted completely."""
    if done.outcome != "exited":
        return STOPPED.get(done.outcome, "ClamAV was stopped before it finished.")
    if out.number("Known viruses") < 1:
        return "ClamAV did not show that it loaded any signatures."
    if out.summary.get("Total errors", "0") != "0":  # one unreadable file is enough for exit code 2
        return "ClamAV reported errors while reading files."
    if done.exit_code not in (0, 1):
        return "ClamAV stopped with an error."
    if out.strange:
        return "ClamAV printed a warning, so it may not have read everything."
    if out.number("Scanned files") != len(out.seen):
        return "The number of files ClamAV read does not match its results."
    if out.number("Infected files") != len(out.found) or done.exit_code != bool(out.found):
        return "ClamAV's results and its summary disagree."
    return None


def scan(exe: Path, folder: Path, names: dict[str, str], *, scratch: Path, env: dict[str, str],
         cancel: process.Cancel, log: Log) -> str | None:
    """Scan the files in `folder` and return how ClamAV ended. `names` maps each file name there to its path in the repository."""
    if not names:
        return
    temp = scratch / "clamav-temp"
    temp.mkdir(parents=True, exist_ok=True)
    done = process.run(
        [exe,
         *_database(exe),
         "--stdout",  # ClamAV's own warnings and errors in the same place as its results
         f"--tempdir={temp}",  # ClamAV unpacks archives there. Deleted with the scan.
         "--follow-dir-symlinks=0", "--follow-file-symlinks=0",  # never leave the folder
         # Also the limit for a member. With a smaller number, ClamAV 1.5.5 cuts a large zip member and says OK.
         f"--max-filesize={limits.SAFETY_MAX_UNPACKED}",
         f"--max-scansize={limits.SAFETY_MAX_UNPACKED}",  # everything unpacked from one file
         f"--max-files={limits.SAFETY_MAX_ARCHIVE_ENTRIES}",
         # One archive can be several layers to ClamAV: gzip, tar, the member and its extracted text.
         f"--max-recursion={4 * limits.SAFETY_MAX_ARCHIVE_DEPTH}",
         f"--max-scantime={limits.SAFETY_TIMEOUT * 1000}",  # milliseconds for one file
         "--alert-exceeds-max=yes",  # otherwise a file that was skipped or cut is reported as OK
         # No --recursive: the folder is flat. No --detect-pua: too many false alarms on ordinary code.
         # No --remove, --move or --copy: ClamAV only reads.
         folder],
        cwd=temp, env=env, out_dir=scratch, name="clamav", cancel=cancel.within(limits.SAFETY_TIMEOUT),
    )
    # Read whatever there is, also after a timeout: malware that was found stays found.
    out = _read(done.stderr.read_text("utf-8", "replace") + "\n" + done.stdout.read_text("utf-8", "replace"), names, log)
    problem = _problem(done, out)

    # ClamAV does not count empty files. Believe "Empty file" only for a file that really is empty.
    empty = {n for n in out.empty if (folder / n).is_file() and (folder / n).stat().st_size == 0}
    unread = len(names.keys() - out.seen - empty)
    for _ in range(unread or bool(problem)):
        log.gap("malware", problem or "ClamAV gave no result for some files.")
    for _ in out.cut:
        log.gap("malware", "ClamAV reached a limit before it had read the whole file.")
    if out.number("Known viruses") > 0:
        log.checked["malware"] += len(out.seen - out.cut)


def _report(signature: str, path: str, log: Log) -> None:
    if signature.startswith(("PUA.", "Heuristics.")):  # guesses, not known samples
        log.hit("malware", SUSPICIOUS, "possible-malware", "Possible malware",
                f"ClamAV finds this file suspicious ({signature}). This is a guess, not a match with known malware.",
                "Find out where this file comes from. Do not open or run it until you know what it does.",
                path, strong=True, signature=signature)
    elif _TEST.search(signature):
        log.hit("malware", SUSPICIOUS, "malware-test-file", "Antivirus test file",
                f"ClamAV recognized this file as {signature}, a harmless file for testing antivirus programs.",
                "Nothing, if the repository tests an antivirus program. Otherwise remove it.",
                path, signature=signature)
    elif ".Tool." in signature:  # for example remote control or password recovery: not harmful in every hand
        log.hit("malware", SUSPICIOUS, "risky-tool", "Tool that attackers also use",
                f"ClamAV recognized this file as {signature}. Such tools have honest uses too.",
                "Do not run this file unless you know what it does and want exactly that.",
                path, strong=True, signature=signature)
    else:
        log.hit("malware", THREAT, "known-malware", "Known malware",
                f"This file matches ClamAV's signature {signature}.",
                "Do not open or run this file. Remove it, and find out how it got into the repository. "
                "Signatures can be wrong: if you know the file, compare it with its official source.",
                path, signature=signature)
