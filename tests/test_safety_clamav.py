"""ClamAV adapter, tested with a fake clamscan.exe. No malware here: the fake only prints names."""

import json
import threading
import time
from dataclasses import replace
from datetime import datetime, timedelta

import psutil
import pytest

from repodoctor import limits, process
from repodoctor.safety import SUSPICIOUS, THREAT, Log, clamav

FAKE = r"""
import json, os, pathlib, sys, time
here = pathlib.Path(__file__).parent
plan = json.loads((here / "plan").read_text())
(here / "args").write_text(json.dumps(sys.argv[1:]))
if "--version" in sys.argv:
    print(plan["version"]); sys.exit(plan.get("exit", 0))
folder = pathlib.Path(sys.argv[-1])
results = plan.get("results", {})
files = infected = 0
print("Loading:     8s, ETA:   0s [========================>]    8.70M/8.70M sigs")
print(plan.get("stderr", ""), file=sys.stderr)
print(plan.get("before", ""))
for p in sorted(folder.iterdir()):
    lines = results.get(p.name, "OK" if p.stat().st_size else "Empty file")
    if lines is None: continue
    for line in [lines] if isinstance(lines, str) else lines: print(f"{p}: {line}")
    if lines != "Empty file": files += 1
    infected += "FOUND" in str(lines)
sys.stdout.flush()
if plan.get("hang"):
    (here / "pid").write_text(str(os.getpid())); time.sleep(300)
if plan.get("summary", True):
    print("\n----------- SCAN SUMMARY -----------")
    print(f"Known viruses: {plan.get('known', 8700000)}\nEngine version: 1.5.5\nScanned directories: 1")
    print(f"Scanned files: {plan.get('files', files)}\nInfected files: {plan.get('infected', infected)}")
    if plan.get("errors"): print(f"Total errors: {plan['errors']}")
    print("Data scanned: 0.01 MB\nData read: 0.01 MB (ratio 1.00:1)\nTime: 8.500 sec (0 m 8 s)")
    print("Start Date: 2026:12:22 10:00:00\nEnd Date:   2026:12:22 10:00:08")
sys.exit(plan.get("exit", 1 if infected else 0))
"""
NAMES = {"f1": "src/a.py", "f2": "bin/tool.exe", "f3": "pkg/__init__.py"}
BANNER = "\n".join("LibClamAV Warning: " + s for s in (
    "*" * 50, "***  The virus database is older than 7 days!  ***", "***   Please update it as soon as possible.    ***", "*" * 50))


@pytest.fixture
def exe(fake_exe):
    return fake_exe("clamscan", FAKE)


@pytest.fixture
def scan(exe, tmp_path):
    folder = tmp_path / "copies"
    folder.mkdir()
    for name in NAMES:
        (folder / name).write_bytes(b"" if name == "f3" else b"x")

    def go(cancel=None, **plan) -> Log:
        (exe.parent / "plan").write_text(json.dumps(plan))
        log = Log()
        scratch = tmp_path / "scratch"
        clamav.scan(exe, folder, NAMES, scratch=scratch, env=process.clean_env(tmp_path / "home"),
                    cancel=cancel or process.Cancel(), log=log)
        assert sorted(p.name for p in folder.iterdir()) == sorted(NAMES)
        return log

    return go


def hits(log):
    return [(h.control, h.kind, h.rule, h.path, h.strong, h.details["signature"]) for h in log.hits]


def gap(reason, count=1):
    return {"malware": {"reason": reason, "count": count}}


@pytest.mark.parametrize("plan", [{}, {"stderr": BANNER}, {"results": {"f3": "OK"}}])
def test_nothing_found(scan, plan):
    log = scan(**plan)
    assert (log.hits, log.gaps) == ([], {})
    assert log.checked == {"malware": 3 if "results" in plan else 2}  # an empty file has nothing to examine


def test_found(scan):
    log = scan(results={"f2": "Win.Trojan.Demo-1 FOUND"})
    assert hits(log) == [("malware", THREAT, "known-malware", "bin/tool.exe", False, "Win.Trojan.Demo-1")]
    assert "Win.Trojan.Demo-1" in log.hits[0].message
    assert (log.gaps, log.checked) == ({}, {"malware": 2})


def test_several_found_and_guesses(scan):
    log = scan(results={"f1": ["Heuristics.Demo.Guess FOUND", "Js.Demo-2.UNOFFICIAL FOUND"], "f2": "PUA.Win.Demo-3 FOUND"})
    assert hits(log) == [
        ("malware", SUSPICIOUS, "possible-malware", "src/a.py", True, "Heuristics.Demo.Guess"),
        ("malware", THREAT, "known-malware", "src/a.py", False, "Js.Demo-2.UNOFFICIAL"),
        ("malware", SUSPICIOUS, "possible-malware", "bin/tool.exe", True, "PUA.Win.Demo-3"),
    ]
    assert log.gaps == {}


def test_a_limit_is_a_gap_and_not_a_hit(scan):
    log = scan(results={"f2": "Heuristics.Limits.Exceeded.MaxFileSize FOUND"})
    assert (log.hits, log.checked) == ([], {"malware": 1})
    assert log.gaps == gap("ClamAV reached a limit before it had read the whole file.")


NO_RESULT = "ClamAV gave no result for some files."
MISMATCH = "The number of files ClamAV read does not match its results."
WARNED = "ClamAV printed a warning, so it may not have read everything."
DISAGREE = "ClamAV's results and its summary disagree."


@pytest.mark.parametrize(("plan", "reason", "count"), [
    ({"exit": 2}, "ClamAV stopped with an error.", 1),
    ({"exit": 2, "results": dict.fromkeys(NAMES), "known": 0, "before": "ERROR: Can't open file or directory"},
     "ClamAV did not show that it loaded any signatures.", 3),
    ({"summary": False}, "ClamAV did not show that it loaded any signatures.", 1),
    ({"known": 0}, "ClamAV did not show that it loaded any signatures.", 1),
    ({"results": dict.fromkeys(NAMES), "summary": False, "before": "\x00\ufffd garbage"},
     "ClamAV did not show that it loaded any signatures.", 3),
    ({"before": "something new"}, WARNED, 1),
    ({"stderr": "LibClamAV Warning: only scanning 10 bytes"}, WARNED, 1),
    ({"before": r"WARNING: Can't open file C:\x\f1: Permission denied", "results": {"f1": None}}, WARNED, 1),
    ({"results": {"f1": "Can't allocate memory ERROR"}, "errors": 1, "exit": 2, "files": 1}, "ClamAV reported errors while reading files.", 1),
    ({"results": {"f1": None}}, NO_RESULT, 1),
    ({"results": {"f1": "Empty file"}}, NO_RESULT, 1),  # it is not empty
    ({"files": 1}, MISMATCH, 1),
    ({"infected": 1}, DISAGREE, 1),
    ({"exit": 1}, DISAGREE, 1),
])
def test_gaps(scan, plan, reason, count):
    log = scan(**plan)
    assert (log.hits, log.gaps) == ([], gap(reason, count))
    if "signatures" in reason:
        assert not log.checked["malware"]


def test_error_does_not_hide_a_hit(scan):
    log = scan(results={"f1": "Js.Demo-2 FOUND"}, errors=1)
    assert [h.rule for h in log.hits] == ["known-malware"]
    assert log.gaps == gap("ClamAV reported errors while reading files.")


def gone(pid):
    end = time.monotonic() + 3
    while psutil.pid_exists(pid) and time.monotonic() < end:
        time.sleep(0.05)
    return not psutil.pid_exists(pid)


def test_hang_keeps_what_was_found(scan, exe, monkeypatch):
    monkeypatch.setattr(limits, "SAFETY_TIMEOUT", 6)
    log = scan(hang=True, results={"f1": "Js.Demo-2 FOUND", "f2": None})
    assert [h.rule for h in log.hits] == ["known-malware"]
    assert log.gaps == gap("ClamAV took too long and was stopped.")
    assert not log.checked["malware"]
    assert gone(int((exe.parent / "pid").read_text()))


def test_cancel(scan):
    cancel = process.Cancel(None, threading.Event())
    threading.Timer(1, cancel.event.set).start()
    started = time.monotonic()
    log = scan(cancel, hang=True)
    assert time.monotonic() - started < 10
    # How many files it had answered by then depends on the speed of the computer.
    assert log.gaps["malware"]["reason"] == "The scan was cancelled before ClamAV finished."


@pytest.mark.parametrize("outcome", ["start_failed", "cpu_limit", "memory_limit", "disk_limit", "something_new"])
def test_every_outcome_is_a_gap(scan, monkeypatch, outcome):
    real = process.run
    monkeypatch.setattr(process, "run", lambda *a, **k: replace(real(*a, **k), outcome=outcome, exit_code=None))
    log = scan(summary=False, results=dict.fromkeys(NAMES))
    reason = log.gaps["malware"]["reason"]
    assert log.gaps == gap(reason, 3) and not log.checked["malware"]
    assert (reason == "ClamAV was stopped before it finished.") == (outcome == "something_new")


def test_endless_output(scan, monkeypatch):
    monkeypatch.setattr(limits, "OUTPUT_CAP", 1000)
    assert scan(before="x" * 5000).gaps == gap("ClamAV produced too much output and was stopped.")


def test_options(scan, exe, monkeypatch):
    monkeypatch.setattr(limits, "SAFETY_MAX_UNPACKED", 1234)
    scan()
    args = json.loads((exe.parent / "args").read_text())
    assert {"--max-filesize=1234", "--max-scansize=1234", "--alert-exceeds-max=yes", "--follow-file-symlinks=0"} <= set(args)
    assert not [a for a in args if a.startswith(("--remove", "--move", "--copy", "--database"))]
    (exe.parent / "database").mkdir()
    (exe.parent / "database" / "daily.cvd").touch()
    scan()
    assert f"--database={exe.parent / 'database'}" in json.loads((exe.parent / "args").read_text())


def test_no_files_starts_nothing(tmp_path):
    log = Log()
    clamav.scan(tmp_path / "none.exe", tmp_path, {}, scratch=tmp_path, env={}, cancel=process.Cancel(), log=log)
    assert (log.gaps, log.checked) == ({}, {})


def test_probe_not_installed(tmp_path):
    for exe in (None, tmp_path / "clamscan.exe"):
        assert clamav.probe(exe, process.Cancel()).reason_code == "not_installed"


def test_probe(exe):
    def ask(version, code=0):
        (exe.parent / "plan").write_text(json.dumps({"version": version, "exit": code}))
        found = clamav.probe(exe, process.Cancel())
        return found.version, found.reason_code, found.reason

    def line(days):
        date = datetime.now() - timedelta(days=days)
        return f"ClamAV 1.5.5/27850/{date:%a %b %d %H:%M:%S %Y}", f"1.5.5, signatures of {date.day} {date:%b %Y}"

    fresh, old = line(1), line(20)
    assert ask(fresh[0]) == (fresh[1], None, None)
    version, code, reason = ask(old[0])
    assert (version, code) == (old[1], "old_signatures") and old[1].rpartition(" of ")[2] in reason
    assert ask("ClamAV 1.5.5/27850/soon")[:2] == ("1.5.5, signatures of unknown date", "old_signatures")
    version, code, reason = ask("ClamAV 1.5.5")
    assert (version, code) == (None, "no_signatures") and "freshclam" in reason
    assert ask("hello")[:2] == ask(fresh[0], 2)[:2] == (None, "not_working")
    (exe.parent / "database").mkdir()
    for part in ("daily.cld", "main.cvd"):  # the download of the third one was interrupted
        (exe.parent / "database" / part).touch()
    assert ask(fresh[0])[:2] == ("1.5.5, signatures incomplete", "incomplete_signatures")
    (exe.parent / "database" / "bytecode.cvd").touch()
    assert ask(fresh[0]) == (fresh[1], None, None)


@pytest.mark.parametrize(("signature", "rule", "strong"), [
    ("Eicar-Signature", "malware-test-file", False), ("Win.Test.EICAR_HDB-1", "malware-test-file", False),
    ("Clamav.Test.File-6", "malware-test-file", False), ("Win.Tool.Demo-1", "risky-tool", True),
])
def test_test_files_and_tools_are_no_threat(scan, signature, rule, strong):
    hit, = scan(results={"f2": f"{signature} FOUND"}).hits
    assert (hit.kind, hit.rule, hit.strong) == (SUSPICIOUS, rule, strong)
