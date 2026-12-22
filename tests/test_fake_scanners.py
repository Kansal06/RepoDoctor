"""Every way a scanner can misbehave must end in an honest status, and must not disturb the others."""

import dataclasses
import json
import time

import psutil
import pytest
from conftest import checks_by_key

from repodoctor import limits
from repodoctor.checks.readme import ReadmeCheck
from repodoctor.checks.ruff import RuffCheck

FAKE = """
import json, os, pathlib, subprocess, sys, time
if "--version" in sys.argv:
    print("ruff 9.9.9"); sys.exit(0)
here = pathlib.Path(__file__).parent
mode = (here / "mode").read_text()
def sarif(*uris):
    return json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "f", "rules": []}}, "results": [
        {"ruleId": "F401", "message": {"text": "unused"}, "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": u}, "region": {"startLine": 1, "endLine": 1}}}]} for u in uris]}]})
def opened():
    for n in ("a.py", "b.py"): print(f"[t][ruff::diagnostics][DEBUG] Checking: {os.getcwd()}\\\\{n}", file=sys.stderr)
if mode == "clean": opened(); print(sarif())
elif mode == "findings": opened(); print(sarif("a.py")); sys.exit(1)
elif mode == "silent": print(sarif())
elif mode == "same_twice":
    for _ in range(2): print(f"[t][ruff::diagnostics][DEBUG] Checking: {os.getcwd()}\\\\a.py", file=sys.stderr)
    print(sarif())
elif mode == "crash": raise RuntimeError("boom")
elif mode == "undocumented": opened(); print(sarif()); sys.exit(7)
elif mode == "empty": pass
elif mode == "truncated": opened(); print(sarif("a.py")[:90]); sys.exit(1)
elif mode == "outside": opened(); print(sarif("a.py", "../../secret.txt")); sys.exit(1)
elif mode == "disagrees": opened(); print(sarif()); sys.exit(1)
elif mode == "endless":
    while True: sys.stdout.write("x" * 65536)
elif mode == "hang": (here / "pid").write_text(str(os.getpid())); time.sleep(300)
elif mode == "hang_child":
    kid = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(300)"])
    (here / "pid").write_text(str(kid.pid)); time.sleep(300)
"""
FILES = {"a.py": "import os\n", "b.py": "x = 1\n", "README.md": "# Demo\n\nThis is a small demo project.\n"}


@pytest.fixture
def run(scan, fake_exe, tools, tmp_path):
    exe = fake_exe("ruff", FAKE)

    def go(mode):
        (exe.parent / "mode").write_text(mode)
        report = scan(FILES, [RuffCheck, ReadmeCheck], tools=dataclasses.replace(tools, ruff=exe))
        rows = checks_by_key(report)
        assert rows["readme"]["status"] in ("passed", "findings")  # the other check still finished
        return rows["ruff"], report

    return go


@pytest.mark.parametrize(("mode", "status", "reason"), [
    ("clean", "passed", None),
    ("findings", "findings", None),
    ("silent", "partial", "coverage_unverified"),
    ("same_twice", "partial", "coverage_unverified"),
    ("crash", "failed", "invalid_output"),
    ("undocumented", "failed", "tool_error"),
    ("empty", "failed", "invalid_output"),
    ("truncated", "failed", "invalid_output"),
    ("outside", "partial", "tool_warning"),
    ("disagrees", "failed", "invalid_output"),
])
def test_status(run, mode, status, reason):
    row, report = run(mode)
    assert (row["status"], row["reason_code"]) == (status, reason)
    assert row["reason"] or status in ("passed", "findings")
    if status == "failed":
        assert not [f for f in report.findings if f.check == "ruff"]


def test_endless_output(run, monkeypatch):
    monkeypatch.setattr(limits, "OUTPUT_CAP", 2_000_000)
    row, _ = run("endless")
    assert (row["status"], row["reason_code"]) == ("failed", "output_limit")


@pytest.mark.parametrize("mode", ["hang", "hang_child"])
def test_hang_leaves_no_process(run, monkeypatch, tmp_path, mode):
    monkeypatch.setitem(limits.CHECK_TIMEOUTS, "ruff", 3)
    row, _ = run(mode)
    assert (row["status"], row["reason_code"]) == ("timed_out", "timed_out")
    pid = int((tmp_path / "fakes" / "pid").read_text())
    end = time.monotonic() + 3
    while psutil.pid_exists(pid) and time.monotonic() < end:
        time.sleep(0.05)
    assert not psutil.pid_exists(pid)


def test_missing_tool_is_unavailable_but_no_input_is_not_applicable(scan, tools):
    nothing = dataclasses.replace(tools, ruff=None)
    assert checks_by_key(scan(FILES, [RuffCheck], tools=nothing))["ruff"]["status"] == "unavailable"
    assert checks_by_key(scan({"README.md": "x"}, [RuffCheck], tools=nothing))["ruff"]["status"] == "not_applicable"


def test_crash_inside_a_check_fails_only_that_check(scan, caplog):
    class Broken(RuffCheck):
        def run(self, ctx):
            raise RuntimeError("password = hunter2")

    rows = checks_by_key(scan(FILES, [Broken, ReadmeCheck]))
    assert (rows["ruff"]["status"], rows["ruff"]["reason_code"]) == ("failed", "internal_error")
    assert rows["readme"]["status"] in ("passed", "findings")
    assert "RuntimeError" in caplog.text and "hunter2" not in caplog.text + json.dumps(rows)
