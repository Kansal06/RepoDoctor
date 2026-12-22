"""The process design depends on suspended start, Job Objects and killing grandchildren."""

import json
import subprocess
import sys
import textwrap
import threading
import time

import psutil
import pytest

from repodoctor import limits, process
from repodoctor.checks import base
from repodoctor.process import Cancel

# The venv's python.exe is a launcher that starts the real interpreter as a child.
PY = sys.executable

SPAWN_AND_HANG = textwrap.dedent("""
    import subprocess, sys, time
    kid = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
    open(sys.argv[1], "w").write(str(kid.pid))
    time.sleep(120)
""")


def go(tmp_path, code, *args, cancel=None, **kw):
    return process.run(
        [PY, "-c", code, *args], cwd=tmp_path, env=process.clean_env(tmp_path / "home"),
        out_dir=tmp_path / "out", name="t", cancel=cancel or Cancel(time.monotonic() + 30), **kw,
    )


def wait_gone(pid, seconds=3):
    end = time.monotonic() + seconds
    while psutil.pid_exists(pid) and time.monotonic() < end:
        time.sleep(0.05)
    return not psutil.pid_exists(pid)


def wait_file(path, seconds=15):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if path.exists() and path.read_text():
            return int(path.read_text())
        time.sleep(0.05)
    raise AssertionError("the child never started")


def test_exit_code_output_and_stdin(tmp_path):
    r = go(tmp_path, "import sys; print(sys.stdin.read()); sys.exit(42)", stdin=b"hello")
    assert (r.outcome, r.exit_code) == ("exited", 42)
    assert r.stdout.read_text().strip() == "hello"


def test_environment_is_built_from_nothing(tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "x")
    monkeypatch.setenv("NODE_OPTIONS", "x")
    r = go(tmp_path, "import os; print(sorted(os.environ))")
    names = r.stdout.read_text().upper()
    assert "GITHUB_TOKEN" not in names and "NODE_OPTIONS" not in names
    assert "NODEFAULTCURRENTDIRECTORYINEXEPATH" in names


@pytest.mark.parametrize("how", ["timed_out", "cancelled"])
def test_grandchild_dies_with_the_job(tmp_path, how):
    pid_file = tmp_path / "kid"
    cancel = Cancel(time.monotonic() + (4 if how == "timed_out" else 60))
    if how == "cancelled":
        threading.Thread(target=lambda: (wait_file(pid_file), cancel.event.set())).start()
    r = go(tmp_path, SPAWN_AND_HANG, str(pid_file), cancel=cancel)
    assert r.outcome == how and r.exit_code is None
    assert wait_gone(wait_file(pid_file))


def test_normal_exit_leaves_no_orphan(tmp_path):
    pid_file = tmp_path / "kid"
    r = go(tmp_path, SPAWN_AND_HANG.replace("time.sleep(120)\n", "\n"), str(pid_file))
    assert r.outcome == "exited"
    assert wait_gone(wait_file(pid_file))


def test_crash_of_repodoctor_kills_children(tmp_path):
    """If our own process is killed, Windows closes the job handle and the job dies."""
    pid_file = tmp_path / "kid"
    host = subprocess.Popen([PY, "-c", textwrap.dedent(f"""
        import sys, time; from pathlib import Path
        sys.path.insert(0, {str(process.Path(process.__file__).parents[1])!r})
        from repodoctor import process
        p = Path({str(tmp_path)!r})
        process.run([sys.executable, "-c", {SPAWN_AND_HANG!r}, {str(pid_file)!r}], cwd=p,
                    env=process.clean_env(p / "home"), out_dir=p / "out", name="t",
                    cancel=process.Cancel(time.monotonic() + 60))
    """)])
    pid = wait_file(pid_file)
    for p in [*psutil.Process(host.pid).children(recursive=False), psutil.Process(host.pid)]:
        if p.name().lower().startswith("python"):
            p.kill()
            break
    host.kill()
    host.wait()
    assert wait_gone(pid)


def test_output_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(limits, "OUTPUT_CAP", 1_000_000)
    r = go(tmp_path, "while True: print('x' * 10000)")
    assert r.outcome == "output_limit" and r.exit_code is None


def test_start_failure_leaves_nothing_running(tmp_path, monkeypatch):
    seen = []

    def refuse(job, handle):
        seen.append(handle)
        raise process.pywintypes.error(5, "Assign", "denied")

    monkeypatch.setattr(process.win32job, "AssignProcessToJobObject", refuse)
    before = {p.pid for p in psutil.Process().children(recursive=True)}
    r = go(tmp_path, "open('ran', 'w')")
    assert r.outcome == "start_failed" and seen
    assert not (tmp_path / "ran").exists()
    assert {p.pid for p in psutil.Process().children(recursive=True)} <= before


def test_relative_and_cmd_programs_are_refused(tmp_path):
    for bad in ("git.exe", r"C:\x\npx.cmd"):
        with pytest.raises(ValueError):
            process.run([bad], cwd=tmp_path, env={}, out_dir=tmp_path, name="t", cancel=Cancel())


def test_stream_round_trip_and_cancel(tmp_path):
    env = process.clean_env(tmp_path / "home")
    echo = "import sys\nfor l in sys.stdin.buffer: sys.stdout.buffer.write(l); sys.stdout.flush()"
    with process.stream([PY, "-c", echo], cwd=tmp_path, env=env, cancel=Cancel(time.monotonic() + 30)) as s:
        for i in range(50):
            s.send(b"%d\n" % i)
            assert s.readline(100) == b"%d\n" % i
        assert s.finish() == 0

    cancel = Cancel(time.monotonic() + 1)
    started = time.monotonic()
    with pytest.raises(process.Stopped) as stop:
        with process.stream([PY, "-c", "import time; time.sleep(60)"], cwd=tmp_path, env=env, cancel=cancel) as s:
            s.read_exact(1)
    assert stop.value.outcome == "timed_out" and time.monotonic() - started < 5


MB = limits.MB
ENDLESS = "while True: pass"
KERNEL = "import os\nwhile True: os.stat('C:/Windows')"
STEPS = "import time\nx = []\nwhile True: x.append(bytearray(4 << 20)); time.sleep(0.01)"
CAUGHT_THEN_HANGS = "import time\ntry: bytearray(500 << 20)\nexcept MemoryError: time.sleep(60)"
IN_A_CHILD = "import subprocess, sys; subprocess.run([sys.executable, '-c', {!r}])"


@pytest.mark.parametrize("code", [ENDLESS, KERNEL, IN_A_CHILD.format(ENDLESS)], ids=["user", "kernel", "child"])
def test_processor_limit(tmp_path, code):
    r = go(tmp_path, code, cpu=1)
    assert (r.outcome, r.exit_code) == ("cpu_limit", None)
    assert 1000 <= r.cpu_ms < 3000


def test_time_in_the_kernel_counts(tmp_path):
    r = go(tmp_path, "import os, time\nwhile time.process_time() < 1: os.stat('C:/Windows')")
    assert r.outcome == "exited" and r.cpu_ms >= 990


def test_windows_enforces_the_processor_limit_without_us(tmp_path, monkeypatch):
    """Windows looks only every few seconds, but it does not need RepoDoctor to be awake."""
    usage = process._usage
    monkeypatch.setattr(process, "_usage", lambda job: (*usage(job)[:2], None))
    r = go(tmp_path, ENDLESS, cpu=1)
    assert (r.outcome, r.exit_code) == ("exited", 0xC0000044)


@pytest.mark.parametrize("code", [
    STEPS,
    "bytearray(500 << 20)",
    "import sys\ntry: bytearray(500 << 20)\nexcept MemoryError: sys.exit(1)",
    "try: bytearray(500 << 20)\nexcept MemoryError: pass",  # it may have left something out, so not a pass
    IN_A_CHILD.format(STEPS),
], ids=["steps", "one request", "caught, exit 1", "caught, exit 0", "child"])
def test_memory_limit(tmp_path, code):
    r = go(tmp_path, code, memory=100 * MB)
    assert (r.outcome, r.exit_code) == ("memory_limit", None)
    assert 0 < r.peak_memory <= 100 * MB


def test_too_little_memory_to_start(tmp_path):
    assert go(tmp_path, "pass", memory=1 * MB).outcome == "memory_limit"


def test_below_the_limits_an_exit_code_is_only_an_exit_code(tmp_path):
    r = go(tmp_path, "x = bytearray(60 << 20); raise MemoryError", memory=100 * MB, cpu=5)
    assert (r.outcome, r.exit_code) == ("exited", 1)
    assert 60 * MB < r.peak_memory < 100 * MB and 0 < r.cpu_ms < 5000


def test_number_of_processes(tmp_path, monkeypatch):
    monkeypatch.setattr(limits, "MAX_PROCESSES", 6)
    r = go(tmp_path, textwrap.dedent("""
        import subprocess, sys
        kids = []
        try:
            for _ in range(20): kids.append(subprocess.Popen([sys._base_executable, "-c", "input()"], stdin=-1))
        except OSError as exc: print(len(kids), exc.winerror)
    """))
    started, error = map(int, r.stdout.read_text().split())
    assert started < 6 and error == 1816  # not enough quota


def test_low_disk_space(tmp_path, monkeypatch):
    free = [limits.MIN_FREE_DISK / 2, limits.MIN_FREE_DISK / 2 - 1]
    monkeypatch.setattr(process.shutil, "disk_usage",
                        lambda _: type("Usage", (), {"free": free.pop(0) if len(free) > 1 else free[0]}))
    r = go(tmp_path, "import time; time.sleep(60)")
    assert (r.outcome, r.exit_code) == ("disk_limit", None) and 900 < r.duration_ms < 5000


@pytest.mark.parametrize(("name", "value", "code", "outcome"), [
    ("MAX_CPU", 1, ENDLESS, "cpu_limit"),
    ("JOB_MEMORY", 100 * MB, STEPS, "memory_limit"),
    ("JOB_MEMORY", 100 * MB, CAUGHT_THEN_HANGS, "memory_limit"),
    ("MIN_FREE_DISK", 1 << 60, "import time; time.sleep(60)", "disk_limit"),
])
@pytest.mark.parametrize("read", [lambda s: s.read_exact(1), lambda s: s.readline(9), lambda s: s.finish()],
                         ids=["read", "line", "finish"])
def test_stream_obeys_the_limits(tmp_path, monkeypatch, name, value, code, outcome, read):
    monkeypatch.setattr(limits, name, value)
    with pytest.raises(process.Stopped) as stop:
        with process.stream([PY, "-c", code], cwd=tmp_path, env=process.clean_env(tmp_path / "home"),
                            cancel=Cancel(time.monotonic() + 30)) as s:
            read(s)
    assert stop.value.outcome == outcome


def test_one_log_line_per_process(tmp_path, caplog):
    caplog.set_level("INFO", "repodoctor")
    go(tmp_path, "import sys; print('private'); sys.exit(3)", "secret-argument")
    with process.stream([PY, "-c", "print(1)"], cwd=tmp_path, env=process.clean_env(tmp_path / "home"),
                        cancel=Cancel(time.monotonic() + 30)) as s:
        assert s.readline(9) and s.finish() == 0
    first, second = (json.loads(r.message) for r in caplog.records)
    assert list(first) == ["event", "name", "outcome", "exit_code", "duration_ms", "cpu_ms", "peak_memory_mb"]
    assert (first["event"], first["name"], first["outcome"], first["exit_code"]) == ("process", "t", "exited", 3)
    assert (second["name"], second["outcome"], second["exit_code"]) == ("python", "exited", 0)
    assert first["peak_memory_mb"] > 1
    assert not any(word in caplog.text for word in ("private", "secret", tmp_path.name))


@pytest.mark.parametrize("outcome", ["cpu_limit", "memory_limit", "disk_limit"])
def test_a_check_that_broke_a_limit_failed(tmp_path, outcome):
    result = base.not_exited(process.Result(outcome, None, 1, tmp_path, tmp_path), 4)
    assert (result.status, result.reason_code, result.eligible) == ("failed", outcome, 4)
    assert result.reason.endswith("stopped.")
