"""The process design depends on suspended start, Job Objects and killing grandchildren."""

import subprocess
import sys
import textwrap
import threading
import time

import psutil
import pytest

from repodoctor import limits, process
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
