"""The only module that starts a process.

Every process is created suspended, placed in its own Job Object, and only then
resumed, so nothing it starts can outlive a timeout, a cancel or our own crash.
"""

from __future__ import annotations

import os
import subprocess
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

import psutil
import pywintypes
import win32api
import win32con
import win32job

from . import limits

CREATE_SUSPENDED = 0x00000004
_POLL = 0.05


class Cancel:
    """An event with a deadline. Everything long-running watches one of these."""

    def __init__(self, deadline: float | None = None, event: threading.Event | None = None):
        self.event = event or threading.Event()
        self.deadline = deadline

    def within(self, seconds: float) -> "Cancel":
        end = time.monotonic() + seconds
        return Cancel(end if self.deadline is None else min(end, self.deadline), self.event)

    @property
    def cancelled(self) -> bool:
        return self.event.is_set()

    @property
    def expired(self) -> bool:
        return self.deadline is not None and time.monotonic() >= self.deadline

    def outcome(self) -> str | None:
        return "cancelled" if self.cancelled else "timed_out" if self.expired else None

    def check(self) -> None:
        if out := self.outcome():
            raise Stopped(out)


class Stopped(Exception):
    """Work ended early. `outcome` is cancelled, timed_out, output_limit or start_failed."""

    def __init__(self, outcome: str):
        super().__init__(outcome)
        self.outcome = outcome


@dataclass(frozen=True)
class Result:
    outcome: str  # exited | timed_out | cancelled | output_limit | start_failed
    exit_code: int | None
    duration_ms: int
    stdout: Path
    stderr: Path


def clean_env(home: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    """A small environment built from nothing: no tokens, no tool settings, no user config."""
    root = os.environ.get("SystemRoot", r"C:\Windows")
    home.mkdir(parents=True, exist_ok=True)
    env = {
        "SystemRoot": root,
        "windir": root,
        "SystemDrive": os.environ.get("SystemDrive", "C:"),
        "ComSpec": rf"{root}\System32\cmd.exe",
        "PATH": rf"{root}\System32;{root}",
        "PATHEXT": ".COM;.EXE",
        "NUMBER_OF_PROCESSORS": os.environ.get("NUMBER_OF_PROCESSORS", "4"),
        # Without this, Windows looks for programs in the current folder first,
        # and the current folder is the scanned repository.
        "NoDefaultCurrentDirectoryInExePath": "1",
    }
    for name in ("TEMP", "TMP", "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA"):
        env[name] = str(home)
    env.update(extra or {})
    return env


def _make_job():
    job = win32job.CreateJobObject(None, "")
    info = win32job.QueryInformationJobObject(job, win32job.JobObjectExtendedLimitInformation)
    info["BasicLimitInformation"]["LimitFlags"] = (
        win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | win32job.JOB_OBJECT_LIMIT_JOB_MEMORY
    )
    info["JobMemoryLimit"] = limits.JOB_MEMORY
    win32job.SetInformationJobObject(job, win32job.JobObjectExtendedLimitInformation, info)
    return job


def _start(argv: Sequence[str | Path], **popen) -> tuple[subprocess.Popen, object]:
    args = [str(a) for a in argv]
    if not os.path.isabs(args[0]) or not args[0].lower().endswith(".exe"):
        raise ValueError("programs are started by absolute path to an .exe")
    job = proc = None
    try:
        job = _make_job()
        proc = subprocess.Popen(
            args, shell=False, creationflags=CREATE_SUSPENDED | win32con.CREATE_NO_WINDOW, **popen
        )
        win32job.AssignProcessToJobObject(job, int(proc._handle))
        psutil.Process(proc.pid).resume()
        return proc, job
    except (OSError, pywintypes.error, psutil.Error) as exc:
        if proc is not None:
            proc.kill()
            proc.wait(limits.KILL_WAIT)
            for pipe in (proc.stdin, proc.stdout, proc.stderr):
                if pipe:
                    pipe.close()
        if job is not None:
            win32api.CloseHandle(job)
        raise Stopped("start_failed") from exc


def _end(proc: subprocess.Popen, job) -> None:
    """Kill whatever is left in the job, then release it."""
    try:
        win32job.TerminateJobObject(job, 1)
    except pywintypes.error:
        pass  # everything in the job has already gone
    finally:
        win32api.CloseHandle(job)
    try:
        proc.wait(limits.KILL_WAIT)
    except subprocess.TimeoutExpired:
        pass


def run(
    argv: Sequence[str | Path],
    *,
    cwd: Path,
    env: dict[str, str],
    out_dir: Path,
    name: str,
    cancel: Cancel,
    stdin: bytes | None = None,
    watch: Callable[[], bool] | None = None,
) -> Result:
    """Run a program to the end with its output in files.

    `watch` is polled about once a second; returning True stops the process as output_limit.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    out, err = out_dir / f"{name}.out", out_dir / f"{name}.err"
    started = time.monotonic()

    def result(outcome: str, code: int | None = None) -> Result:
        return Result(outcome, code, int((time.monotonic() - started) * 1000), out, err)

    # Input goes through a file as well, so a child that never reads cannot block us.
    in_path = out_dir / f"{name}.in"
    in_path.write_bytes(stdin or b"")
    with open(in_path, "rb") as fin, open(out, "wb") as fout, open(err, "wb") as ferr:
        if early := cancel.outcome():
            return result(early)
        try:
            proc, job = _start(argv, cwd=str(cwd), env=env, stdin=fin, stdout=fout, stderr=ferr)
        except Stopped as stop:
            return result(stop.outcome)
        outcome, next_watch = None, 0.0
        try:
            while proc.poll() is None:
                outcome = cancel.outcome()
                if not outcome and max(out.stat().st_size, err.stat().st_size) > limits.OUTPUT_CAP:
                    outcome = "output_limit"
                if not outcome and watch and time.monotonic() >= next_watch:
                    next_watch = time.monotonic() + 1
                    outcome = "output_limit" if watch() else None
                if outcome:
                    break
                try:
                    proc.wait(_POLL)
                except subprocess.TimeoutExpired:
                    pass
            code = proc.returncode
        finally:
            _end(proc, job)
    if outcome is None and max(out.stat().st_size, err.stat().st_size) > limits.OUTPUT_CAP:
        outcome = "output_limit"
    return result(outcome or "exited", None if outcome else code)


class Stream:
    """Piped stdin and stdout for Git plumbing. Reads end early if the job is killed."""

    def __init__(self, proc: subprocess.Popen, cancel: Cancel):
        self._proc, self._cancel = proc, cancel
        self.stdout, self.stderr = proc.stdout, bytearray()
        self.stopped: str | None = None

    def send(self, data: bytes) -> None:
        try:
            self._proc.stdin.write(data)
            self._proc.stdin.flush()
        except OSError:
            self.check()
            raise

    def read_exact(self, size: int) -> bytes:
        data = self.stdout.read(size)
        self.check()
        if len(data) != size:
            raise EOFError("the process ended early")
        return data

    def readline(self, limit: int) -> bytes:
        line = self.stdout.readline(limit)
        self.check()
        return line

    def check(self) -> None:
        if self.stopped:
            raise Stopped(self.stopped)
        self._cancel.check()

    def finish(self) -> int:
        """Close stdin and return the exit code."""
        self._proc.stdin.close()
        while True:
            self.check()
            try:
                return self._proc.wait(_POLL)
            except subprocess.TimeoutExpired:
                pass


@contextmanager
def stream(
    argv: Sequence[str | Path], *, cwd: Path, env: dict[str, str], cancel: Cancel
) -> Iterator[Stream]:
    cancel.check()
    proc, job = _start(
        argv, cwd=str(cwd), env=env,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=1 << 16,
    )
    s = Stream(proc, cancel)
    done = threading.Event()

    def drain() -> None:
        while chunk := proc.stderr.read1(8192):
            if len(s.stderr) < limits.STDERR_KEEP:
                s.stderr += chunk

    def guard() -> None:
        # A blocked pipe read cannot be interrupted, so kill the job and let the read hit EOF.
        while not done.wait(_POLL):
            if out := cancel.outcome():
                s.stopped = out
                try:
                    win32job.TerminateJobObject(job, 1)
                except pywintypes.error:
                    pass
                return

    threads = [threading.Thread(target=t, daemon=True) for t in (drain, guard)]
    for t in threads:
        t.start()
    try:
        yield s
    finally:
        done.set()
        threads[1].join()
        _end(proc, job)
        threads[0].join(limits.KILL_WAIT)
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            try:
                pipe.close()
            except OSError:
                pass
