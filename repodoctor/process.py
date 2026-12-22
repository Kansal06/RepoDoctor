"""The only module that starts a process.

Every process is created suspended, placed in its own Job Object, and only then
resumed, so nothing it starts can outlive a timeout, a cancel or our own crash.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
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
_TICKS = 10_000_000  # Windows counts processor time in units of 100 ns

log = logging.getLogger("repodoctor")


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
    """Work ended early. `outcome` is any of Result.outcome except exited."""

    def __init__(self, outcome: str):
        super().__init__(outcome)
        self.outcome = outcome


@dataclass(frozen=True)
class Result:
    # exited | timed_out | cancelled | output_limit | cpu_limit | memory_limit | disk_limit | start_failed
    outcome: str
    exit_code: int | None
    duration_ms: int
    stdout: Path
    stderr: Path
    cpu_ms: int = 0  # of all its processes and threads together
    peak_memory: int = 0  # bytes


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


def _make_job(memory: int, cpu: int):
    job = win32job.CreateJobObject(None, "")
    info = win32job.QueryInformationJobObject(job, win32job.JobObjectExtendedLimitInformation)
    basic = info["BasicLimitInformation"]
    basic["LimitFlags"] = (
        win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | win32job.JOB_OBJECT_LIMIT_JOB_MEMORY
        | win32job.JOB_OBJECT_LIMIT_JOB_TIME | win32job.JOB_OBJECT_LIMIT_ACTIVE_PROCESS
    )
    basic["PerJobUserTimeLimit"] = cpu * _TICKS
    basic["ActiveProcessLimit"] = limits.MAX_PROCESSES
    info["JobMemoryLimit"] = memory
    win32job.SetInformationJobObject(job, win32job.JobObjectExtendedLimitInformation, info)
    return job


def _usage(job) -> tuple[int, int, str | None]:
    """(processor time in ms, peak memory in bytes, the limit that was broken) from the job's own counters."""
    info = win32job.QueryInformationJobObject(job, win32job.JobObjectExtendedLimitInformation)
    times = win32job.QueryInformationJobObject(job, win32job.JobObjectBasicAccountingInformation)
    # Windows counts only user time, and looks only every few seconds. So we look as well.
    cpu = times["TotalUserTime"] + times["TotalKernelTime"]
    peak, memory = info["PeakJobMemoryUsed"], info["JobMemoryLimit"]
    # A refused request is added to the peak, so only a job that was refused memory is above its limit.
    broken = (
        "memory_limit" if peak > memory
        else "cpu_limit" if cpu >= info["BasicLimitInformation"]["PerJobUserTimeLimit"]
        else None
    )
    return cpu * 1000 // _TICKS, min(peak, memory), broken


def _disk_low(folder: Path) -> bool:
    try:
        return shutil.disk_usage(folder).free < limits.MIN_FREE_DISK / 2
    except OSError:
        return False  # not known. The next look is in a second.


def _log(name: str, outcome: str, code: int | None, ms: int, cpu_ms: int, peak: int) -> None:
    """`name` is our own word for the process. Paths, arguments and output never belong here."""
    log.info(json.dumps({
        "event": "process", "name": name, "outcome": outcome, "exit_code": code, "duration_ms": ms,
        "cpu_ms": cpu_ms, "peak_memory_mb": round(peak / limits.MB, 1),
    }))


def _start(argv: Sequence[str | Path], memory: int | None = None, cpu: int | None = None, **popen) -> tuple[subprocess.Popen, object]:
    args = [str(a) for a in argv]
    if not os.path.isabs(args[0]) or not args[0].lower().endswith(".exe"):
        raise ValueError("programs are started by absolute path to an .exe")
    job = proc = None
    try:
        job = _make_job(memory or limits.JOB_MEMORY, cpu or limits.MAX_CPU)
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
    memory: int | None = None,
    cpu: int | None = None,
) -> Result:
    """Run a program to the end with its output in files. `memory` is in bytes, `cpu` in seconds.

    `watch` is polled about once a second; returning True stops the process as output_limit.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    out, err = out_dir / f"{name}.out", out_dir / f"{name}.err"
    started = time.monotonic()

    def result(outcome: str, code: int | None = None, cpu_ms: int = 0, peak: int = 0) -> Result:
        return Result(outcome, code, int((time.monotonic() - started) * 1000), out, err, cpu_ms, peak)

    # Input goes through a file as well, so a child that never reads cannot block us.
    in_path = out_dir / f"{name}.in"
    in_path.write_bytes(stdin or b"")
    with open(in_path, "rb") as fin, open(out, "wb") as fout, open(err, "wb") as ferr:
        if early := cancel.outcome():
            return result(early)
        try:
            proc, job = _start(argv, memory, cpu, cwd=str(cwd), env=env, stdin=fin, stdout=fout, stderr=ferr)
        except Stopped as stop:
            return result(stop.outcome)
        outcome, next_watch = None, 0.0
        try:
            while proc.poll() is None:
                outcome = cancel.outcome() or _usage(job)[2]
                if not outcome and max(out.stat().st_size, err.stat().st_size) > limits.OUTPUT_CAP:
                    outcome = "output_limit"
                if not outcome and time.monotonic() >= next_watch:
                    next_watch = time.monotonic() + 1
                    outcome = "output_limit" if watch and watch() else "disk_limit" if _disk_low(out_dir) else None
                if outcome:
                    break
                try:
                    proc.wait(_POLL)
                except subprocess.TimeoutExpired:
                    pass
            code = proc.returncode
            cpu_ms, peak, broken = _usage(job)
        finally:
            _end(proc, job)
    outcome = outcome or broken
    if outcome is None and max(out.stat().st_size, err.stat().st_size) > limits.OUTPUT_CAP:
        outcome = "output_limit"
    done = result(outcome or "exited", None if outcome else code, cpu_ms, peak)
    _log(name, done.outcome, done.exit_code, done.duration_ms, cpu_ms, peak)
    return done


class Stream:
    """Piped stdin and stdout for Git plumbing. Reads end early if the job is killed."""

    def __init__(self, proc: subprocess.Popen, job, cancel: Cancel):
        self._proc, self._job, self._cancel = proc, job, cancel
        self.stdout, self.stderr = proc.stdout, bytearray()
        self.stopped: str | None = None

    def send(self, data: bytes) -> None:
        try:
            self._proc.stdin.write(data)
            self._proc.stdin.flush()
        except OSError:
            self._ended()
            raise

    def read_exact(self, size: int) -> bytes:
        data = self.stdout.read(size)
        self.check()
        if len(data) != size:
            self._ended()
            raise EOFError("the process ended early")
        return data

    def readline(self, limit: int) -> bytes:
        line = self.stdout.readline(limit)
        self.check()
        if not line:
            self._ended()
        return line

    def check(self) -> None:
        if self.stopped:
            raise Stopped(self.stopped)
        self._cancel.check()

    def _ended(self) -> None:
        """The process stopped talking. A broken limit explains that better than a bad exit code."""
        self.check()
        if broken := _usage(self._job)[2]:
            raise Stopped(broken)

    def finish(self) -> int:
        """Close stdin and return the exit code."""
        self._proc.stdin.close()
        while True:
            self.check()
            try:
                code = self._proc.wait(_POLL)
            except subprocess.TimeoutExpired:
                continue
            self._ended()
            return code


@contextmanager
def stream(
    argv: Sequence[str | Path], *, cwd: Path, env: dict[str, str], cancel: Cancel
) -> Iterator[Stream]:
    cancel.check()
    started = time.monotonic()
    proc, job = _start(
        argv, cwd=str(cwd), env=env,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=1 << 16,
    )
    s = Stream(proc, job, cancel)
    done = threading.Event()

    def drain() -> None:
        while chunk := proc.stderr.read1(8192):
            if len(s.stderr) < limits.STDERR_KEEP:
                s.stderr += chunk

    def guard() -> None:
        # A blocked pipe read cannot be interrupted, so kill the job and let the read hit EOF.
        next_look = 0.0
        while not done.wait(_POLL):
            out = cancel.outcome() or _usage(job)[2]
            if not out and time.monotonic() >= next_look:
                next_look = time.monotonic() + 1
                out = "disk_limit" if _disk_low(cwd) else None
            if out:
                s.stopped = out
                try:
                    win32job.TerminateJobObject(job, 1)
                except pywintypes.error:
                    pass
                return

    threads = [threading.Thread(target=t, daemon=True) for t in (drain, guard)]
    try:
        for t in threads:
            t.start()
        yield s
    finally:
        done.set()
        if threads[1].is_alive():
            threads[1].join()
        cpu_ms, peak, broken = _usage(job)
        code = proc.poll()
        # "closed": the caller had read enough, or gave up, before the program ended.
        outcome = s.stopped or broken or ("exited" if code is not None else cancel.outcome() or "closed")
        _end(proc, job)
        _log(Path(argv[0]).stem, outcome, code if outcome == "exited" else None,
             int((time.monotonic() - started) * 1000), cpu_ms, peak)
        if threads[0].is_alive():
            threads[0].join(limits.KILL_WAIT)
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            try:
                pipe.close()
            except OSError:
                pass
