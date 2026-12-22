"""The single thread that runs scans, one at a time, and cleans up after them."""

from __future__ import annotations

import logging
import os
import shutil
import sqlite3
import stat
import threading
import time
from pathlib import Path

from . import limits, pipeline, process
from .db import Database
from .models import ScanError, Stage, Target, Tools

log = logging.getLogger("repodoctor")


class Worker:
    def __init__(self, db: Database, workspaces: Path, tools: Tools, remote, checks: list):
        self.db, self.workspaces, self.tools, self.remote, self.checks = db, workspaces, tools, remote, checks
        self._wake = threading.Event()
        self._stopping = threading.Event()
        self._lock = threading.Lock()
        self._current: tuple[int, threading.Event] | None = None
        self._thread = threading.Thread(target=self._loop, name="worker", daemon=True)

    def start(self) -> None:
        """Recover from a crash, then start. The caller holds the instance lock."""
        self.db.recover()
        self.workspaces.mkdir(parents=True, exist_ok=True)
        for folder in self.workspaces.iterdir():
            remove_folder(folder)
        for scan in self.db.undeleted_sources():
            if not self._folder(scan).exists():
                self.db.set_source_deleted(scan)
        self._thread.start()

    def notify(self) -> None:
        self._wake.set()

    def cancel(self, scan: int) -> None:
        # Signal first: the database may be busy, and processes must stop now. Signal again after
        # writing, in case the scan moved from queued to running in between.
        self._signal(scan)
        self.db.request_cancel(scan)
        self._signal(scan)

    def _signal(self, scan: int) -> None:
        # With commit_lock a report is either stored before this cancel, or not at all.
        with self._lock, self.db.commit_lock:
            if self._current and self._current[0] == scan:
                self._current[1].set()

    def stop(self) -> None:
        self._stopping.set()
        with self._lock:
            if self._current:
                self._current[1].set()
        self._wake.set()
        self._thread.join(limits.KILL_WAIT + limits.CLEANUP_BUDGET + 2)

    def _folder(self, scan: int) -> Path:
        return self.workspaces / str(scan)

    def _loop(self) -> None:
        while not self._stopping.is_set():
            self._wake.clear()
            event = threading.Event()
            try:
                row = self.db.take_next()
                if row is None:
                    if self.db.log_dirty:
                        self.db.truncate_log()
                    self._wake.wait(60 if self.db.log_dirty else None)
                    continue
                with self._lock:
                    self._current = (row["id"], event)
                self._scan(row, event)
            except Exception as exc:
                log.error("worker: %s", type(exc).__name__)
                self._stopping.wait(1)
            finally:
                with self._lock:
                    self._current = None

    def _scan(self, row, event: threading.Event) -> None:
        scan, folder = row["id"], self._folder(row["id"])
        started = time.monotonic()
        cancel = process.Cancel(started + limits.SCAN_DEADLINE, event)
        try:
            # A stop or cancel that arrived before _current was set could not reach the event.
            if self._stopping.is_set() or self.db.scan(scan)["cancel_requested"]:
                event.set()
            remove_folder(folder)
            folder.mkdir(parents=True)
            report = pipeline.run_scan(
                Target(row["owner"], row["name"], row["requested_ref"]), folder, self.tools, self.remote,
                self.checks, cancel, _Progress(self.db, scan),
            )
            if not self._store(lambda: self.db.complete(scan, report, cancel.check), cancel.check):
                self._end(scan, "cancelled")
        except process.Stopped as stop:
            if stop.outcome == "cancelled":
                self._end(scan, "cancelled")
            else:
                self._end(scan, "failed", "scan_timeout", "This repository took too long to scan.")
        except ScanError as exc:
            self._end(scan, "failed", exc.code, exc.message)
        except Exception as exc:
            log.error("scan %d crashed: %s", scan, type(exc).__name__)
            self._end(scan, "failed", "internal_error", "RepoDoctor made a mistake and stopped this scan.")
        finally:
            log.info("scan %d ended after %d ms", scan, (time.monotonic() - started) * 1000)
            # A check that outlived its deadline could still write here after the deletion.
            quiet = pipeline.wait_for_checks(folder, limits.KILL_WAIT)
            if remove_folder(folder) and quiet:
                self._store(lambda: self.db.set_source_deleted(scan))
            else:
                log.warning("scan %d: the workspace may not be fully deleted; it is retried at the next start", scan)

    def _end(self, scan: int, state: str, code: str | None = None, message: str | None = None) -> None:
        if state == "cancelled" and self._stopping.is_set():
            state, code = "failed", "interrupted"
            message = "RepoDoctor was closed while this scan was running. Scan the repository again."
        try:
            self._store(lambda: self.db.end(scan, state, code, message))
        except sqlite3.OperationalError as exc:
            log.error("scan %d: its end could not be stored yet: %s", scan, type(exc).__name__)
            remove_folder(self._folder(scan))  # on a full disk, this makes the room we need
            self._store(lambda: self.db.end(scan, state, code, message), any_error=True)

    def _store(self, write, check=lambda: None, *, any_error=False):
        """Another program can hold the database for a while. Keep trying, or the scan would stay open for ever."""
        while True:
            check()
            try:
                return write()
            except sqlite3.OperationalError as exc:
                # The low byte is the plain code. If the program is closing, the next start finishes the scan.
                busy = exc.sqlite_errorcode & 0xFF in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)
                if self._stopping.is_set() or not (busy or any_error):
                    raise
                self._stopping.wait(0.1)


class _Progress:
    """Live progress for the page. Losing an update is harmless, so a busy database never stops a scan here."""

    def __init__(self, db: Database, scan: int):
        self.db, self.scan = db, scan

    def stage(self, stage: Stage) -> None:
        self._try(self.db.set_stage, stage)

    def commit(self, sha: str) -> None:
        self._try(self.db.set_commit, sha)

    def check(self, key: str, **values) -> None:
        self._try(self.db.set_check, key, **values)

    def _try(self, write, *args, **values) -> None:
        try:
            write(self.scan, *args, **values)
        except sqlite3.OperationalError as exc:
            log.warning("scan %d: progress was not stored: %s", self.scan, type(exc).__name__)


def remove_folder(folder: Path) -> bool:
    """Delete a workspace. Git marks packs read-only, and antivirus can hold files for a moment."""

    def retry(function, path, _exc) -> None:
        try:
            os.chmod(path, stat.S_IWRITE)
            function(path)
        except OSError:
            pass

    end = time.monotonic() + limits.CLEANUP_BUDGET
    while folder.exists():
        if folder.is_dir():
            shutil.rmtree(folder, onexc=retry)
        else:
            folder.unlink(missing_ok=True)
        if not folder.exists() or time.monotonic() >= end:
            break
        time.sleep(0.2)
    return not folder.exists()
