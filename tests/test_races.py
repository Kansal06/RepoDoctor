"""Two things at once: cancel against commit, a busy database, late threads and the deadline."""

import sqlite3
import threading
import time

import pytest
from test_lifecycle import FILES, assert_cancelled

from repodoctor import limits, pipeline, process, redact, worker
from repodoctor.checks.ruff import RuffCheck
from repodoctor.models import Probe


def set_checks(lab, scan):
    return [tuple(c)[1:] for c in lab.db.checks(scan)]


def test_branch_is_not_stored_before_the_report(lab, repo, monkeypatch):
    repo.commit(FILES)
    seen, original = {}, redact.finalize
    lab = lab([RuffCheck])

    def finalize(*args):
        seen.update(lab.get(1))
        return original(*args)

    monkeypatch.setattr(redact, "finalize", finalize)
    now = lab.wait(lab.submit()["id"])
    assert (seen["stage"], seen["branch"], seen["commit"]) == ("finalizing", None, now["commit"])
    assert now["branch"] == "main"


def test_cancel_stops_a_hanging_version_probe(lab, repo):
    repo.commit(FILES)
    started = threading.Event()

    class SlowProbe(RuffCheck):
        def probe(self, cancel=None):
            started.set()
            cancel.event.wait(20)
            return Probe(None, "tool_broken", "It did not answer.")

    lab = lab([SlowProbe])
    scan = lab.submit()["id"]
    assert started.wait(20)
    before = time.monotonic()
    lab.client.post(f"/api/scans/{scan}/cancel")
    assert_cancelled(lab, scan, before)


def test_late_progress_cannot_change_a_finished_scan(lab, repo):
    repo.commit(FILES)
    lab = lab([RuffCheck])
    scan = lab.wait(lab.submit()["id"])["id"]
    before = set_checks(lab, scan)
    lab.db.set_check(scan, "ruff", status="passed", finding_count=0)
    assert set_checks(lab, scan) == before


@pytest.mark.parametrize("end", ["complete", "end"])
def test_busy_database_does_not_lose_the_scan(lab, repo, monkeypatch, end):
    if end == "complete":
        repo.commit(FILES)
    else:
        repo.commit(FILES, "other")  # without a default branch the scan fails
    lab = lab([RuffCheck])
    original, blocked, refused = getattr(lab.db, end), threading.Event(), threading.Event()

    def hold():  # the write lock, until the first attempt to store the end was refused
        with lab.db.write():
            blocked.set()
            assert refused.wait(20)

    def impatient(*args):
        if not blocked.is_set():
            threading.Thread(target=hold).start()
            assert blocked.wait(20)
        lab.db.connection.execute("PRAGMA busy_timeout=20")
        try:
            return original(*args)
        except sqlite3.OperationalError:
            refused.set()
            raise

    monkeypatch.setattr(lab.db, end, impatient)
    now = lab.wait(lab.submit()["id"])
    assert refused.is_set()
    assert now["state"] == ("completed" if end == "complete" else "failed")
    assert lab.wait_clean(now["id"])["source_deleted"]


def test_cancel_and_commit_never_overlap(lab, repo, monkeypatch):
    """A cancel that arrives while the report is being committed waits, and then changes nothing."""
    repo.commit(FILES)
    lab = lab([RuffCheck])
    at_commit, go_on, original = threading.Event(), threading.Event(), lab.db.complete

    def complete(scan, report, tick):
        def slow_tick():
            tick()
            if lab.db.commit_lock.locked():
                at_commit.set()
                go_on.wait(20)
        return original(scan, report, slow_tick)

    monkeypatch.setattr(lab.db, "complete", complete)
    scan = lab.submit()["id"]
    assert at_commit.wait(20)
    cancel = threading.Thread(target=lab.worker.cancel, args=(scan,))
    cancel.start()
    cancel.join(0.3)
    assert cancel.is_alive() and not lab.worker._current[1].is_set()
    go_on.set()
    cancel.join(10)
    now = lab.wait(scan)
    assert (now["state"], now["cancel_requested"], lab.db.stored(scan)) == ("completed", False, 1)


def test_cancel_wins_over_an_error(lab, repo, monkeypatch):
    repo.commit(FILES)
    lab = lab([RuffCheck])

    def finalize(*args):
        lab.db.request_cancel(1)  # stored, but the signal has not arrived yet
        raise RuntimeError

    monkeypatch.setattr(redact, "finalize", finalize)
    assert_cancelled(lab, lab.submit()["id"])


@pytest.mark.parametrize("where", ["finalize", "complete"])
def test_deadline_also_covers_the_end_of_a_scan(lab, repo, monkeypatch, where):
    repo.commit(FILES)
    lab = lab([RuffCheck])
    owner = redact if where == "finalize" else lab.db
    original, late = getattr(owner, where), threading.Event()
    expired = process.Cancel.expired.fget
    monkeypatch.setattr(process.Cancel, "expired", property(lambda c: late.is_set() or expired(c)))

    ended = []

    def wrapper(*args):
        late.set()
        try:
            return original(*args)
        except process.Stopped as stop:
            ended.append(stop.outcome)
            raise

    monkeypatch.setattr(owner, where, wrapper)
    now = lab.wait(lab.submit()["id"])
    assert (now["state"], now["error"]["code"], lab.db.stored(now["id"])) == ("failed", "scan_timeout", 0)
    assert ended == ["timed_out"]  # this step stopped by itself, not a later one
    assert now["verdict"] is None and limits.SCAN_DEADLINE == 300


def disk_full(*_):
    exc = sqlite3.OperationalError("database or disk is full")
    exc.sqlite_errorcode = sqlite3.SQLITE_FULL
    raise exc


def test_a_full_disk_does_not_strand_the_scan(lab, repo, monkeypatch):
    repo.commit(FILES, "other")  # without a default branch the scan fails
    lab = lab([RuffCheck])
    original, refused = lab.db.end, []

    def end(scan, *args):
        # There is no room until the workspace is gone, and then not at once.
        if (lab.folder / "w" / str(scan)).exists() or len(refused) < 3:
            refused.append(scan)
            disk_full()
        return original(scan, *args)

    monkeypatch.setattr(lab.db, "end", end)
    now = lab.wait(lab.submit()["id"], seconds=20)
    assert now["state"] == "failed" and now["error"]["code"] != "internal_error"
    assert lab.wait_clean(now["id"])["source_deleted"]


def test_an_error_right_after_taking_a_scan_ends_it(lab, repo, monkeypatch):
    repo.commit(FILES)
    lab = lab([RuffCheck])
    original = lab.db.scan
    monkeypatch.setattr(lab.db, "scan", lambda scan: disk_full()
                        if threading.current_thread() is lab.worker._thread else original(scan))
    now = lab.wait(lab.submit()["id"], seconds=20)
    assert (now["state"], now["error"]["code"]) == ("failed", "internal_error")


def test_stop_right_after_taking_a_scan_interrupts_it(lab, repo, monkeypatch):
    repo.commit(FILES)
    lab = lab([RuffCheck])
    original, asked = lab.db.take_next, threading.Event()

    def take_next():
        row = original()
        asked.set()
        if row:
            lab.worker.stop()  # _current is not set yet
        return row

    monkeypatch.setattr(lab.worker._thread, "join", lambda _=None: None)  # a thread cannot wait for itself
    monkeypatch.setattr(lab.db, "take_next", take_next)
    lab.worker.notify()
    assert asked.wait(20)  # on a busy computer, the worker can still be in the original function
    now = lab.wait(lab.submit()["id"])
    assert (now["state"], now["error"]["code"], now["commit"]) == ("failed", "interrupted", None)


@pytest.mark.parametrize("ends_in_time", [True, False])
def test_a_late_check_keeps_the_source_from_being_called_deleted(lab, repo, monkeypatch, ends_in_time):
    repo.commit(FILES)
    go_on, cleaned = threading.Event(), threading.Event()
    wait, remove = pipeline.wait_for_checks, worker.remove_folder

    class Late(RuffCheck):
        def probe(self, cancel=None):
            go_on.wait(30)  # ignores its deadline
            return Probe("1.0")

    def waiting(folder, seconds):
        if ends_in_time:
            go_on.set()
        return wait(folder, seconds if ends_in_time else 0.1)

    def removing(folder):
        done = remove(folder)
        if folder.name == "1" and lab.db.scan(1)["state"] == "completed":
            cleaned.set()
        return done

    monkeypatch.setattr(limits, "SCAN_DEADLINE", 12)
    monkeypatch.setattr(limits, "FINALIZE_RESERVE", 7)
    monkeypatch.setattr(pipeline, "wait_for_checks", waiting)
    monkeypatch.setattr(worker, "remove_folder", removing)
    lab = lab([Late])
    try:
        now = lab.wait(lab.submit()["id"], seconds=20)
        assert (now["state"], now["checks"][0]["status"]) == ("completed", "timed_out")
        assert cleaned.wait(20)
        if ends_in_time:
            assert lab.wait_clean(1)["source_deleted"] and not (lab.folder / "w" / "1").exists()
        else:
            lab.worker.stop()  # the worker has finished with this scan
            assert not lab.get(1)["source_deleted"]
    finally:
        go_on.set()
