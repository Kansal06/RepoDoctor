"""Cancel, restart, deadlines and cleanup, with a real worker, database and Git."""

import os
import socket
import subprocess
import sys
import threading
import time

import psutil
import pytest
from conftest import checks_by_key  # noqa: F401
from test_process import SPAWN_AND_HANG, wait_file, wait_gone

from repodoctor import intake, limits, process, redact, worker
from repodoctor.checks import base
from repodoctor.checks.ruff import RuffCheck
from repodoctor.models import Probe

FILES = {"a.py": "import os\n", "README.md": "# Demo\n"}


class Hang(RuffCheck):
    """Starts a real process that starts another, then waits for ever."""

    pid_file = None

    def probe(self, cancel=None):
        return Probe("1.0")

    def run(self, ctx):
        done = process.run([sys.executable, "-c", SPAWN_AND_HANG, str(self.pid_file)], cwd=ctx.root, env=ctx.env,
                           out_dir=ctx.scratch, name="hang", cancel=ctx.cancel)
        return base.not_exited(done, 1)


@pytest.fixture
def hang(tmp_path):
    Hang.pid_file = tmp_path / "pid"
    return Hang


def assert_cancelled(lab, scan, started=None):
    now = lab.wait(scan, "cancelled", seconds=10)
    if started:
        assert time.monotonic() - started < 3
    assert {c["status"] for c in now["checks"]} == {"cancelled"}
    assert now["verdict"] is None and lab.db.stored(scan) == 0
    assert lab.wait_clean(scan)["source_deleted"]
    assert not list((lab.folder / "w").iterdir())


def test_completes_and_deletes_the_source(lab, repo):
    sha = repo.commit(FILES)
    lab = lab([RuffCheck])
    now = lab.wait(lab.submit()["id"])
    assert (now["state"], now["commit"], now["branch"]) == ("completed", sha, "main")
    assert now["checks"][0]["status"] == "findings" and now["severities"] == {"low": 1}
    assert lab.wait_clean(now["id"])["source_deleted"]
    assert not list((lab.folder / "w").iterdir())


def test_cancel_while_checking_and_while_queued(lab, repo, hang):
    repo.commit(FILES)
    repo.commit(FILES, "other")
    lab = lab([hang])
    first, second = lab.submit()["id"], lab.submit("https://github.com/octo/demo/tree/other")["id"]
    assert first != second
    kid = wait_file(hang.pid_file)
    assert lab.client.post(f"/api/scans/{second}/cancel").json()["state"] == "cancelled"
    started = time.monotonic()
    lab.client.post(f"/api/scans/{first}/cancel")
    assert_cancelled(lab, first, started)
    assert wait_gone(kid)
    assert lab.client.post(f"/api/scans/{first}/cancel").json()["state"] == "cancelled"  # idempotent


def test_cancel_works_while_the_database_is_busy(lab, repo, hang):
    repo.commit(FILES)
    lab = lab([hang])
    scan = lab.submit()["id"]
    kid = wait_file(hang.pid_file)
    with lab.db.write():  # another connection holds the write lock
        t = threading.Thread(target=lab.worker.cancel, args=(scan,))
        t.start()
        assert wait_gone(kid, 3)
    t.join()
    assert_cancelled(lab, scan)


def block(monkeypatch, module, name):
    """Make one function wait, so the test can cancel at exactly that moment."""
    reached, go_on, original = threading.Event(), threading.Event(), getattr(module, name)

    def wrapper(*args, **kwargs):
        reached.set()
        go_on.wait(20)
        return original(*args, **kwargs)

    monkeypatch.setattr(module, name, wrapper)
    return reached, go_on


@pytest.mark.parametrize(("module", "name", "stage"), [
    (intake, "resolve", "resolving"), (intake, "fetch", "fetching"),
    (intake, "write_workspace", "inventory"), (redact, "finalize", "finalizing"),
])
def test_cancel_in_every_stage(lab, repo, monkeypatch, module, name, stage):
    repo.commit(FILES)
    reached, go_on = block(monkeypatch, module, name)
    lab = lab([RuffCheck])
    scan = lab.submit()["id"]
    assert reached.wait(20)
    assert lab.get(scan)["stage"] == stage
    lab.client.post(f"/api/scans/{scan}/cancel")
    go_on.set()
    assert_cancelled(lab, scan)


def test_cancel_during_the_final_write_stores_nothing(lab, repo, monkeypatch):
    repo.commit({"a.py": "import os\n" * 1500})
    lab = lab([RuffCheck])
    original = lab.db.complete

    def complete(scan, report, tick):
        ticks = []

        def cancelling_tick():
            ticks.append(1)
            if len(ticks) == 3:  # two batches are already inserted
                lab.worker._signal(scan)
            tick()

        return original(scan, report, cancelling_tick)

    monkeypatch.setattr(lab.db, "complete", complete)
    scan = lab.submit()["id"]
    assert_cancelled(lab, scan)


def test_cancel_after_completion_changes_nothing(lab, repo):
    repo.commit(FILES)
    lab = lab([RuffCheck])
    before = lab.wait(lab.submit()["id"])
    after = lab.client.post(f"/api/scans/{before['id']}/cancel").json()
    assert after["state"] == "completed" and after["checks"] == before["checks"]


def test_same_repository_twice_is_one_scan(lab, repo, hang):
    repo.commit(FILES)
    lab = lab([hang])
    first = lab.client.post("/api/scans", json={"url": "octo/demo"})
    second = lab.client.post("/api/scans", json={"url": "https://github.com/Octo/Demo.git"})
    assert (first.status_code, second.status_code) == (202, 200)
    assert first.json()["id"] == second.json()["id"]
    removal = lab.client.delete(f"/api/repositories/{first.json()['repository']['id']}")
    assert (removal.status_code, removal.json()["error"]["code"]) == (409, "scan_active")


def test_restart_after_a_crash(lab, repo, hang, tmp_path):
    repo.commit(FILES)
    repo.commit(FILES, "other")
    old = lab([hang])
    running = old.submit()["id"]
    wait_file(hang.pid_file)
    queued = old.submit("https://github.com/octo/demo/tree/other")["id"]
    # A second process would find the database exactly like this if the first had been killed.
    with old.db.write() as db:
        db.execute("UPDATE scan SET cancel_requested=0 WHERE id=?", (running,))
    new = worker.Worker(old.db, old.folder / "w2", old.worker.tools, old.worker.remote, [RuffCheck(old.worker.tools)])
    (old.folder / "w2" / "99").mkdir(parents=True)
    (old.folder / "w2" / "99" / "left.txt").write_text("x")
    new.start()
    try:
        now = old.get(running)
        assert (now["state"], now["error"]["code"]) == ("failed", "interrupted")
        assert old.wait(queued)["state"] == "completed"
        assert not (old.folder / "w2" / "99").exists()
    finally:
        new.stop()


def test_scan_deadline_still_gives_a_report(lab, repo, hang, monkeypatch):
    monkeypatch.setattr(limits, "SCAN_DEADLINE", 12)
    monkeypatch.setattr(limits, "FINALIZE_RESERVE", 6)
    repo.commit(FILES)
    lab = lab([hang])
    now = lab.wait(lab.submit()["id"])
    assert (now["state"], now["checks"][0]["status"]) == ("completed", "timed_out")
    assert now["verdict"] == "No check produced a usable result."


def test_a_file_held_open_during_cleanup(tmp_path, monkeypatch):
    monkeypatch.setattr(limits, "CLEANUP_BUDGET", 2)
    folder = tmp_path / "ws"
    folder.mkdir()
    (folder / "pack").write_text("x")
    (folder / "pack").chmod(0o444)
    holder = open(folder / "held", "w")
    assert not worker.remove_folder(folder)
    threading.Timer(0.5, holder.close).start()
    assert worker.remove_folder(folder)


def test_killing_the_real_program_leaves_no_child(tmp_path, repo, hang):
    """The same crash, with a separate process that is killed for real."""
    repo.commit(FILES)
    code = f"""
import sys, time, pathlib
sys.path[:0] = [{str(process.Path(process.__file__).parents[1])!r}, {str(process.Path(__file__).parent)!r}]
import test_lifecycle, conftest
from repodoctor.__main__ import find_tools
test_lifecycle.Hang.pid_file = pathlib.Path({str(hang.pid_file)!r})
folder = pathlib.Path({str(tmp_path / 'lab')!r}); folder.mkdir()
lab = conftest.Lab(folder, {{"octo/demo": pathlib.Path({str(repo.path)!r})}}, find_tools(), [test_lifecycle.Hang])
lab.client.__enter__(); lab.submit(); time.sleep(60)
"""
    host = subprocess.Popen([sys.executable, "-c", code])
    kid = wait_file(hang.pid_file, 30)
    for p in [*psutil.Process(host.pid).children(), psutil.Process(host.pid)]:
        try:
            p.kill()
        except psutil.NoSuchProcess:
            pass
    host.wait()
    assert wait_gone(kid)


START = """
import sys
from repodoctor import __main__ as main, app, worker
app.PORT = int(sys.argv[1])
worker.Worker.start = lambda self: print("worker started", flush=True)
worker.Worker.stop = lambda self: None
def run(self, sockets):
    print("listening on", sockets[0].getsockname(), flush=True)
    raise KeyboardInterrupt
if sys.argv[2] == "stub":
    main.uvicorn.Server.run = run
raise SystemExit(main.main())
"""


def start(tmp_path, port, mode):
    return subprocess.run([sys.executable, "-c", START, str(port), mode], capture_output=True, text=True, timeout=40,
                          env={**os.environ, "USERPROFILE": str(tmp_path)})


def test_a_port_in_use_stops_the_start(tmp_path):
    with socket.create_server(("127.0.0.1", 0)) as other:
        port = other.getsockname()[1]
        done = start(tmp_path, port, "real")
    assert (done.returncode, done.stdout) == (1, "")
    assert done.stderr == (f"RepoDoctor cannot start: port {port} is not available, "
                           "probably because another program uses it.\n")
    done = start(tmp_path, port, "stub")
    assert (done.returncode, done.stderr) == (0, "")
    assert done.stdout.splitlines() == [
        f"RepoDoctor is running at http://127.0.0.1:{port}  (Ctrl+C to stop)", f"listening on ('127.0.0.1', {port})"]
