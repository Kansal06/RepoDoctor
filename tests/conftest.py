"""Shared kit: hostile repositories, a local remote, fake scanner programs, and a running app."""

from __future__ import annotations

import hashlib
import os
import sys
import threading
import time
import zlib
from dataclasses import replace
from pathlib import Path

import pytest

from repodoctor import key, pipeline, process
from repodoctor.__main__ import find_tools
from repodoctor.models import Target

FILE, EXEC, LINK, SUBMODULE = "100644", "100755", "120000", "160000"
HEADERS = {"X-RepoDoctor": "1"}


class Repo:
    """A bare repository whose objects are written byte by byte, so any tree is possible."""

    def __init__(self, path: Path):
        self.path = path
        for d in ("objects", "refs/heads"):
            (path / d).mkdir(parents=True)
        (path / "HEAD").write_text("ref: refs/heads/main\n")
        (path / "config").write_text("[core]\n\trepositoryformatversion = 0\n\tbare = true\n")

    def object(self, kind: str, data: bytes) -> str:
        raw = f"{kind} {len(data)}".encode() + b"\0" + data
        oid = hashlib.sha1(raw).hexdigest()
        dest = self.path / "objects" / oid[:2] / oid[2:]
        if not dest.exists():
            dest.parent.mkdir(exist_ok=True)
            dest.write_bytes(zlib.compress(raw, 1))
        return oid

    def tree(self, entries: list[tuple[str, bytes, str]]) -> str:
        """entries: (mode, one path component as raw bytes, object id)"""
        entries = sorted(entries, key=lambda e: e[1] + (b"/" if e[0] == "40000" else b""))
        return self.object("tree", b"".join(m.encode() + b" " + n + b"\0" + bytes.fromhex(o) for m, n, o in entries))

    def commit(self, files: dict, branch: str = "main", parent: str | None = None) -> str:
        """files: path (str or bytes) -> content (str or bytes) or (mode, content or object id)"""
        root: dict = {}
        for path, value in files.items():
            mode, content = value if isinstance(value, tuple) else (FILE, value)
            data = content.encode() if isinstance(content, str) else content
            oid = data.decode() if mode == SUBMODULE else self.object("blob", data)
            *folders, name = (path.encode() if isinstance(path, str) else path).split(b"/")
            node = root
            for folder in folders:
                node = node.setdefault(folder, {})
            node[name] = (mode, oid)

        def build(node: dict) -> str:
            return self.tree([
                ("40000", name, build(v)) if isinstance(v, dict) else (v[0], name, v[1]) for name, v in node.items()
            ])

        return self.commit_tree(build(root), branch, parent)

    def commit_tree(self, tree: str, branch: str = "main", parent: str | None = None) -> str:
        who = "Test <test@example.invalid> 1700000000 +0000"
        before = f"parent {parent}\n" if parent else ""
        sha = self.object("commit", f"tree {tree}\n{before}author {who}\ncommitter {who}\n\ntest\n".encode())
        ref = self.path / "refs" / "heads" / branch
        ref.parent.mkdir(parents=True, exist_ok=True)
        ref.write_text(sha + "\n")
        return sha


class LocalRemote:
    """Stands in for intake.GitHub. Production code has no way to select it."""

    protocol = "file"

    def __init__(self, repos: dict[str, Path], metadata: dict | None = None):
        self.repos, self._metadata = repos, metadata

    def url(self, target: Target) -> str:
        return str(self.repos[target.key])

    def key(self) -> str | None:
        return None

    def metadata(self, target: Target, key_used: str | None = None) -> dict | None:
        return self._metadata


class Silent:
    """A pipeline listener that only remembers."""

    def __init__(self):
        self.stages, self.checks = [], {}

    def stage(self, stage):
        self.stages.append(str(stage))

    def commit(self, sha):
        self.sha = sha

    def check(self, key, **values):
        self.checks.setdefault(key, {}).update(values)


@pytest.fixture(autouse=True)
def not_the_users_key(monkeypatch):
    monkeypatch.setattr(key, "_NAME", f"RepoDoctor test {os.getpid()}")


@pytest.fixture(scope="session")
def tools():
    # ClamAV loads its signatures for each scan, which takes long. Its own test uses the real program.
    return replace(find_tools(), clamscan=None)


@pytest.fixture
def repo(tmp_path) -> Repo:
    return Repo(tmp_path / "remote.git")


@pytest.fixture
def scan(tmp_path, repo, tools):
    """scan(files, checks) -> pipeline.Report for a repository with these files."""
    count = 0

    def go(files: dict | None, checks: list, *, tools=tools, metadata=None, seconds=120, ref=None):
        nonlocal count
        count += 1
        if files is not None:
            repo.commit(files)
        folder = tmp_path / f"w{count}"
        folder.mkdir()
        go.folder = folder
        return pipeline.run_scan(
            Target("octo", "demo", ref), folder, tools, LocalRemote({"octo/demo": repo.path}, metadata),
            [c(tools) if isinstance(c, type) else c for c in checks],
            process.Cancel(time.monotonic() + seconds, threading.Event()), Silent(),
        )

    return go


@pytest.fixture
def fake_exe(tmp_path):
    """fake_exe(name, code) -> a real .exe that runs `code` in Python with the arguments it was given.

    pip's own launcher is used, so the program starts Python as a child process, like many real tools.
    """
    from pip._vendor.distlib.scripts import ScriptMaker

    def make(name: str, code: str) -> Path:
        folder = tmp_path / "fakes"
        folder.mkdir(exist_ok=True)
        maker = ScriptMaker(None, str(folder))
        maker.executable, maker.variants = sys.executable, {""}
        module = f"fake_{name}"
        (folder / f"{module}.py").write_text(code, "utf-8")
        maker.script_template = (
            f"import sys; sys.path.insert(0, {str(folder)!r}); import runpy; "
            f"runpy.run_module({module!r}, run_name='__main__')  # %(module)s %(import_name)s %(func)s"
        )
        maker.make(f"{name} = {module}:main")
        return folder / f"{name}.exe"

    return make


def checks_by_key(report) -> dict[str, dict]:
    return {c["key"]: c for c in report.checks}


def fake_aws_key(body: str = "Q3EGRTZ7XKPLM2WN") -> str:
    return "AK" + "IA" + body


def fake_github_token() -> str:
    return "gh" + "p_" + "a8Kd92LmQx7RtV4bNc6ZpY1wEs3HfJ5uG0Ti"




class Lab:
    """A database, a worker and the HTTP app, all in a temporary folder."""

    def __init__(self, folder: Path, repos: dict[str, Path], tools, checks: list, metadata=None):
        from fastapi.testclient import TestClient

        from repodoctor import app, db, worker

        self.folder = folder
        self.db = db.Database(folder / "t.sqlite3")
        self.worker = worker.Worker(self.db, folder / "w", tools, LocalRemote(repos, metadata),
                                    [c(tools) if isinstance(c, type) else c for c in checks])
        self.client = TestClient(app.create_app(self.db, self.worker, None),
                                 base_url="http://127.0.0.1:8765", headers=HEADERS)

    def submit(self, url="octo/demo") -> dict:
        reply = self.client.post("/api/scans", json={"url": url})
        assert reply.status_code in (200, 202), reply.text
        return reply.json()

    def get(self, scan: int) -> dict:
        return self.client.get(f"/api/scans/{scan}").json()

    def wait(self, scan: int, *states: str, stage: str | None = None, seconds=60) -> dict:
        states = states or ("completed", "failed", "cancelled")
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            now = self.get(scan)
            if now["state"] in states and stage in (None, now["stage"]):
                return now
            if now["state"] in ("completed", "failed", "cancelled"):
                break
            time.sleep(0.02)
        raise AssertionError(f"never reached {states} {stage}: {now['state']} {now['stage']} {now['error']}")

    def wait_clean(self, scan: int, seconds=15) -> dict:
        end = time.monotonic() + seconds
        while not (now := self.get(scan))["source_deleted"] and time.monotonic() < end:
            time.sleep(0.05)
        return now


@pytest.fixture
def lab(tmp_path, repo, tools):
    """lab(checks) -> a running Lab for the `repo` fixture. Stopped at the end of the test."""
    labs = []

    def make(checks, *, tools=tools, metadata=None, repos=None) -> Lab:
        folder = tmp_path / f"lab{len(labs)}"
        folder.mkdir()
        made = Lab(folder, repos or {"octo/demo": repo.path}, tools, checks, metadata)
        made.client.__enter__()
        labs.append(made)
        return made

    yield make
    for made in labs:
        made.client.__exit__(None, None, None)
        made.db.close()
