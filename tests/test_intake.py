import os
import random
import shlex
import subprocess
import time
import tracemalloc

import pytest
import win32process
from conftest import EXEC, FILE, LINK, SUBMODULE, Repo

from repodoctor import intake, limits, process
from repodoctor.models import Commit, FileEntry, ScanError


@pytest.fixture
def unpack(tmp_path, repo, tools):
    if tools.git is None:
        pytest.skip("Git is missing.")
    git = intake.Git(tools.git, tmp_path / "g", "file")
    url = str(repo.path)
    root = tmp_path / "src"

    def run(ref=None):
        cancel = process.Cancel().within(60)
        commit = intake.resolve(git, url, ref, cancel)
        commit = intake.fetch(git, url, ref, commit, cancel)
        before = set(tmp_path.rglob("*"))
        inventory = intake.write_workspace(git, commit.sha, root, cancel)
        assert {p for p in tmp_path.rglob("*") if not p.is_relative_to(root)} == before
        return commit, inventory, root

    return run


LFS = b"version https://git-lfs.github.com/spec/v1\noid sha256:" + b"a" * 64 + b"\nsize 123\n"


def test_hostile_tree(repo, unpack):
    written = {
        "docs/.gitleaksignore": b"nested",
        "sub/.GITLEAKSIGNORE": b"also nested",
        "File": b"first",
        "Leaf": b"file before folder",
        "Parent/child": b"folder before file",
        "STRASSE": b"ss first",
        "plain.txt": b"\xef\xbb\xbffirst\r\nlast",
        "package-lock.json": b"{}" + b" " * (3 * limits.MB - 2),
    }
    generated = {
        "vendor/lib.py": b"import os\n",
        "dist/out.js": b"debugger;",
        "model.py": b"# @generated\r\npass",
        "app.min.js": b"f();",
        "packed.js": b"x();" * 1300,
    }
    skipped = {
        "symlink": {"link": (LINK, b"../escape"), "node_modules/link": (LINK, b"../File")},
        "submodule": {"module": (SUBMODULE, b"1" * 40)},
        "vendored": {"node_modules/a": b"a", "sub/NoDe_MoDuLeS/b": b"b"},
        "scanner_control_file": {".gitleaksignore": b"lower", ".GITLEAKSIGNORE": b"upper"},
        "unsafe_path": {".git/config": b"x", "src/.GiT/x": b"x", "../escape": b"x", "./dot": b"x"},
        "not_valid_on_windows": {
            **{f"a{c}b": b"x" for c in '<>:"|?*\\' + "".join(map(chr, range(1, 32)))},
            **{name + ext: b"x" for name in ("con", "PrN", "AUX", "nul", "COM1", "COM¹", "lpt9",
                                             "LPT²", "com³", "CONIN$", "conout$") for ext in ("", ".py")},
            "dot.": b"x", "space ": b"x", "bad./child": b"x", b"bad-\xff": b"x",
        },
        "case_collision": {"file": b"second", "leaf/child": b"x", "parent": b"x", "straße": b"x"},
        "path_too_long": {"d/" * 100 + "x" * 50: b"x"},
        "binary": {"nul-byte": b"x" * 8191 + b"\0", "big.png": b"\0" + b"x" * (2 * limits.MB)},
        "lfs_pointer": {"asset": LFS},
        "too_large": {"big.txt": b"x" * (2 * limits.MB + 1)},
    }
    files = written | generated
    expected = {p: FileEntry(p, len(data), True, "generated" if p in generated else None)
                for p, data in files.items()}
    for reason, group in skipped.items():
        for name, value in group.items():
            path = name.decode("utf-8", "backslashreplace") if isinstance(name, bytes) else name
            data = value[1] if isinstance(value, tuple) else value
            expected[path] = FileEntry(path, 0 if reason == "submodule" else len(data), False, reason)
        files.update(group)
    repo.commit(files)
    _, inventory, root = unpack()
    assert len(inventory.entries) == len(files)
    assert inventory.by_path == expected
    assert not any(p.is_symlink() for p in root.rglob("*"))
    assert {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()} == (
        written | generated
    )


def test_empty_component_in_raw_tree(repo, unpack):
    blob = repo.object("blob", b"x")
    repo.commit_tree(repo.tree([(FILE, b"a//b", blob)]))
    _, inventory, root = unpack()
    assert inventory.entries == [FileEntry("a//b", 1, False, "unsafe_path")]
    assert list(root.iterdir()) == []


def test_paths_git_cannot_represent(tmp_path):
    rules = intake.PathRules(tmp_path)
    for path in ("/absolute", "", "a/", "a//b", ".", "..", "a/../b", "a/./b"):
        assert rules.reason(FILE, path, True) == "unsafe_path"
    assert rules.reason(FILE, "a\0b", True) == "not_valid_on_windows"


def test_attributes_do_not_transform_or_hide_blobs(repo, unpack, tmp_path):
    # Give Git a working local LFS stand-in. A smudge would leave evidence even if it returned identical bytes.
    marker = tmp_path / "smudged"
    trap = f"echo ran > {shlex.quote(marker.as_posix())}"
    (tmp_path / "g" / "gitconfig").write_text(f'[filter "lfs"]\nsmudge = {trap} && cat\n', "utf-8")
    script = f"#!/bin/sh\n{trap}\n".encode()
    files = {
        ".gitattributes": b"hidden.py export-ignore\n*.dat filter=lfs\ntext.txt text=auto eol=crlf\n",
        "hidden.py": b"import os\n",
        "plain.dat": b"ordinary bytes\r\n",
        "text.txt": b"\xef\xbb\xbfone\ntwo\nthree",
    }
    repo.commit({**files, "pointer.dat": LFS, "run": (EXEC, script)})
    _, inventory, root = unpack()
    assert not marker.exists()
    files["run"] = script
    assert inventory.by_path == {
        **{p: FileEntry(p, len(data), True) for p, data in files.items()},
        "pointer.dat": FileEntry("pointer.dat", len(LFS), False, "lfs_pointer"),
    }
    assert {p.name: p.read_bytes() for p in root.iterdir()} == files


def test_file_limits_are_per_blob(repo, unpack, monkeypatch):
    monkeypatch.setattr(limits, "MAX_FILE", 3)
    monkeypatch.setattr(limits, "MAX_LOCKFILE", 5)
    repo.commit({"a": b"123", "b": b"1234", "c": b"123\0", "yarn.lock": b"12345", "uv.lock": b"123456"})
    _, inventory, root = unpack()
    assert inventory.entries == [
        FileEntry("a", 3, True),
        FileEntry("b", 4, False, "too_large"),
        FileEntry("c", 4, False, "binary"),
        FileEntry("uv.lock", 6, False, "too_large"),
        FileEntry("yarn.lock", 5, True),
    ]
    assert {p.name: p.read_bytes() for p in root.iterdir()} == {"a": b"123", "yarn.lock": b"12345"}


def test_tree_limit_counts_skipped_entries(repo, unpack, monkeypatch):
    monkeypatch.setattr(limits, "MAX_TREE_ENTRIES", 2)
    repo.commit({"a": b"", "b": b"\0", "c": (LINK, b"a")})
    with pytest.raises(ScanError) as error:
        unpack()
    assert error.value.code == "repository_too_large"
    assert "more than 2 files" in error.value.message


def test_total_written_limit(repo, unpack, monkeypatch):
    monkeypatch.setattr(limits, "MAX_WRITTEN", limits.MB)
    repo.commit({"a": b"a" * limits.MB, "b": b"a" * limits.MB})
    with pytest.raises(ScanError) as error:
        unpack()
    assert error.value.code == "repository_too_large"
    assert "content is 2 MB. RepoDoctor scans up to 1 MB." in error.value.message


def test_fetch_limit(repo, unpack, monkeypatch):
    monkeypatch.setattr(limits, "FETCH_MAX_DISK", limits.MB)
    repo.commit({"noise": os.urandom(2 * limits.MB)})
    with pytest.raises(ScanError) as error:
        unpack()
    assert error.value.code == "repository_too_large"
    assert error.value.message.startswith("The download ")
    assert "up to 1 MB." in error.value.message


def test_no_commits(unpack):
    with pytest.raises(ScanError) as error:
        unpack()
    assert error.value.code == "no_commits"


def test_missing_branch(repo, unpack):
    repo.commit({"main": b"x"})
    with pytest.raises(ScanError) as error:
        unpack("missing")
    assert error.value.code == "branch_not_found"


def test_branch_with_slashes(repo, unpack):
    repo.commit({"main": b"x"})
    branch = "topic/api/v2"
    sha = repo.commit({"feature": b"v2"}, branch)
    commit, inventory, root = unpack(branch)
    assert commit == Commit(branch, sha)
    assert inventory.entries == [FileEntry("feature", 2, True)]
    assert (root / "feature").read_bytes() == b"v2"


@pytest.mark.parametrize("pushes", [1, 2])
def test_force_push_between_resolve_and_fetch(repo, unpack, monkeypatch, pushes):
    heads = [repo.commit({"old": b"x"})]
    resolve = intake.resolve
    resolved = []

    def force_push(git, url, ref, cancel):
        commit = resolve(git, url, ref, cancel)
        resolved.append(commit.sha)
        if len(resolved) <= pushes:
            heads.append(repo.commit({"new": str(len(resolved))}))
            (repo.path / "objects" / commit.sha[:2] / commit.sha[2:]).unlink()
        return commit

    monkeypatch.setattr(intake, "resolve", force_push)
    if pushes == 1:
        commit, inventory, _ = unpack()
        assert commit == Commit("main", heads[1])
        assert inventory.entries == [FileEntry("new", 1, True)]
    else:
        with pytest.raises(ScanError) as error:
            unpack()
        assert error.value.code == "network_error"
    assert resolved == heads[:2]


def test_text_with_null_bytes_is_a_gap_and_not_a_binary_file(repo, unpack):
    repo.commit({"a.py": b"# \0\nimport os\n", "b.js": "let a = 1".encode("utf-16"), "c.png": b"\x89PNG\0", "d.py": b"ok = 1\n",
                 "requirements.txt": "flask==1.0".encode("utf-16")})
    _, inventory, _ = unpack()
    assert {e.path: e.reason for e in inventory.entries} == {
        "a.py": "not_plain_text", "b.js": "not_plain_text", "c.png": "binary", "d.py": None,
        "requirements.txt": "not_plain_text",
    }
    python = inventory.select(lambda p: p.endswith(".py"))
    assert (python.paths, [g.path for g in python.gaps]) == (["d.py"], ["a.py"])


@pytest.mark.parametrize("position", ["first", "last"])
def test_path_longer_than_the_limit(repo, unpack, position):
    long = "/".join(["d" * 200] * 21)
    repo.commit({long + "/x": "x", ("e" if position == "first" else "a"): "x"})
    with pytest.raises(ScanError) as error:
        unpack()
    assert error.value.code == "invalid_tree"


def test_deep_shared_folders_stay_small(repo, unpack):
    """400 folders that share one very deep tree: a few KB in Git, and every path is thousands of folders long."""
    node = repo.tree([(LINK, b"x", repo.object("blob", b"t"))])
    for _ in range(1900):
        node = repo.tree([("40000", b"d", node)])
    repo.commit_tree(repo.tree([("40000", b"%03d" % i, node) for i in range(400)]))
    tracemalloc.start()
    try:
        _, inventory, _ = unpack()
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert len(inventory.entries) == 400
    assert peak < 30 * limits.MB


@pytest.mark.parametrize(("ref", "message"), [(None, "The default branch"), ("gone", "This repository has no branch")])
def test_missing_default_branch_is_not_an_empty_repository(repo, unpack, ref, message):
    repo.commit({"a.py": "x"}, "other")
    with pytest.raises(ScanError) as error:
        unpack(ref)
    assert error.value.code == "branch_not_found" and error.value.message.startswith(message)


def test_download_stays_in_one_pack(repo, unpack, tmp_path):
    """Without the settings Git writes one file for each object of a small download."""
    repo.commit({f"d{i}/f": b"%d" % i for i in range(20)})
    unpack()
    made = [f.suffix for f in (tmp_path / "g" / "git" / "objects").rglob("*") if f.is_file()]
    assert sorted(made) == [".idx", ".pack", ".rev"]


@pytest.mark.parametrize(("kind", "most"), [("zeros", 5), ("differences", 14)])
def test_download_uses_little_memory(repo, tools, tmp_path, kind, most):
    """8 MB of zeros need 10 MB without the settings, and a chain of 20 differences of 2 MB needs 40 MB."""
    git = intake.Git(tools.git, tmp_path / "g", "file")
    if kind == "zeros":
        blobs = [bytes(8 * limits.MB)]
    else:
        blobs = [random.Random(0).randbytes(2 * limits.MB)]
        for i in range(1, 20):  # each one is closest to the one before
            change = b"".join(random.Random(i * 100 + k).randbytes(64) + blobs[-1][k * 1000 + 64:(k + 1) * 1000]
                              for k in range(i * 40, i * 40 + 40))
            blobs.append((blobs[-1][:i * 40_000] + change + blobs[-1][(i + 1) * 40_000:])[:-100])
    pack = tmp_path / "in.pack"
    with open(pack, "wb") as f:
        subprocess.run([tools.git, "--git-dir", repo.path, "pack-objects", "--stdout", "-q", "--window=2"], stdout=f,
                       input="\n".join(repo.object("blob", b) for b in blobs).encode(), check=True)
    with open(pack, "rb") as f:
        proc = subprocess.Popen([*git.base, "--git-dir", Repo(tmp_path / "new.git").path, "index-pack", "--stdin"], stdin=f,
                                stdout=subprocess.DEVNULL, env=git.env)
        assert proc.wait(60) == 0
    assert win32process.GetProcessMemoryInfo(int(proc._handle))["PeakPagefileUsage"] < most * limits.MB


def test_thousands_of_equal_names_stay_fast(repo, unpack):
    blob = repo.object("blob", b"x")
    repo.commit_tree(repo.tree([(FILE, b"a", blob)] * 20_000))
    started = time.monotonic()
    _, inventory, _ = unpack()
    assert time.monotonic() - started < 15
    assert len(inventory.entries) == 20_000 and max(len(e.path) for e in inventory.entries) < 10
