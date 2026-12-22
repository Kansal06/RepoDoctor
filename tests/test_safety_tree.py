import hashlib
import subprocess

import pytest
from conftest import FILE, LINK, SUBMODULE

from repodoctor import limits
from repodoctor.safety import LIMIT, SUSPICIOUS, THREAT, Log, tree
from repodoctor.safety.objects import ObjectError, Objects, TreeTooLarge

DIR = "40000"


@pytest.fixture
def objects(repo, tools):
    if tools.git is None:
        pytest.skip("Git is missing.")
    made = Objects([str(tools.git), "--git-dir", str(repo.path)], cwd=str(repo.path))
    yield made
    made.close()


@pytest.fixture
def look(repo, objects):
    """look(files or a tree id) -> (log, listed files, paths that may be read)"""

    def go(files):
        root = files if isinstance(files, str) else objects.root(repo.commit(files))
        log = Log()
        listed = tree.walk(objects, root, log)
        return log, listed, [f.path for f, _ in tree.inspect(listed, objects, log)]

    return go


def hits(log):
    return [(h.control, h.kind, h.rule, h.path, h.strong) for h in log.hits]


def nest(repo, node, names):
    for name in names:
        node = repo.tree([(DIR, name, node)])
    return node


def test_objects(repo, objects):
    blob, link = repo.object("blob", b"hi\n"), repo.object("blob", b"\0" * 5000)
    folder = repo.tree([(FILE, b"x", blob)])
    root = repo.tree([("100664", b"old", blob), (LINK, b"\xff", link), (DIR, b"d", folder), (SUBMODULE, b"m", "1" * 40)])
    assert objects.root(repo.commit_tree(root)) == root
    assert objects.tree(root) == [
        ("040000", b"d", folder), ("160000", b"m", "1" * 40), (FILE, b"old", blob), (LINK, b"\xff", link)]
    assert objects.tree(repo.tree([])) == []
    sizes = objects.sizes([blob, link, folder, blob])
    assert {oid: row[:2] for oid, row in sizes.items()} == {
        blob: ("blob", 3), link: ("blob", 5000), folder: ("tree", 29)}
    assert 0 < sizes[link][2] < 100
    assert (objects.blob(blob, 3), objects.blob(link, 5000)) == (b"hi\n", b"\0" * 5000)


def test_many_questions_do_not_block(repo, objects):
    oids = [repo.object("blob", b"%d" % i) for i in range(500)]
    assert len(objects.sizes(oids * 20)) == 500


@pytest.mark.parametrize("data", [
    b"100644 a\0short", b"100644 \0" + b"x" * 20, b"999999 a\0" + b"x" * 20, b"100644 a" + b"x" * 40,
])
def test_damaged_trees(repo, objects, data):
    raw = b"tree %d\0" % len(data) + data
    assert repo.object("tree", data) == hashlib.sha1(raw).hexdigest()
    with pytest.raises(ObjectError):
        objects.tree(hashlib.sha1(raw).hexdigest())


def test_missing_and_wrong_objects(repo, objects, look, monkeypatch):
    blob = repo.object("blob", b"abc")
    folder = repo.tree([(FILE, b"a", blob)])
    for ask in (lambda: objects.tree("1" * 40), lambda: objects.tree(blob), lambda: objects.sizes(["1" * 40]),
                lambda: objects.blob("1" * 40, 1)):
        with pytest.raises(ObjectError):
            ask()
    with pytest.raises(ObjectError):  # the programs were stopped, because question and answer no longer match
        objects.sizes([blob])
    fresh = Objects(objects._procs[0].args[:-2], cwd=str(repo.path))
    try:
        assert fresh.blob(blob, 3) == b"abc"
        monkeypatch.setattr("repodoctor.safety.objects.MAX_TREE_BYTES", 10)
        with pytest.raises(TreeTooLarge):
            fresh.tree(folder)
    finally:
        fresh.close()


def test_a_folder_that_is_listed_as_a_file(repo, look):
    with pytest.raises(ObjectError):
        look(repo.tree([(FILE, b"a", repo.tree([]))]))


def test_size_on_disk_includes_the_file_a_difference_is_based_on(repo, tools):
    noise = b"".join(hashlib.sha256(b"%d" % i).digest() for i in range(3000))
    oids = [repo.object("blob", noise + b"x" * i) for i in range(4)]
    git = [str(tools.git), "--git-dir", str(repo.path)]
    subprocess.run([*git, "pack-objects", "-q", str(repo.path / "objects" / "pack" / "pack")],
                   input="\n".join(oids).encode(), check=True, capture_output=True)
    subprocess.run([*git, "prune-packed", "-q"], check=True)
    made = Objects(git, cwd=str(repo.path))
    try:
        assert min(disk for _, _, disk in made.sizes(oids).values()) > 90_000
        assert min(row[3] for row in made._describe(oids)) < 1000
    finally:
        made.close()


def test_ordinary_repository(look):
    log, listed, readable = look({
        "README.md": b"hi", "src/app/main.py": b"x = 1\n", "src/app/copy.py": b"x = 1\n",
        "module": (SUBMODULE, b"1" * 40), b"bad-\xff": b"x", b"bad-\\xff": b"y",
        "latest": (LINK, b"src/app"), "src/up": (LINK, b"../README.md"), "src/gone": (LINK, b"../build/out.js"),
        "src/self": (LINK, b"."), "src/app/top": (LINK, b"../.."), "via": (LINK, b"latest/../up"),
        "win": (LINK, b"src\\app\\main.py"),
    })
    assert log.hits == [] and log.gaps == {}
    assert sorted(f.path for f in listed if f.mode == SUBMODULE) == ["module"]
    assert sorted(readable) == ["README.md", "bad-\\xff", "bad-\\xff?", "src/app/copy.py", "src/app/main.py"]
    assert log.checked == {"folders": 3, "file_count": 1, "symlinks": 7, "file_size": 5, "sparse": 5, "git_objects": 11}


def test_a_repeated_folder_tree_that_a_checkout_survives_is_only_a_limit(repo, look):
    node = repo.tree([(FILE, b"%d" % i, repo.object("blob", b"")) for i in range(16)])
    for _ in range(3):
        node = repo.tree([(DIR, b"%d" % i, node) for i in range(16)])
    log, listed, _ = look(node)
    assert hits(log) == [("file_count", LIMIT, "file-count", None, False)] and listed == []


def test_git_bomb_is_counted_and_never_expanded(repo, look):
    node = repo.tree([(FILE, b"%d" % i, repo.object("blob", b"x")) for i in range(10)])
    for _ in range(9):
        node = repo.tree([(DIR, b"%d" % i, node) for i in range(10)])
    log, listed, _ = look(node)
    assert hits(log) == [("folders", THREAT, "git-bomb", None, False)]
    assert log.hits[0].details == {"entries": 100, "files": 10**10, "folders": (10**10 - 10) // 9}
    assert "expands to 10,000,000,000 files" in log.hits[0].message
    assert listed == [] and set(log.gaps) == {"symlinks", "file_size", "git_objects", "sparse"}


def test_bomb_of_empty_folders_with_an_endless_number(repo, look):
    node = repo.tree([])
    for _ in range(60):
        node = repo.tree([(DIR, b"%d" % i, node) for i in range(10)])
    log, listed, _ = look(node)
    assert hits(log) == [("folders", THREAT, "git-bomb", None, False)]
    assert "0 files and more than 1,000,000,000,000,000 folders" in log.hits[0].message


def test_folders_without_files_are_not_listed(repo, objects, look, monkeypatch):
    empty = repo.tree([(DIR, b"%d" % i, repo.tree([])) for i in range(9)])
    asked, read = [], objects.tree
    monkeypatch.setattr(objects, "tree", lambda oid: asked.append(oid) or read(oid))
    log, listed, _ = look(repo.tree([(DIR, b"e", empty), (FILE, b"f", repo.object("blob", b"x"))]))
    assert log.hits == [] and [f.path for f in listed] == ["f"] and asked.count(empty) == 1


def test_wide_honest_repository_is_only_a_limit(repo, look, monkeypatch):
    monkeypatch.setattr(limits, "MAX_TREE_ENTRIES", 50)
    package = {f"f{i}": b"same" for i in range(17)}
    log, listed, _ = look({f"packages/p{p}/{name}": data for p in range(3) for name, data in package.items()})
    assert hits(log) == [("file_count", LIMIT, "file-count", None, False)]
    assert log.hits[0].details == {"files": 51} and "has 51 files" in log.hits[0].message
    assert listed == []
    monkeypatch.setattr(limits, "MAX_TREE_ENTRIES", 51)
    log, listed, _ = look({f"packages/p{p}/{name}": data for p in range(3) for name, data in package.items()})
    assert log.hits == [] and len(listed) == 51


@pytest.mark.parametrize("name", ["MAX_TREES", "MAX_TREE_DATA"])
def test_too_much_folder_data_is_a_limit(look, monkeypatch, name):
    monkeypatch.setattr(tree, name, 1)
    log, listed, _ = look({"a/b": b"x"})
    assert hits(log) == [("file_count", LIMIT, "file-count", None, False)]
    assert listed == [] and "folders" in log.gaps and not log.checked["folders"]


def test_deep_shared_folders(repo, look):
    node = nest(repo, repo.tree([(FILE, b"x", repo.object("blob", b"t"))]), [b"d"] * 1900)
    log, listed, _ = look(repo.tree([(DIR, b"%03d" % i, node) for i in range(400)] + [(FILE, b"top", repo.object("blob", b"t"))]))
    assert hits(log) == [("folders", LIMIT, "folder-depth", None, False),
                         ("folders", SUSPICIOUS, "repeating-folders", None, False)]
    assert log.hits[0].details == {"depth": 1901} and log.hits[1].details == {"repeats": 1900}
    assert [f.path for f in listed] == ["top"]


@pytest.mark.parametrize(("names", "repeats"), [
    ([b"a", b"b"] * 35, 35), ([b"%d" % i for i in range(70)], None), ([b"a"] * 9 + [b"%d" % i for i in range(60)], None),
])
def test_repeating_folders(repo, look, names, repeats):
    log, _, _ = look(nest(repo, repo.tree([(FILE, b"x", repo.object("blob", b"t"))]), names))
    assert [h.rule for h in log.hits] == ["folder-depth"] + ["repeating-folders"] * bool(repeats)
    if repeats:
        assert log.hits[1].details == {"repeats": repeats}


def test_depth_at_the_limit(repo, look, monkeypatch):
    monkeypatch.setattr(limits, "SAFETY_MAX_FOLDER_DEPTH", 3)
    log, _, readable = look({"a/b/c/x": b"1"})
    assert log.hits == [] and readable == ["a/b/c/x"]
    log, _, readable = look({"a/b/c/x": b"1", "a/b/c/d/y": b"2"})
    assert [h.rule for h in log.hits] == ["folder-depth"] and readable == ["a/b/c/x"]


def test_long_path_is_a_gap(repo, look):
    log, _, readable = look({"d" * 5000: b"x", "ok": b"y"})
    assert readable == ["ok"] and hits(log) == [("folders", LIMIT, "path-too-long", None, False)]
    assert log.hits[0].details == {"count": 1}


def test_equal_names_are_kept_and_stay_short(repo, look):
    blob = repo.object("blob", b"x")
    _, listed, _ = look(repo.tree([(FILE, b"a", blob)] * 4))
    assert [f.path for f in listed] == ["a", "a?", "a?2", "a?3"]


@pytest.mark.parametrize(("path", "target", "strong"), [
    ("a", "../other/file", False), ("d/a", "../../x", False), ("d/a", "../..//x", False), ("a", "/usr/bin/env", False),
    ("a", "/etc/passwd", True), ("a", "/usr/../etc/passwd", True), ("a", "../../../../etc/passwd", True),
    ("a", "../../.ssh/id_rsa", True), ("a", "/home/me/.ssh", True), ("a", "/proc/self/environ", True),
    ("a", "C:\\Windows", True), ("a", "c:/x", True), ("a", "\\\\server\\share", True), ("d/a", "..\\..\\x", False),
    ("a", "/etcetera", False),
])
def test_links_that_leave(look, path, target, strong):
    log, _, readable = look({path: (LINK, target.encode()), "z": b"x"})
    assert hits(log) == [("symlinks", SUSPICIOUS, "link-outside", path, strong)]
    assert readable == ["z"] and log.checked["symlinks"] == 1
    assert target not in log.hits[0].message


@pytest.mark.parametrize(("target", "strong"), [(b"..\0/file", False), (b"/etc\0x", True), (b"C:Users", True)])
def test_link_targets_as_the_system_reads_them(look, target, strong):
    log, _, _ = look({"a": (LINK, target)})
    assert hits(log) == [("symlinks", SUSPICIOUS, "link-outside", "a", strong)]


def test_folder_link_in_another_case(look):
    log, _, _ = look({"a/b/Up": (LINK, b"../.."), "a/b/x": (LINK, b"up/../y"), "d/One": (LINK, b"two"),
                      "D/Two": (LINK, b"one")})
    assert sorted(hits(log)) == [("symlinks", SUSPICIOUS, "circular-link", "D/Two", False),
                                 ("symlinks", SUSPICIOUS, "circular-link", "d/One", False),
                                 ("symlinks", SUSPICIOUS, "link-outside", "a/b/x", False)]


def test_names_that_differ_only_in_case_are_no_circle(look):
    log, _, _ = look({"license": (LINK, b"LICENSE"), "LICENSE": b"text", "Docs": (LINK, b"docs"), "docs/a": b"x"})
    assert log.hits == [] and log.checked["symlinks"] == 2


def test_only_the_link_that_leaves_is_reported(look):
    log, _, _ = look({"a": (LINK, b"b"), "b": (LINK, b"c/x"), "c": (LINK, b"/srv"), "d": (LINK, b"a"),
                      "e/f": (LINK, b"g/../../.."), "e/g": (LINK, b"h/i"), "0": (LINK, b"d"), "z": (LINK, b"a")})
    assert [(h.rule, h.path) for h in log.hits] == [("link-outside", "c")]


def test_link_that_leaves_through_a_folder_link(look):
    log, _, _ = look({"e/f/g": (LINK, b"top/../x"), "e/f/top": (LINK, b"../..")})
    assert [(h.rule, h.path) for h in log.hits] == [("link-outside", "e/f/g")]


def test_circular_links(look):
    log, _, _ = look({
        "self": (LINK, b"self"), "a": (LINK, b"b"), "b": (LINK, b"./a"), "to": (LINK, b"a"),
        "d/x": (LINK, b"../e/y/z"), "e/y": (LINK, b"../d/x/z"), "fine": (LINK, b"d"),
    })
    assert sorted(hits(log)) == [("symlinks", SUSPICIOUS, "circular-link", p, False)
                                 for p in ("a", "b", "d/x", "e/y", "self", "to")]


def test_long_and_doubling_link_chains_are_followed_once(repo, look, monkeypatch):
    chain = {f"l{i}": (LINK, b"l%d" % (i + 1)) for i in range(300)}
    doubling = {f"m{i}": (LINK, b"/".join([b"m%d" % (i + 1)] * 50)) for i in range(40)}
    log, _, _ = look(chain | doubling | {"m40": (LINK, b".")})
    assert log.hits == [] and log.gaps == {} and log.checked["symlinks"] == 341
    monkeypatch.setattr(tree, "MAX_LINK_STEPS", 100)
    log, _, _ = look(chain)
    assert log.hits == [] and log.gaps["symlinks"]["count"] == 1 and log.checked["symlinks"] == 0


def test_strange_links(repo, look):
    oid = repo.object("blob", b"..")
    log, _, _ = look(repo.tree([(LINK, name, oid) for name in (b"..", b".", b"a/", b"/b")]))
    assert log.gaps["symlinks"]["count"] == 1
    log, _, _ = look({"long": (LINK, b"x" * 5000)})
    assert log.hits == [] and log.checked["symlinks"] == 0 and log.gaps["symlinks"]["count"] == 1


def test_one_file_gives_one_size_hit(look, monkeypatch):
    monkeypatch.setattr(limits, "SAFETY_MAX_FILE", 1000)
    monkeypatch.setattr(tree, "LARGE_OBJECT", 2000)
    log, _, readable = look({"a": b"x" * 1000, "b": b"x" * 1001, "copy": b"x" * 1001, "c": b"x" * 2001})
    assert hits(log) == [("git_objects", LIMIT, "large-object", "c", False),
                         ("file_size", LIMIT, "oversized-file", "b", False)]
    assert log.hits[1].details == {"size": 1001, "copies": 2} and readable == ["a"]


def test_mostly_empty_file(repo, look, monkeypatch):
    monkeypatch.setattr(tree, "EMPTY_FILE", limits.MB)
    monkeypatch.setattr(tree, "EMPTY_RATIO", 200)  # the test repository compresses quickly, not tightly
    noise = b"".join(hashlib.sha256(b"%d" % i).digest() for i in range(1000))
    log, _, readable = look({"disk.img": b"\0" * (2 * limits.MB), "small": b"\0" * limits.MB,
                             "data.bin": b"\0" * (2 * limits.MB) + noise})
    assert hits(log) == [("sparse", SUSPICIOUS, "mostly-empty-file", "disk.img", False)]
    assert len(readable) == 3 and log.checked["sparse"] == 3


def test_many_hits_of_one_rule_are_capped(look, monkeypatch):
    monkeypatch.setattr(tree, "MAX_SAME", 3)
    log, _, _ = look({f"a{i}": (LINK, b"/x%d" % i) for i in range(5)} | {"z": (LINK, b"/etc")})
    assert [h.path for h in log.hits] == ["z", "a0", "a1"] and log.dropped == 3
