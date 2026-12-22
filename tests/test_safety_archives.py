"""Archives: harmless ones built in memory, with small limits. Nothing here unpacks to more than a few MB."""

import bz2
import gzip
import io
import lzma
import os
import struct
import tarfile
import time
import zipfile
import zlib

import pytest

from repodoctor import limits
from repodoctor.safety import LIMIT, SUSPICIOUS, THREAT, Blob, Budget, Log, archives

MB = 1024 * 1024
ALL = {"decompression": 1, "nested_archive": 1, "archive_paths": 1}
BOMB = ("decompression", THREAT, "decompression-bomb")
MAYBE = ("decompression", SUSPICIOUS, "bomb-like-archive")
UNPACKED = ("decompression", LIMIT, "unpacked-size")
ESCAPE = ("archive_paths", SUSPICIOUS, "archive-path-escape")


@pytest.fixture(autouse=True)
def small(monkeypatch):
    monkeypatch.setattr(limits, "SAFETY_MAX_UNPACKED", MB)


class Scan:
    def __init__(self, *files: tuple[str, bytes]):
        self.log, self.budget, self.seen = Log(), Budget(limits.SAFETY_MAX_UNPACKED), []
        for path, data in files:
            self.look(Blob(path, data))

    def look(self, blob: Blob) -> None:
        if blob.depth:
            self.seen.append(blob)
        archives.inspect(blob, self.log, self.budget, self.look)

    @property
    def rules(self):
        return [(h.control, h.kind, h.rule) for h in self.log.hits]

    @property
    def members(self):
        return [b.member for b in self.seen]

    def clean(self, archives: int = 1, sparse: int = 0):
        assert self.rules == [] and self.log.gaps == {}
        assert self.log.checked == {**{k: archives for k in ALL}, **({"sparse": sparse} if sparse else {})}


def scan(data: bytes, path: str = "a.bin") -> Scan:
    return Scan((path, data))


def zipped(files: dict, method: int = zipfile.ZIP_DEFLATED) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", method) as z:
        for name, data in files.items():
            info = name if isinstance(name, zipfile.ZipInfo) else zipfile.ZipInfo("x")
            if info is not name:
                info.filename = name  # the constructor would change backslashes
                info.compress_type = method
            z.writestr(info, data)
    return out.getvalue()


def member(name: str, data: bytes = b"", kind: bytes = tarfile.REGTYPE, link: str = "", **more):
    info = tarfile.TarInfo(name)
    info.size, info.type, info.linkname = len(data), kind, link
    for key, value in more.items():
        setattr(info, key, value)
    return info, data


def tarred(*members, mode: str = "w", format: int = tarfile.PAX_FORMAT) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode=mode, format=format) as t:
        for info, data in members:
            t.addfile(info, io.BytesIO(data))
    return out.getvalue()


def patched(data: bytes, signature: bytes, offset: int, value: bytes) -> bytes:
    """Change a field in every ZIP record with this signature."""
    out, at = bytearray(data), -1
    while (at := data.find(signature, at + 1)) >= 0:
        out[at + offset:at + offset + len(value)] = value
    return bytes(out)


def link(name: str) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name)
    info.create_system, info.external_attr = 3, 0o120777 << 16
    return info


# Ordinary archives


@pytest.mark.parametrize("files", [
    {"pkg/__init__.py": "x = 1\n", "pkg-1.0.dist-info/METADATA": "Name: pkg\n", "pkg-1.0.dist-info/RECORD": ""},
    {"META-INF/": "", "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n", "a/B.class": b"\xca\xfe\xba\xbe"},
    {"[Content_Types].xml": "<Types/>", "word/document.xml": "<w:document/>", "word/media/image1.png": b"\x89PNG"},
])
@pytest.mark.parametrize("method", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA])
def test_wheel_jar_and_docx(files, method):
    s = scan(zipped(files, method))
    s.clean()
    want = {n: d.encode() if isinstance(d, str) else d for n, d in files.items() if not n.endswith("/")}
    assert {b.member: b.data for b in s.seen} == want
    assert {(b.path, b.depth) for b in s.seen} == {("a.bin", 1)}


@pytest.mark.parametrize("mode", ["w", "w:gz", "w:bz2", "w:xz"])
@pytest.mark.parametrize("format", [tarfile.USTAR_FORMAT, tarfile.GNU_FORMAT, tarfile.PAX_FORMAT])
def test_tar_in_all_forms(mode, format):
    long = "d/" * 40 + "long name.txt"
    data = tarred(member("pkg", kind=tarfile.DIRTYPE), member("pkg/a.txt", b"a" * 512), member(long, b"b" * 700),
                  member("pkg/l", kind=tarfile.SYMTYPE, link="../pkg/a.txt"), member("pkg/empty"), mode=mode,
                  format=format)
    s = scan(data)
    s.clean(sparse=1)
    assert [(b.member, len(b.data)) for b in s.seen] == [("pkg/a.txt", 512), (long, 700), ("pkg/empty", 0)]


def test_tar_without_magic():
    data = bytearray(tarred(member("old.txt", b"hello"), format=tarfile.USTAR_FORMAT))
    data[257:265] = bytes(8)
    data[148:156] = b" " * 8
    data[148:156] = b"%06o\0 " % sum(data[:512])
    s = scan(bytes(data))
    s.clean(sparse=1)
    assert s.members == ["old.txt"]


@pytest.mark.parametrize("data, name", [
    (gzip.compress(b"one ") + gzip.compress(b"two"), "notes.txt.gz"),
    (gzip.compress(b"one two") + bytes(512), "notes.txt.GZ"),
    (bz2.compress(b"one ") + bz2.compress(b"two"), "notes.txt.bz2"),
    (lzma.compress(b"one ") + lzma.compress(b"two"), "notes.txt.xz"),
    (lzma.compress(b"one two", lzma.FORMAT_ALONE), "notes.txt.lzma"),
])
def test_single_streams_and_concatenated_ones(data, name):
    s = scan(data, "dir/" + name)
    s.clean()
    assert [(b.member, b.data) for b in s.seen] == [("notes.txt", b"one two")]


@pytest.mark.parametrize("data", [zipped({}), gzip.compress(b""), bz2.compress(b""), lzma.compress(b""),
                                  tarred(mode="w:gz")])
def test_empty_archives(data):
    scan(data).clean()


def test_data_before_a_zip():
    s = scan(b"MZ" + bytes(5000) + zipped({"a.txt": "a"}), "setup.exe")
    s.clean()
    assert s.members == ["a.txt"]


def test_member_names_are_joined():
    inner = zipped({"data.json.gz": gzip.compress(b"{}")})
    s = scan(tarred(member("libs/inner.jar", inner), mode="w:gz"), "vendor/all.tgz")
    s.clean(archives=3, sparse=1)
    chain = "libs/inner.jar > data.json.gz"
    assert [(b.path, b.member, b.depth) for b in s.seen] == [
        ("vendor/all.tgz", "libs/inner.jar", 1), ("vendor/all.tgz", chain, 2),
        ("vendor/all.tgz", chain + " > data.json", 3)]


@pytest.mark.parametrize("data", [
    b"", b"PK", b"plain text\n" * 1000, b"BZh91 is a word", bytes(2048), b"\x7fELF" + b"PK\5\6" * 30 + bytes(100),
    b"x" * 5000 + b"PK\5\6" + bytes(18), b" " * 600, b"]\0\0 text",
])
def test_other_files_are_not_archives(data):
    s = scan(data)
    assert (s.rules, s.log.gaps, s.log.checked) == ([], {}, {})


def test_text_costs_almost_nothing():
    text = Blob("a.txt", b"some words in a line\n" * 500_000)
    start = time.perf_counter()
    for _ in range(100):
        archives.inspect(text, Log(), Budget(1), lambda blob: None)
    assert time.perf_counter() - start < 0.5


# Decompression


ZEROS = bytes(2 * MB)


@pytest.mark.parametrize("data", [
    zipped({"a": ZEROS}), zipped({"a": ZEROS}, zipfile.ZIP_BZIP2), zipped({"a": ZEROS}, zipfile.ZIP_LZMA),
    gzip.compress(ZEROS), bz2.compress(ZEROS), lzma.compress(ZEROS), tarred(member("a", ZEROS), mode="w:gz"),
    zipped({f"{n}": bytes(MB // 4) for n in range(6)}),
    zipped({f"{n}.zip": zipped({"a": bytes(MB // 4)}) for n in range(6)}),
    # after the end of the tar, where tarfile does not look
    gzip.compress(tarred(member("a", b"a")) + ZEROS),
    # the declared size says 5 bytes
    patched(patched(zipped({"a": ZEROS}), b"PK\1\2", 24, struct.pack("<I", 5)), b"PK\3\4", 22, struct.pack("<I", 5)),
])
def test_bomb(data):
    s = scan(data)
    assert s.rules == [BOMB]
    assert {g["reason"] for g in s.log.gaps.values()} == {archives._TOO_LARGE}
    assert {"nested_archive", "archive_paths"} <= set(s.log.gaps) and "decompression" not in s.log.gaps
    hit = s.log.hits[0]
    assert hit.path == "a.bin" and hit.details["ratio"] >= 100 and MB < hit.details["unpacked"] <= MB + 65536


def test_padding_does_not_hide_a_bomb():
    s = scan(zipped({"pad": os.urandom(MB // 2), "a": ZEROS}))
    assert s.rules == [MAYBE, UNPACKED] and "decompression" not in s.log.checked


def test_highly_compressible_but_small():
    scan(gzip.compress(bytes(MB - 1))).clean()
    scan(zipped({"a": bytes(MB - 1)})).clean()


def test_big_but_honest():
    scan(zipped({"a": os.urandom(MB - 1)})).clean()
    s = scan(zipped({"a": os.urandom(MB + 1)}))
    assert s.rules == [UNPACKED]
    assert "purpose" in s.log.hits[0].message


def test_a_small_archive_is_not_blamed_for_an_earlier_one():
    honest, small = zipped({"a": os.urandom(MB - 1000)}), gzip.compress(bytes(MB // 2))
    s = Scan(("honest.zip", honest), ("small.gz", small), ("later.zip", zipped({"b": "b"})))
    assert s.rules == [UNPACKED]
    assert s.log.hits[0].path == "small.gz"
    assert s.log.checked["decompression"] == 2
    assert s.log.gaps["decompression"] == {"reason": "Earlier archives already used up the unpacking limit.",
                                           "count": 1}


def test_an_earlier_archive_does_not_hide_a_bomb():
    s = Scan(("honest.zip", zipped({"a": os.urandom(MB - 1000)})), ("bomb.gz", gzip.compress(ZEROS)))
    assert s.rules == [BOMB]
    assert s.log.hits[0].path == "bomb.gz"


def shared_entries() -> bytes:
    data = zipped({"a": "a" * 50, "b": "b" * 50})
    second = data.rfind(b"PK\1\2")
    return data[:second + 42] + bytes(4) + data[second + 46:]  # the second entry points at the first


def test_overlapping_entries():
    s = scan(shared_entries())
    assert s.rules == [("decompression", SUSPICIOUS, "overlapping-entries")]
    assert s.log.hits[0].details == {"shared": 1}


def test_large_member_is_measured_but_not_read(monkeypatch):
    monkeypatch.setattr(limits, "SAFETY_MAX_MEMBER", 1000)
    s = scan(zipped({"big": os.urandom(1001), "fits": os.urandom(1000)}))
    assert s.rules == [] and s.members == ["fits"]
    assert set(s.log.gaps) == {"malware", "signature"}
    assert s.budget.left == MB - 2001


@pytest.mark.parametrize("build", [lambda n: zipped({f"{i}": "" for i in range(n)}),
                                   lambda n: tarred(*[member(f"{i}") for i in range(n)])])
def test_entry_limit(monkeypatch, build):
    monkeypatch.setattr(limits, "SAFETY_MAX_ARCHIVE_ENTRIES", 10)
    assert Scan(("a", build(5)), ("b", build(5))).rules == []
    s = Scan(("a", build(5)), ("b", build(6)))
    assert s.rules == [("decompression", LIMIT, "archive-entries")]
    assert s.log.hits[0].path == "b" and "nested_archive" in s.log.gaps


def test_entries_are_counted_before_zipfile_reads_them(monkeypatch):
    monkeypatch.setattr(limits, "SAFETY_MAX_ARCHIVE_ENTRIES", 10)
    data = zipped({f"{i}": "" for i in range(11)})
    data = patched(data, b"PK\5\6", 8, struct.pack("<HH", 1, 1))  # the declared number lies
    monkeypatch.setattr(archives.zipfile, "ZipFile", lambda *a: pytest.fail("built the list"))
    assert scan(data).rules == [("decompression", LIMIT, "archive-entries")]


# Nesting


def nested(levels: int) -> bytes:
    data = b"end"
    for _ in range(levels):
        data = zipped({"n.zip": data})
    return data


def test_nesting_depth(monkeypatch):
    monkeypatch.setattr(limits, "SAFETY_MAX_ARCHIVE_DEPTH", 2)
    scan(nested(3)).clean(archives=3)
    s = scan(nested(5))
    assert s.rules == [("nested_archive", LIMIT, "nesting-depth")]
    assert s.log.hits[0].details == {"depth": 3, "member": "n.zip > n.zip > n.zip"}
    assert len(s.seen) == 3 and s.log.checked["nested_archive"] == 3


def test_archive_that_contains_itself():
    # A real one needs a hand-made quine, so the inspector is told that the inner archive is around itself.
    inner = zipped({"a": "a"})
    log = Log()

    def visit(blob):
        archives.inspect(Blob(blob.path, inner, "self.zip", 1), log, budget, visit)

    budget = Budget(MB)
    archives.inspect(Blob("a.zip", inner), log, budget, visit)
    assert [(h.control, h.kind, h.rule) for h in log.hits] == [("nested_archive", THREAT, "self-containing-archive")]
    assert log.hits[0].details == {"member": "self.zip"}


def test_the_same_archive_twice_side_by_side():
    inner = zipped({"a": "a"})
    scan(zipped({"1.zip": inner, "2.zip": inner})).clean(archives=3)


# Paths


@pytest.mark.parametrize("name", ["../a", "a/../../b", "/etc/a", "C:/a", "C:a", "..\\a", "\\\\host\\share\\a", "\\a"])
def test_path_escape(name):
    for data in (zipped({"ok.txt": "", name: "x"}), tarred(member("ok.txt"), member(name, b"x"))):
        s = scan(data)
        assert s.rules == [ESCAPE]
        assert s.log.hits[0].strong and s.log.hits[0].details == {"count": 1, "names": [name]}
        assert s.log.gaps == {}


def test_one_hit_per_archive_with_three_names():
    s = scan(zipped({f"../{n}\n": "" for n in range(5)}))
    assert s.rules == [ESCAPE]
    assert s.log.hits[0].details == {"count": 5, "names": ["../0?", "../1?", "../2?"]}


@pytest.mark.parametrize("members", [
    [member("d/l", kind=tarfile.SYMTYPE, link="../../x")],
    [member("l", kind=tarfile.SYMTYPE, link="/etc")],
    [member("d/l", kind=tarfile.LNKTYPE, link="../x")],
    [member("d", kind=tarfile.SYMTYPE, link="e"), member("x/../d/f", b"f")],
])
def test_tar_links_that_escape(members):
    assert scan(tarred(*members)).rules == [ESCAPE]


def test_zip_link_that_escapes():
    assert scan(zipped({link("d/l"): "../../x"})).rules == [ESCAPE]


def test_links_and_dots_that_stay_inside():
    scan(zipped({link("A.framework/A"): "Versions/Current/A", "a/../b": "", "./c": "", "d..e/...": ""})).clean()
    scan(tarred(member("./", kind=tarfile.DIRTYPE), member("lib/a.so", kind=tarfile.SYMTYPE, link="../b/a.so"),
                member("lib/a.so.1", b"a"), member("lib/c", kind=tarfile.LNKTYPE, link="lib/a.so.1"))).clean(sparse=1)


# Sparse members


def gnu_sparse(real: int, stored: bytes) -> bytes:
    info, _ = member("disk.img", stored, tarfile.GNUTYPE_SPARSE)
    head = bytearray(info.tobuf(tarfile.GNU_FORMAT))
    head[386:410] = b"%011o\0%011o\0" % (real - len(stored), len(stored))
    head[483:495] = b"%011o\0" % real
    head[148:156] = b" " * 8
    head[148:156] = b"%06o\0 " % sum(head)
    return bytes(head) + stored.ljust(-(-len(stored) // 512) * 512, b"\0") + tarred(member("after", b"x"))


def pax_sparse(real: int, stored: bytes) -> bytes:
    sparse_map = f"1\n{real - len(stored)}\n{len(stored)}\n".encode().ljust(512, b"\0")
    headers = {"GNU.sparse.major": "1", "GNU.sparse.minor": "0", "GNU.sparse.name": "disk.img",
               "GNU.sparse.realsize": str(real)}
    return tarred(member("GNUSparseFile.0/disk.img", sparse_map + stored, pax_headers=headers), member("after", b"x"))


@pytest.mark.parametrize("build", [gnu_sparse, pax_sparse])
def test_sparse_members(build):
    s = scan(build(5 * 1024 * MB, b"d" * 512))
    assert s.rules == [("sparse", SUSPICIOUS, "sparse-member")]
    assert s.log.hits[0].details == {"real": 5 * 1024 * MB, "stored": 512}
    assert [(b.member, b.data) for b in s.seen] == [("disk.img", b"d" * 512), ("after", b"x")]
    assert s.log.gaps == {} and s.budget.left > MB - 20_000

    assert scan(build(2 * MB, os.urandom(MB // 2))).rules == [("sparse", LIMIT, "sparse-size")]
    scan(build(MB, b"d" * 512)).clean(sparse=1)


# What cannot be read


@pytest.mark.parametrize("data, reason", [
    (b"7z\xbc\xaf\x27\x1c" + bytes(50), "RepoDoctor cannot open 7z archives."),
    (b"Rar!\x1a\x07\x01\0" + bytes(50), "RepoDoctor cannot open RAR archives."),
    (b"\x28\xb5\x2f\xfd" + bytes(50), "RepoDoctor cannot open zstd archives."),
    (b"\x5a\x2a\x4d\x18\4\0\0\0abcd\x28\xb5\x2f\xfd" + bytes(50), "RepoDoctor cannot open zstd archives."),
    (b"\x02\x21\x4c\x18" + bytes(50), "RepoDoctor cannot open LZ4 archives."),
    (b"070701" + b"0" * 104 + bytes(50), "RepoDoctor cannot open cpio archives."),
    (patched(zipped({"a": "a"}), b"PK\1\2", 8, b"\1"), archives._ENCRYPTED),
    (patched(zipped({"a": "a"}), b"PK\1\2", 10, b"\x5d"),
     "A ZIP archive uses a compression method that RepoDoctor cannot open."),
])
def test_unreadable_formats_are_gaps(data, reason):
    s = scan(data)
    assert s.rules == [] and s.log.checked == {} and s.seen == []
    assert s.log.gaps == {k: {"reason": reason, "count": 1} for k in archives._CONTENT}


RANDOM = os.urandom(3000)
WHOLE = {"zip": zipped({"a": RANDOM, "b": RANDOM}), "gz": gzip.compress(RANDOM), "bz2": bz2.compress(RANDOM),
         "xz": lzma.compress(RANDOM), "tar": tarred(member("a", RANDOM)), "tgz": tarred(member("a", RANDOM), mode="w:gz")}


@pytest.mark.parametrize("kind", WHOLE)
def test_damaged_archives_are_gaps(kind):
    data = WHOLE[kind]
    for broken in (data[:1500], data[:600]):
        s = scan(broken)
        assert s.rules == [] and s.log.checked == {}
        assert s.log.gaps["decompression"] == {"reason": archives._DAMAGED, "count": 1}


@pytest.mark.parametrize("kind", WHOLE)
def test_changed_bytes_never_crash(kind):
    data = WHOLE[kind]
    for at in [*range(0, min(len(data), 560), 3), *range(max(0, len(data) - 200), len(data))]:
        s = scan(data[:at] + bytes([data[at] ^ 0xFF]) + data[at + 1:])
        assert not [h for h in s.log.hits if h.kind == THREAT]


def test_damaged_member_does_not_hide_the_others():
    data = WHOLE["zip"]
    at = data.find(b"PK\1\2")
    s = scan(patched(data[:at], b"PK\3\4", 0, b"XXXX")[:100] + data[100:])
    assert s.members == ["b"] and "decompression" in s.log.gaps


def test_garbage_in_the_middle_of_a_tar():
    first = tarred(member("a", b"a"))[:1024]
    assert scan(first + b"\1" * 512 + first).log.gaps["archive_paths"]["reason"] == archives._DAMAGED
    s = scan(first + bytes(1024) + first)
    assert s.log.gaps["archive_paths"]["reason"] == "A tar archive has more data after its end marker."


@pytest.mark.parametrize("size", [-512, -1024, 2 * MB])
def test_hostile_tar_sizes_end(size):
    # A negative size moved tarfile back to the same header for ever. A huge name would have to fit in memory.
    for kind in (tarfile.REGTYPE, tarfile.GNUTYPE_LONGNAME, tarfile.XHDTYPE):
        info, _ = member("a", kind=kind)
        info.size = size
        s = scan(info.tobuf(tarfile.GNU_FORMAT) + bytes(4096))
        assert s.rules == [] and s.log.gaps["decompression"]["reason"] == archives._DAMAGED


def test_a_huge_header_is_not_held_in_memory(monkeypatch):
    monkeypatch.setattr(limits, "SAFETY_MAX_UNPACKED", 4 * MB)
    monkeypatch.setattr(archives, "_HEADERS", 100_000)
    small, large = (tarred(member("n" * size), mode="w:gz", format=tarfile.GNU_FORMAT) for size in (50_000, 200_000))
    scan(small).clean(sparse=1)
    s = scan(large)
    assert s.seen == [] and s.log.gaps["decompression"]["reason"] == archives._DAMAGED


# Ways around the checks that a review found


def test_a_large_member_that_is_an_archive_leaves_everything_open(monkeypatch):
    monkeypatch.setattr(limits, "SAFETY_MAX_MEMBER", 1000)
    inner = zipped({"../../x": os.urandom(2000)})
    for data in (inner, b"MZ" + os.urandom(100_000) + inner):
        s = scan(zipped({"inner.bin": data}))
        assert set(s.log.gaps) == set(archives._CONTENT)


def test_a_large_source_file_or_xml_member(monkeypatch):
    monkeypatch.setattr(limits, "SAFETY_MAX_MEMBER", 1000)
    assert set(scan(zipped({"package.json": " " * 1001})).log.gaps) == {"malware", "signature", "install_scripts"}
    assert set(scan(zipped({"a.xml": "<a>" + " " * 1001})).log.gaps) == {"malware", "signature", "xml"}


def local_only(data: bytes) -> bytes:
    """The files of a ZIP without its list of contents."""
    return data[:data.find(b"PK\1\2")]


GOOD, BAD = zipped({"good.txt": "good"}), zipped({"bad.txt": "bad"})
BETWEEN = local_only(GOOD) + local_only(BAD) + GOOD[len(local_only(GOOD)):-6]
BETWEEN += struct.pack("<IH", len(local_only(GOOD) + local_only(BAD)), 0)  # where the list of contents starts


@pytest.mark.parametrize("data", [
    BAD + GOOD, local_only(BAD) + GOOD, b"MZ" + bytes(100) + local_only(BAD) + GOOD,
    BETWEEN, GOOD[:-2] + struct.pack("<H", len(local_only(BAD))) + local_only(BAD),  # in the comment
    patched(GOOD, b"PK\1\2", 46, b"nice.txt"),  # another name
    patched(zipped({"a": bytes(5000)}), b"PK\1\2", 10, b"\0\0"),  # "stored" over a deflated file
])
def test_hidden_zip_content_is_a_gap(data):
    s = scan(data)
    assert s.rules == [] and s.log.checked == {}
    assert s.log.gaps == {k: {"reason": archives._HIDDEN, "count": 1} for k in archives._CONTENT}


def test_padding_and_streamed_zips_are_ordinary():
    class Pipe(io.BytesIO):
        def seekable(self):
            return False

    out = Pipe()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("a.txt", "a" * 100)
        z.writestr("b.txt", "b" * 100)
    scan(out.getvalue()).clean()
    padded = zipfile.ZipInfo("a.so")
    padded.extra = struct.pack("<HH", 0xD935, 60) + bytes(60)
    scan(zipped({padded: "a", "b\u00e9.txt": "b", "inner.zip": GOOD})).clean(archives=2)
    s = scan(zipped({"inner.zip": GOOD}, zipfile.ZIP_STORED))
    s.clean(archives=2)


def test_prefix_and_wrong_directory_size():
    data = bytearray(b"MZ" + bytes(100) + GOOD)
    data[-10] += 1
    assert scan(bytes(data)).log.gaps["decompression"]["reason"] == archives._DAMAGED


def deb(**files: bytes) -> bytes:
    data = b"!<arch>\n"
    for name, content in {"debian-binary": b"2.0\n", **files}.items():
        data += f"{name.replace('_', '.'):<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(content):<10}`\n".encode()
        data += content + b"\n" * (len(content) % 2)
    return data


def test_debian_package():
    s = scan(deb(data_tar_gz=tarred(member("usr/a", b"a"), mode="w:gz"), control_tar=tarred(member("control", b"x"))))
    s.clean(archives=3, sparse=2)
    assert s.members == ["debian-binary", "data.tar.gz", "data.tar.gz > usr/a", "control.tar", "control.tar > control"]
    assert scan(deb(data_tar_gz=gzip.compress(ZEROS))).rules == [BOMB]
    assert "decompression" in scan(deb(a=b"abcdef")[:-3]).log.gaps
    s = scan(b"!<arch>\nfoo.o/          ")
    assert (s.log.gaps, s.log.checked) == ({}, {})


def lzma_alone(data: bytes, **options) -> bytes:
    return lzma.compress(data, lzma.FORMAT_ALONE, filters=[{"id": lzma.FILTER_LZMA1, **options}])


@pytest.mark.parametrize("pack", [
    zlib.compress, lambda d: zlib.compress(d, 0), lambda d: zlib.compress(d, 9), lzma_alone,
    lambda d: lzma_alone(d, dict_size=4096), lambda d: lzma_alone(d, dict_size=3 << 19, lc=0, lp=2, pb=0),
])
def test_streams_without_a_magic_number(pack):
    for content in (b"hello", os.urandom(200_000)):
        s = scan(pack(content))
        s.clean()
        assert [b.data for b in s.seen] == [content]
    if len(pack(ZEROS)) < MB:
        assert scan(pack(ZEROS)).rules == [BOMB]


def test_lzma_that_needs_too_much_memory_is_a_gap():
    data = bytearray(lzma_alone(b"hello"))
    data[1:5] = struct.pack("<I", 1 << 30)
    assert scan(bytes(data)).log.gaps["decompression"]["reason"] == archives._DAMAGED


def test_random_data_is_not_taken_for_a_stream():
    for start in (b"", b"x\x9c", b"x^", b"x\xda", b"8O", b"]\0\0\x80\0" + b"\xff" * 8 + b"\0"):
        for size in (10, 100, 5000):
            for _ in range(100):
                assert archives._kind(start + os.urandom(size)) is None


def png(width: int, pixels: bytes) -> bytes:
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    packed = zlib.compress(pixels, 9)
    half = len(packed) // 2
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, width, 8, 0, 0, 0, 0))
            + chunk(b"IDAT", packed[:half]) + chunk(b"IDAT", packed[half:]) + chunk(b"IEND", b""))


def test_png():
    s = scan(png(1448, ZEROS))
    assert s.rules == [("decompression", SUSPICIOUS, "image-bomb")] and s.budget.left == MB
    for ordinary in (png(1000, bytes(1_000_000)), png(1448, os.urandom(2 * MB)), png(9, bytes(90))):
        s = scan(ordinary)
        assert (s.rules, s.log.gaps) == ([], {})


def test_the_content_of_a_zip_link_is_visited():
    s = scan(zipped({link("setup.py"): "import os\n"}))
    assert [(b.member, b.data) for b in s.seen] == [("setup.py", b"import os\n")]


def test_both_names_of_a_zip_entry_are_checked():
    for shown, other in (("safe.txt", "../../evil.txt"), ("../../evil.txt", "safe.txt")):
        info = zipfile.ZipInfo(shown)
        name = other.encode()
        info.extra = struct.pack("<HHBL", 0x7075, 5 + len(name), 1, zlib.crc32(shown.encode())) + name
        s = scan(zipped({info: "x"}))
        assert s.rules == [ESCAPE] and s.log.hits[0].details == {"count": 1, "names": ["../../evil.txt"]}


UP, ESC = (member("d/up", kind=tarfile.SYMTYPE, link=".."), member("esc", kind=tarfile.SYMTYPE, link="d/up/../secret"))


@pytest.mark.parametrize("members", [
    [UP, ESC], [ESC, UP], [UP, member("hard", kind=tarfile.LNKTYPE, link="d/up/../secret")],
])
def test_links_through_links(members):
    s = scan(tarred(*members))
    assert s.rules == [ESCAPE] and s.log.hits[0].details["count"] == 1


def test_links_in_a_circle_end():
    scan(tarred(member("a", kind=tarfile.SYMTYPE, link="b"), member("b", kind=tarfile.SYMTYPE, link="a"),
                member("c", kind=tarfile.SYMTYPE, link="c/c/c"), UP)).clean(sparse=1)


@pytest.mark.parametrize("build", [
    lambda parts: zipped({f"{n}": p for n, p in enumerate(parts)}),
    lambda parts: zipped({f"{n}.gz": gzip.compress(p) for n, p in enumerate(parts)}, zipfile.ZIP_STORED),
    lambda parts: tarred(*[member(f"{n}", p) for n, p in enumerate(parts)], mode="w:gz"),
])
def test_padding_before_several_members_does_not_hide_a_bomb(build):
    assert scan(build([os.urandom(MB // 4), *[bytes(MB // 2)] * 4])).rules == [MAYBE, UNPACKED]


# Ordinary archives that a review saw reported as threats


@pytest.mark.parametrize("pack", [gzip.compress, bz2.compress, lzma.compress])
@pytest.mark.parametrize("part", [bytes(MB // 4), b"GET /index.html 200\n" * 9000, os.urandom(70_000), b"", b"a"])
def test_joined_streams_are_read_once(pack, part):
    for times in (2, 3):
        s = scan(pack(part) * times)
        s.clean()
        assert [b.data for b in s.seen] == [part * times] and s.budget.left == MB - len(part) * times


def test_a_stream_that_does_not_advance_ends():
    class Stuck:
        def __init__(self, eof=False, needs_input=True, unused_data=b"aaa"):
            self.eof, self.needs_input, self.unused_data = eof, needs_input, unused_data

        def decompress(self, data, most):
            return b""

    for options in ({}, {"eof": True}, {"needs_input": False}, {"eof": True, "unused_data": b"aaaa"}):
        with pytest.raises(EOFError):
            for turn, _ in enumerate(archives._unpack(b"aaa", lambda options=options: Stuck(**options), b"a")):
                assert turn < 10


def logs(size: int) -> bytes:
    """Text that gzip makes about 17 times smaller."""
    return b"".join(b"GET /page/%s 200 " % os.urandom(3).hex().encode() + b"Mozilla/5.0 " * 8 + b"\n"
                    for _ in range(size // 119))


def test_packed_logs_in_a_tar_are_only_large():
    s = scan(tarred(*[member(f"{n}.gz", gzip.compress(logs(MB // 5))) for n in range(8)]))
    assert s.rules == [UNPACKED]


@pytest.mark.parametrize("order", [1, -1])
def test_a_partly_blank_disk_image_is_not_a_threat(order):
    image = b"".join([bytes(MB + MB // 4), os.urandom(MB // 8)][::order])
    s = scan(gzip.compress(image))
    assert s.rules == [MAYBE, UNPACKED]
    assert "decompression" not in s.log.checked and "malware" in s.log.gaps


def test_one_entry_listed_twice():
    data = zipped({"a.txt": os.urandom(25)})
    start = data.find(b"PK\1\2")
    entry = data[start:data.find(b"PK\5\6")]
    data = data[:start] + entry * 2 + struct.pack("<4s4H2IH", b"PK\5\6", 0, 0, 2, 2, len(entry) * 2, start, 0)
    s = scan(data)
    assert s.rules == [("decompression", SUSPICIOUS, "overlapping-entries")]
    assert s.log.gaps == {} and s.log.checked == ALL


def test_overlapping_entries_that_unpack_to_a_bomb():
    data = zipped({"a": bytes(MB // 2)})
    start = data.find(b"PK\1\2")
    entry = data[start:data.find(b"PK\5\6")]
    for pad in (b"", os.urandom(MB // 4)):  # data before a ZIP must not hide it
        whole = pad + data[:start] + entry * 5
        whole += struct.pack("<4s4H2IH", b"PK\5\6", 0, 0, 5, 5, len(entry) * 5, start, 0)
        assert scan(whole).rules == [("decompression", SUSPICIOUS, "overlapping-entries"), BOMB]


def test_a_padded_bomb_after_an_honest_archive_is_still_suspicious():
    padded = gzip.compress(os.urandom(MB // 4) + ZEROS)
    s = Scan(("honest.zip", zipped({"a": os.urandom(MB * 3 // 4)})), ("padded.gz", padded))
    assert s.rules == [MAYBE, UNPACKED] and {h.path for h in s.log.hits} == {"padded.gz"}
