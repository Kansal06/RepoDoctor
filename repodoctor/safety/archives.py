"""Archives and compressed files, recognised by content. Everything is unpacked in memory, piece by piece.

Declared sizes are never trusted: only bytes that really came out are counted.
"""

from __future__ import annotations

import bz2
import io
import lzma
import re
import stat
import struct
import tarfile
import zipfile
import zlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

from .. import limits
from . import LIMIT, SUSPICIOUS, THREAT, Blob, Budget, Log, OverBudget, Visit

_IN, _OUT = 32 * 1024, 64 * 1024
_HEADERS = limits.MB  # what tarfile may hold in memory for the headers of one member
_XZ_MEMORY = 128 * limits.MB  # `xz -9` needs 65 MB
_CONTROLS = ("decompression", "nested_archive", "archive_paths")
_CONTENT = (*_CONTROLS, "sparse", "install_scripts", "malware", "signature", "xml")  # what nobody saw inside
_ZEROS = re.compile(rb"\0*")
_TAR_CHECKSUM = re.compile(rb"[0-7 ]{6}[0-7\0 ][\0 ]")
_UNREADABLE = {
    b"7z\xbc\xaf\x27\x1c": "7z",
    b"Rar!\x1a\x07": "RAR",
    b"\x28\xb5\x2f\xfd": "zstd",
    b"\x04\x22\x4d\x18": "LZ4",
    b"LZIP\x01": "lzip",
    b"MSCF\0\0\0\0": "CAB",
    b"\x02\x21\x4c\x18": "LZ4",
    b"\x1f\x9d\x90": "LZW",
    b"\xed\xab\xee\xdb": "RPM",
    **{bytes([n]) + b"\x2a\x4d\x18": "zstd" for n in range(0x50, 0x60)},  # a frame to skip, then the real one
}
_CPIO = re.compile(rb"07070[12][0-9A-Fa-f]{104}|070707[0-7]{70}")
_LOCAL = re.compile(rb"PK\x03\x04[\0-\x3f][\s\S]{3}[\0-\x63]\0")  # a local file header, not only its four letters
_PNG = b"\x89PNG\r\n\x1a\n"
_SOURCE = re.compile(r"(?i)\.(json|py|[cm]?[jt]s|toml|cfg|gyp|sh|ps1|bat|cmd)$")
_STREAMS: dict[str, tuple[bytes, Callable]] = {
    "gz": (b"\x1f\x8b", lambda: zlib.decompressobj(31)),
    "bz2": (b"BZh", bz2.BZ2Decompressor),
    "xz": (b"\xfd7zXZ\0", lambda: lzma.LZMADecompressor(memlimit=_XZ_MEMORY)),
    "lzma": (b"", lambda: lzma.LZMADecompressor(lzma.FORMAT_ALONE, memlimit=_XZ_MEMORY)),
    "zlib": (b"", zlib.decompressobj),
}
_TOO_LARGE = "An archive is larger than RepoDoctor reads, so not all of it was examined."
_DAMAGED = "An archive is damaged or unusual and could not be read to its end."
_HIDDEN = "A ZIP archive holds files that its list of contents leaves out, or describes differently."
_ENCRYPTED = "A ZIP archive has encrypted members, which cannot be read without the password."


class _Stop(Exception):
    """This archive is not read any further. `control` already has a hit that says why."""

    def __init__(self, control: str):
        self.control = control


_Bomb = tuple[str, Blob, int, int]  # kind, the archive, compressed size, unpacked size


@dataclass
class _Meter:
    """What really went into and came out of one archive, with the archives inside it."""

    blob: Blob
    out: int = 0
    window: tuple[int, int] = (0, 0)  # used and out of the latest stretch
    dense: tuple[int, int] = (0, 0)  # the same for all stretches at a bomb's ratio, so padding cannot hide them
    shared: bool = False  # ZIP entries reuse each other's data

    def add(self, used: int, out: int) -> None:
        self.out += out
        self.window = self.window[0] + used, self.window[1] + out
        if self.window[1] >= limits.SAFETY_MAX_UNPACKED // 16:
            if self.window[1] >= limits.SAFETY_BOMB_RATIO * self.window[0]:
                self.dense = self.dense[0] + self.window[0], self.dense[1] + self.window[1]
            self.window = 0, 0

    def bomb(self, last: bool = False) -> _Bomb | None:
        most, ratio = limits.SAFETY_MAX_UNPACKED, limits.SAFETY_BOMB_RATIO
        # Against the whole file, because the part that was not read yet may be ordinary data.
        if self.out > most and self.out >= ratio * len(self.blob.data):
            return THREAT, self.blob, len(self.blob.data), self.out
        # At the last moment half is enough: padding and earlier archives may have used the rest.
        if self.dense[1] > (most // 2 if last else most):
            return THREAT if self.shared and self.dense[1] > most else SUSPICIOUS, self.blob, *self.dense
        return None


@dataclass
class _State:
    """Shared by all archives of a repository. It lives on the budget, which is shared the same way."""

    open: list[_Meter] = field(default_factory=list)
    entries: int = 0
    stopped: bool = False
    bomb: _Bomb | None = None


def inspect(blob: Blob, log: Log, budget: Budget, visit: Visit) -> None:
    if blob.data.startswith(_PNG):
        _image(blob, log)
        return
    kind = _kind(blob.data)
    if not kind:
        return
    state = budget.__dict__.setdefault("archives", _State())
    if any(m.blob.data == blob.data for m in state.open):
        log.hit("nested_archive", THREAT, "self-containing-archive", "Archive that contains itself",
                "This archive holds an exact copy of an archive around it, so unpacking it never ends.",
                "Delete the archive. Do not open it with a tool that unpacks nested archives.", blob)
        return
    if blob.depth > limits.SAFETY_MAX_ARCHIVE_DEPTH:
        log.hit("nested_archive", LIMIT, "nesting-depth", "Archives nested too deeply",
                f"This archive is inside {blob.depth} other archives. RepoDoctor opens up to "
                f"{limits.SAFETY_MAX_ARCHIVE_DEPTH} levels, so its content was not examined.",
                "Store the inner files directly, or check the archive by hand.", blob, depth=blob.depth)
        _gap(log, _TOO_LARGE, "nested_archive")
        return
    if kind in ("cpio", *_UNREADABLE.values()):
        _gap(log, f"RepoDoctor cannot open {kind} archives.")
        return
    if budget.left < 0 and not state.open:
        _gap(log, "Earlier archives already used up the unpacking limit.")
        return

    archive = _Archive(blob, log, budget, visit, state)
    state.open.append(archive.meter)
    explained = ""  # the control that already has a hit instead of a gap
    try:
        problem = archive.read(kind)
    except OverBudget:
        state.stopped = True
        _over(log, blob, state.bomb)
        problem, explained = _TOO_LARGE, "decompression"
    except _Stop as stop:
        problem, explained = _TOO_LARGE, stop.control
    except MemoryError:
        raise
    except Exception:  # hostile headers make the parsers fail in many ways, and none of them may end the scan
        problem = _DAMAGED
    finally:
        state.open.pop()
    if budget.left < 0 and not state.open and not state.stopped:
        _over(log, blob, None)  # it ended within the extra room that `spend` gives
    if problem:
        _gap(log, problem, explained)
    else:
        log.checked.update((*_CONTROLS, "sparse") if archive.is_tar else _CONTROLS)
    archive.report()


def _gap(log: Log, reason: str, but: str = "") -> None:
    for control in _CONTENT:
        if control != but:
            log.gap(control, reason)


def _over(log: Log, blob: Blob, bomb: _Bomb | None) -> None:
    most = _size(limits.SAFETY_MAX_UNPACKED)
    kind, source, used, out = bomb or (LIMIT, blob, 0, 0)
    ratio = out // max(used, 1)
    if kind == THREAT:
        log.hit("decompression", THREAT, "decompression-bomb", "Decompression bomb",
                f"{_size(used)} of compressed data in this archive unpacked to {_size(out)}, {ratio:,} "
                f"times as much, and RepoDoctor stopped there. The limit is {most}.",
                "Delete the archive and do not unpack it. If it is a test fixture, create it while the test runs.",
                source, unpacked=out, ratio=ratio)
        return
    if kind == SUSPICIOUS:
        log.hit("decompression", SUSPICIOUS, "bomb-like-archive", "Archive that may be a decompression bomb",
                f"Parts of this archive unpacked from {_size(used)} to {_size(out)}, {ratio:,} times as much, and "
                "RepoDoctor stopped there. A partly blank disk image looks the same.",
                "Find out what the archive is for before you unpack it.", source, unpacked=out, ratio=ratio)
    log.hit("decompression", LIMIT, "unpacked-size", "Archives too large to unpack",
            f"The archives of this repository unpack to more than {most}, and this one went over the limit. "
            "That says nothing about their purpose.",
            "Move large archives to release downloads or Git LFS, or raise the limit.", blob)


def _image(blob: Blob, log: Log) -> None:
    """PNG pixels are one zlib stream. Smaller files cannot reach the limit, because zlib ends at 1032 to 1."""
    data, most = blob.data, limits.SAFETY_MAX_UNPACKED
    if len(data) * 1032 <= most:
        return
    pixels, at, total = [], len(_PNG), 0
    while at + 8 <= len(data):
        size, kind = struct.unpack_from(">I4s", data, at)
        if kind == b"IDAT":
            pixels.append(data[at + 8:at + 8 + size])
        at += size + 12
    packed = b"".join(pixels)
    try:
        for out, _ in _unpack(packed, zlib.decompressobj):
            total += len(out)
            if total > most:
                break
    except (zlib.error, EOFError):
        pass  # a broken image: a viewer stops at the same place
    log.checked["decompression"] += 1
    if total > most and total >= limits.SAFETY_BOMB_RATIO * len(packed):
        log.hit("decompression", SUSPICIOUS, "image-bomb", "Image that unpacks to a huge size",
                f"This PNG of {_size(len(data))} needs more than {_size(most)} of memory when it is opened.",
                "Open it only with a tool that limits the image size, or replace it with a smaller image.", blob)


def _size(size: int) -> str:
    for unit in ("bytes", "KB", "MB"):
        if size < 1024:
            return f"{size:,.1f}".removesuffix(".0") + f" {unit}"
        size /= 1024
    return f"{size:,.1f} GB"


def _printable(name: str, most: int = 300) -> str:
    """Names are hostile too: no control characters, and only the end of a very long one."""
    return "".join(c if c.isprintable() else "?" for c in name[-most:])


# Recognising


def _kind(data: bytes) -> str | None:
    if data.startswith((b"PK\3\4", b"PK\5\6", b"PK\7\x08")):
        return "zip"
    for magic, name in _UNREADABLE.items():
        if data.startswith(magic):
            return name
    if data.startswith(b"\x1f\x8b\x08"):
        return "gz"
    if data.startswith(b"BZh") and data[4:10] in (b"1AY&SY", b"\x17rE8P\x90"):
        return "bz2"
    if data.startswith(_STREAMS["xz"][0]):
        return "xz"
    if _CPIO.match(data):
        return "cpio"
    if data.startswith(b"!<arch>\ndebian-binary"):  # other ar files are libraries of compiled code
        return "deb"
    if _is_tar(data[:512]):
        return "tar"
    # A ZIP is read from its end, so anything may stand before it: a self-extracting program, for example.
    if data.rfind(b"PK\5\6", max(0, len(data) - 65_557)) >= 0:
        found = _directory(data)
        if found and data.startswith(b"PK\1\2", found[0]) or _LOCAL.search(data) and b"PK\1\2" in data:
            return "zip"
    return _weak_kind(data)


def _weak_kind(data: bytes) -> str | None:
    """zlib and .lzma have no real magic number, so their start must also unpack without an error."""
    if len(data) < 6:
        return None
    if data[0] & 0x8F == 8 and data[1] & 0x20 == 0 and int.from_bytes(data[:2]) % 31 == 0:
        kind = "zlib"
    elif data[0] < 225 and data[10:14] in (b"\0\0\0\0", b"\xff\xff\xff\0"):
        memory = int.from_bytes(data[1:5], "little")
        # The same rule as in xz: 2^n or 2^n + 2^(n-1), or the largest number.
        if memory < 4096 or memory != 0xFFFFFFFF and (memory & -memory) * 3 != memory and memory & (memory - 1):
            return None
        if memory > _XZ_MEMORY:
            return "lzma"  # reading it fails, which is a gap
        kind = "lzma"
    else:
        return None
    stream = _STREAMS[kind][1]()
    try:
        out = stream.decompress(data[:_OUT], 4096)
    except (zlib.error, lzma.LZMAError):
        return None
    return kind if stream.eof or len(out) == 4096 else None


def _is_tar(head: bytes) -> bool:
    if len(head) < 512:
        return False
    if head[257:262] == b"ustar":
        return True
    if not _TAR_CHECKSUM.fullmatch(head[148:156]):
        return False
    try:
        tarfile.TarInfo.frombuf(head, "utf-8", "replace")  # the oldest format has only a checksum
    except (tarfile.HeaderError, ValueError):
        return False
    return True


def _directory(data: bytes) -> tuple[int, int] | None:
    """Where the central directory starts and ends, found the way zipfile finds it."""
    try:
        end = zipfile._EndRecData(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError, struct.error):
        return None
    if not end:
        return None
    start = end[9] - end[5] - (76 if end[0] == b"PK\6\6" else 0)
    return (start, end[9]) if start >= 0 else None


# Unpacking


def _unpack(data: bytes | memoryview, new: Callable, magic: bytes = b"") -> Iterator[tuple[bytes, int]]:
    """Yields output and the number of input bytes it took. With `magic`, more streams may follow the first."""
    pos, stream = 0, new()
    start = idle = 0
    while True:
        piece = data[pos:pos + _IN] if getattr(stream, "needs_input", True) else b""
        out = stream.decompress(piece, _OUT)
        # At its end zlib can keep the rest in both attributes.
        used = len(piece) - len(stream.unused_data if stream.eof else getattr(stream, "unconsumed_tail", b""))
        pos += used
        yield out, used
        idle = 0 if out or used else idle + 1
        if idle > 1 or stream.eof and pos <= start:
            raise EOFError("no progress")
        if stream.eof:
            if not magic:
                return  # zlib and .lzma: whatever follows is not part of it
            pos = _ZEROS.match(data, pos).end()
            if pos == len(data):
                return
            if not data.startswith(magic, pos):
                raise EOFError("data after the end")
            start, stream = pos, new()
        elif not out and not piece and pos >= len(data):
            raise EOFError("the end is missing")


def _slices(data: bytes | memoryview) -> Iterator[tuple[bytes, int]]:
    for at in range(0, len(data), _OUT):
        piece = bytes(data[at:at + _OUT])
        yield piece, len(piece)


def _zip_lzma(data: memoryview) -> Iterator[tuple[bytes, int]]:
    """LZMA in a ZIP: a version, the length of the properties (always 5), the properties, then the raw stream."""
    length, props, memory = struct.unpack_from("<HBI", data, 2)
    if length != 5 or props >= 225 or memory > _XZ_MEMORY:
        raise ValueError("LZMA properties")
    options = {"id": lzma.FILTER_LZMA1, "dict_size": max(memory, 4096),
               "lc": props % 9, "lp": props // 9 % 5, "pb": props // 45}
    return _unpack(data[9:], lambda: lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[options]))


_ZIP_METHODS: dict[int, Callable[[memoryview], Iterator[tuple[bytes, int]]]] = {
    zipfile.ZIP_STORED: _slices,
    zipfile.ZIP_DEFLATED: lambda data: _unpack(data, lambda: zlib.decompressobj(-15)),
    zipfile.ZIP_BZIP2: lambda data: _unpack(data, bz2.BZ2Decompressor),
    zipfile.ZIP_LZMA: _zip_lzma,
}


class _Reader:
    """A forward-only file for tarfile. Going back is refused, so a hostile size cannot make it loop."""

    def __init__(self, pieces: Iterator[bytes]):
        self.pieces = pieces
        self.buffer = b""
        self.pos = 0
        self.quota = _HEADERS
        self.last = b""

    def parts(self, size: int) -> Iterator[bytes]:
        while size > 0:
            self.buffer = self.buffer or next(self.pieces, b"")
            if not self.buffer:
                return
            piece, self.buffer = self.buffer[:size], self.buffer[size:]
            self.pos += len(piece)
            size -= len(piece)
            yield piece

    def peek(self, size: int) -> bytes:
        head = b"".join(self.parts(size))
        self.buffer, self.pos = head + self.buffer, self.pos - len(head)
        return head

    def read(self, size: int) -> bytes:
        self.quota -= size
        if self.quota < 0:
            raise tarfile.ReadError("headers too large")
        self.last = b"".join(self.parts(size))
        return self.last

    def seek(self, pos: int) -> None:
        if pos < self.pos:
            raise tarfile.ReadError("going back")
        for _ in self.parts(pos - self.pos):
            pass

    def tell(self) -> int:
        return self.pos


class _Archive:
    """One archive while it is read."""

    def __init__(self, blob: Blob, log: Log, budget: Budget, visit: Visit, state: _State):
        self.blob, self.log, self.budget, self.visit, self.state = blob, log, budget, visit, state
        self.meter = _Meter(blob)
        self.is_tar = False
        self.escapes: list[str] = []  # the first three names
        self.escape_count = 0
        self.links: dict[str, str] = {}  # path of a symbolic link -> where it points, from the top
        self.targets: list[tuple[str, str]] = []  # the same for links of both kinds that looked fine so far
        self.sparse = [0, 0, 0]  # members, real size, stored size

    def read(self, kind: str) -> str | None:
        """Returns why a part could not be examined."""
        problem = self.read_kind(kind)
        self.check_links()
        return problem

    def read_kind(self, kind: str) -> str | None:
        if kind == "deb":
            return self.read_deb()
        if kind == "zip":
            return self.read_zip()
        if kind == "tar":
            return self.read_tar(_Reader(self.spend(_slices(self.blob.data))))
        magic, new = _STREAMS[kind]
        reader = _Reader(self.spend(_unpack(self.blob.data, new, magic)))
        if _is_tar(reader.peek(512)):
            return self.read_tar(reader)
        name = re.split(r" > |/", self.blob.member or self.blob.path)[-1]
        self.member(re.sub(r"(?i)\.(gz|bz2|xz|lzma)$", "", name), reader.parts(1 << 62))
        return None

    def spend(self, pieces: Iterator[tuple[bytes, int]]) -> Iterator[bytes]:
        """Counts what comes out, for this archive and all around it.

        When an earlier archive used most of the budget, it is not known yet who is to blame. So this one may
        go on until it reaches the limit by its own output, and one more limit in total is the end for all.
        """
        most = limits.SAFETY_MAX_UNPACKED
        for out, used in pieces:
            for meter in self.state.open:
                meter.add(used, len(out))  # of all levels, or packed logs in a tar would look dense
            try:
                self.budget.spend(len(out))
            except OverBudget:
                last = self.budget.left < -most
                self.state.bomb = next(filter(None, (m.bomb(last) for m in self.state.open)), None)
                inner = self.state.open[-1]
                honest = inner.out - inner.dense[1] - inner.window[1]
                if self.state.bomb or honest > most or last:
                    raise
            if out:
                yield out

    def count(self, entries: int) -> None:
        most = limits.SAFETY_MAX_ARCHIVE_ENTRIES
        if self.state.entries + entries > most:
            self.log.hit("decompression", LIMIT, "archive-entries", "Too many files in archives",
                         f"The archives of this repository hold more than {most:,} files, and this one went over "
                         "the limit. That says nothing about their purpose.",
                         "Move large archives to release downloads or Git LFS, or raise the limit.", self.blob)
            raise _Stop("decompression")
        self.state.entries += entries

    def member(self, name: str, pieces: Iterator[bytes]) -> int:
        """Unpacks one member, shows it to every inspector and returns its size."""
        kept: list[bytes] = []
        head = tail = b""
        size = 0
        for piece in pieces:
            size += len(piece)
            if size <= limits.SAFETY_MAX_MEMBER:
                kept.append(piece)
            else:
                head = head or b"".join([*kept, piece])[:_OUT]
                kept.clear()
                tail = (tail + piece)[-66_000:]
        if head:
            self.too_large(name, head, tail)
        elif size or not name.endswith("/"):
            chain = f"{self.blob.member} > " if self.blob.member else ""
            self.visit(Blob(self.blob.path, b"".join(kept), chain + (_printable(name) or "?"), self.blob.depth + 1))
            if self.state.stopped:
                raise _Stop("decompression")
        return size

    def too_large(self, name: str, head: bytes, tail: bytes) -> None:
        reason = f"A file in an archive is larger than {_size(limits.SAFETY_MAX_MEMBER)}, so only its size was measured."
        if _kind(head) or b"PK\5\6" in tail and b"PK\1\2" in tail:
            _gap(self.log, reason)
            return
        # An ordinary large file, such as a compiled library. Only what depends on its content is open.
        self.log.gap("malware", reason)
        self.log.gap("signature", reason)
        if b"<" in head[:8]:
            self.log.gap("xml", reason)
        if _SOURCE.search(name):
            self.log.gap("install_scripts", reason)

    # Debian packages

    def read_deb(self) -> None:
        data, at = self.blob.data, 8
        while at < len(data):
            name, size = data[at:at + 16].decode("latin-1").strip(" /"), data[at + 48:at + 58].strip()
            if data[at + 58:at + 60] != b"`\n" or not size.isdigit():
                raise EOFError
            self.count(1)
            start, end = at + 60, at + 60 + int(size)
            if self.member(name, self.spend(_slices(memoryview(data)[start:end]))) != end - start:
                raise EOFError
            at = end + end % 2

    # ZIP

    def read_zip(self) -> str | None:
        data = self.blob.data
        if not (found := _directory(data)):
            raise zipfile.BadZipFile
        # zipfile builds an object per entry, so count them first. The declared number may lie.
        self.count(data.count(b"PK\1\2", *found))
        with zipfile.ZipFile(io.BytesIO(data)) as opened:
            entries = [(info, self.body(info, found[0])) for info in opened.infolist()]
        self.overlap([(info.header_offset, body[1]) for info, body in entries if body and body[0] < body[1]])
        problem = _HIDDEN if self.hidden(entries, found[0]) else None
        for info, body in entries:
            name = info.filename  # what Python and other modern tools use
            link = None
            if info.flag_bits & 0x41:
                problem = _ENCRYPTED
            elif info.compress_type not in _ZIP_METHODS:
                problem = "A ZIP archive uses a compression method that RepoDoctor cannot open."
            elif not body:
                problem = _DAMAGED
            else:
                packed = memoryview(data)[body[0]:body[1]]
                # Some tools mark empty files and folders as deflated and store nothing at all.
                method = info.compress_type if packed or info.file_size else zipfile.ZIP_STORED
                pieces = _ZIP_METHODS[method]
                first = b""

                def unpacked(pieces=pieces, packed=packed) -> Iterator[bytes]:
                    nonlocal first
                    for piece in self.spend(pieces(packed)):
                        first = first or piece[:4096]
                        yield piece
                try:
                    self.member(name, unpacked())
                except (zlib.error, lzma.LZMAError, OSError, EOFError, ValueError, struct.error):
                    problem = _DAMAGED
                if stat.S_ISLNK(info.external_attr >> 16):
                    link = first.decode("utf-8", "replace")
            if not self.check_path(info.orig_filename, link) and name != info.orig_filename:
                self.check_path(name)
        return problem

    def hidden(self, entries: list[tuple[zipfile.ZipInfo, tuple[int, int] | None]], directory: int) -> bool:
        """Whether other tools, which read from the front, would find other files than the directory lists."""
        data, at = self.blob.data, 0
        for info, body in sorted(entries, key=lambda entry: entry[0].header_offset):
            if not body:
                continue  # damaged, which is a gap already
            if _LOCAL.search(data, at, info.header_offset):
                return True
            at = max(at, body[1])
            start = info.header_offset
            flags, method = struct.unpack_from("<HH", data, start + 6)
            size, _, length = struct.unpack_from("<IIH", data, start + 18)
            name = info.orig_filename.encode("utf-8" if info.flag_bits & 0x800 else "cp437")
            if (method != info.compress_type or (flags ^ info.flag_bits) & 1
                    or size not in (0, 0xFFFFFFFF, info.compress_size)
                    or data[start + 30:start + 30 + length] != name):
                return True
        # Between the last file and the directory, and after the directory, for example in the comment.
        return bool(_LOCAL.search(data, at, directory) or _LOCAL.search(data, data.find(b"PK\5\6", directory)))

    def body(self, info: zipfile.ZipInfo, end: int) -> tuple[int, int] | None:
        """Where the compressed bytes are, or None when the entry is damaged."""
        data, at = self.blob.data, info.header_offset
        if at < 0 or not data.startswith(b"PK\3\4", at) or at + 30 > end:
            return None
        start = at + 30 + sum(struct.unpack_from("<HH", data, at + 26))
        return (start, start + info.compress_size) if start + info.compress_size <= end else None

    def overlap(self, spans: list[tuple[int, int]]) -> None:
        reach = shared = 0
        for start, end in sorted(spans):
            shared += start < reach
            reach = max(reach, end)
        if shared:
            self.meter.shared = True  # unpacking them shows whether it is a bomb
            self.log.hit("decompression", SUSPICIOUS, "overlapping-entries", "ZIP with overlapping entries",
                         f"{shared:,} of {len(spans):,} files in this ZIP reuse compressed data of another file. "
                         "Normal tools do not write this, but ZIP bombs do.",
                         "Create the archive again with a normal tool, or delete it.", self.blob, shared=shared)

    # tar

    def read_tar(self, reader: _Reader) -> str | None:
        self.is_tar = True
        tar = tarfile.TarFile(fileobj=reader, encoding="utf-8", errors="replace")
        while info := tar.next():
            tar.members = []  # tarfile would keep them all
            self.count(1)
            link = info.linkname if info.issym() or info.islnk() else None
            self.check_path(info.name, link, hard=info.islnk())
            if info.isreg() or info.type not in tarfile.SUPPORTED_TYPES:
                size = info.size
                if info.issparse():
                    # Only the stored bytes are read. The holes are never filled in.
                    size = tar.offset - info.offset_data
                    self.sparse = [a + b for a, b in zip(self.sparse, (1, max(info.size, 0), size), strict=True)]
                if self.member(info.name, reader.parts(size)) != size:
                    raise EOFError
            reader.quota = _HEADERS
        # tarfile takes a broken header for the end, so look at what it saw last: nothing, or a block of zeros.
        if reader.last.strip(b"\0"):
            raise EOFError
        extra = False
        for piece in reader.parts(1 << 62):
            extra = extra or piece.count(0) != len(piece)
        return "A tar archive has more data after its end marker." if extra else None

    # Results that need the whole archive

    def check_path(self, name: str, link: str | None = None, hard: bool = False) -> bool:
        parts = _resolve(name)
        bad = parts is None
        if parts and self.links:
            above = range(1, min(len(parts), 100))
            bad = any("/".join(parts[:n]) in self.links for n in above)  # written through a link
        if link is not None and parts:
            # A hard link counts from the top of the archive, a symbolic link from its own folder.
            folder = "" if hard or _ABSOLUTE.match(link) else "/".join([*parts[:-1], ""])
            target = folder + link[:4096].replace("\\", "/")
            bad = bad or _resolve(target) is None
            if not hard:
                self.links["/".join(parts)] = target
            if not bad:
                self.targets.append((name, target))
        if bad:
            self.escape(name)
        return bad

    def escape(self, name: str) -> None:
        self.escape_count += 1
        if len(self.escapes) < 3:
            self.escapes.append(_printable(name, 100))

    def check_links(self) -> None:
        """Links can lead through other links, also through later ones, so follow them when all are known."""
        steps = 0
        for name, target in self.targets:
            todo, done, hops = target.split("/")[::-1], [], 0
            while todo:
                steps += 1
                if steps > 1_000_000:
                    raise ValueError("too many links")
                part = todo.pop()
                if part == "..":
                    if not done:
                        self.escape(name)
                        break
                    done.pop()
                elif part not in ("", "."):
                    done.append(part)
                    if (further := self.links.get("/".join(done))) is not None:
                        hops += 1
                        if hops > 40:
                            break  # a circle, which no system follows
                        done, todo = [], todo + further.split("/")[::-1]

    def report(self) -> None:
        if n := self.escape_count:
            self.log.hit("archive_paths", SUSPICIOUS, "archive-path-escape", "Archive writes outside its folder",
                         f"{n:,} {'entry' if n == 1 else 'entries'} would be written, or would point, outside the "
                         f"folder where the archive is unpacked: {', '.join(self.escapes)}.",
                         "Do not unpack it with a tool that keeps such paths. Create the archive again with paths "
                         "inside its own folder.", self.blob, strong=True, count=n, names=self.escapes)
        n, real, stored = self.sparse
        if real <= limits.SAFETY_MAX_UNPACKED:
            return
        what = (f"{n:,} sparse {'file' if n == 1 else 'files'} in this tar archive would take {_size(real)} on disk, "
                f"but only {_size(stored)} {'is' if n == 1 else 'are'} stored.")
        if real >= limits.SAFETY_BOMB_RATIO * stored:
            self.log.hit("sparse", SUSPICIOUS, "sparse-member", "Sparse file that fills the disk", what,
                         "Find out what the file is for before you unpack the archive.", self.blob,
                         real=real, stored=stored)
        else:
            self.log.hit("sparse", LIMIT, "sparse-size", "Large sparse files", what,
                         "Make sure there is enough disk space before you unpack the archive.", self.blob,
                         real=real, stored=stored)


_ABSOLUTE = re.compile(r"[/\\]|[A-Za-z]:")


def _resolve(name: str) -> list[str] | None:
    """The parts of a path without "." and "..", or None when it leaves the folder it starts in."""
    name = name[:4096].replace("\\", "/")  # no system creates a longer path
    if _ABSOLUTE.match(name) and name.strip("/"):
        return None
    parts: list[str] = []
    for part in name.split("/"):
        if part == "..":
            if not parts:
                return None
            parts.pop()
        elif part not in ("", "."):
            parts.append(part)
    return parts
