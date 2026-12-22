"""Reads Git objects through two long-running `git cat-file` programs, inside the child process."""

from __future__ import annotations

import re
import subprocess
from collections.abc import Iterable

MAX_TREE_BYTES = 32 * 1024 * 1024  # one folder of about 700,000 files
_BATCH = 64  # questions sent before the answers are read. They must fit in a 4 KB pipe.
_NO_BASE = "0" * 40
_ENTRY = re.compile(rb"([0-7]{5,6}) ([^\0]+)\0(.{20})", re.S)
_INFO = re.compile(rb"([0-9a-f]{40}) (blob|tree|commit|tag) (\d+) (\d+) ([0-9a-f]{40})\n")
_FORMAT = "%(objectname) %(objecttype) %(objectsize) %(objectsize:disk) %(deltabase)"


class ObjectError(Exception):
    """A Git object is missing or damaged, or Git stopped."""


class TreeTooLarge(ObjectError):
    """One folder list is above MAX_TREE_BYTES."""


class Objects:
    def __init__(self, argv: list[str], *, cwd: str, env: dict[str, str] | None = None):
        # Both start here, because the audit hook of the child refuses process starts later.
        self._procs = [
            subprocess.Popen([*argv, "cat-file", option], cwd=cwd, env=env, stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=1 << 16,
                             creationflags=subprocess.CREATE_NO_WINDOW)
            for option in ("--batch", f"--batch-check={_FORMAT}")
        ]
        self._content, self._info = self._procs

    def close(self) -> None:
        for proc in self._procs:
            proc.kill()
            proc.wait()
            for pipe in (proc.stdin, proc.stdout):
                try:
                    pipe.close()
                except OSError:
                    pass  # an unsent question to a program that has ended

    def _ask(self, proc: subprocess.Popen, names: Iterable[str]) -> None:
        try:
            proc.stdin.write("".join(f"{name}\n" for name in names).encode())
            proc.stdin.flush()
        except (OSError, ValueError):
            raise ObjectError("Git stopped.") from None

    def _describe(self, names: list[str]) -> list[tuple[str, str, int, int, str]]:
        """(object id, type, size, bytes stored, delta base) for each name."""
        found = []
        for start in range(0, len(names), _BATCH):
            batch = names[start:start + _BATCH]
            self._ask(self._info, batch)
            lines = [self._info.stdout.readline(300) for _ in batch]
            for line in lines:
                if not (m := _INFO.fullmatch(line)):
                    raise ObjectError("A Git object is missing or damaged.")
                oid, kind, size, stored, base = (part.decode() for part in m.groups())
                found.append((oid, kind, int(size), int(stored), base))
        return found

    def _read(self, oid: str, kind: str, size: int) -> bytes:
        self._ask(self._content, [oid])
        try:
            if self._content.stdout.readline(300) == f"{oid} {kind} {size}\n".encode():
                data = self._content.stdout.read(size + 1)
                if len(data) == size + 1 and data.endswith(b"\n"):
                    return data[:-1]
        except ValueError:
            pass
        self.close()  # the answers no longer line up with the questions
        raise ObjectError("A Git object is missing or damaged.")

    def root(self, commit: str) -> str:
        """The object id of the top folder of a commit."""
        return self._describe([f"{commit}^{{tree}}"])[0][0]

    def tree(self, oid: str) -> list[tuple[str, bytes, str]]:
        """(mode, raw name, object id) for each entry, with the mode as `git ls-tree` shows it."""
        _, kind, size, _, _ = self._describe([oid])[0]
        if kind != "tree":
            raise ObjectError("A folder of this commit is not a folder.")
        if size > MAX_TREE_BYTES:  # asked first, because Git holds a whole tree in memory
            raise TreeTooLarge("A folder list is too large to read.")
        data, entries, at = self._read(oid, "tree", size), [], 0
        while at < size:
            if not (m := _ENTRY.match(data, at)):
                raise ObjectError("A folder of this commit is damaged.")
            entries.append((_mode(int(m[1], 8)), m[2], m[3].hex()))
            at = m.end()
        return entries

    def sizes(self, oids: Iterable[str]) -> dict[str, tuple[str, int, int]]:
        """(type, size, size on disk) for each object.

        Git stores many files as a small difference from another one, so the size on disk includes
        everything that is needed to rebuild the file.
        """
        wanted = list(dict.fromkeys(oids))
        info, todo = {}, wanted
        while todo:
            info |= {row[0]: row[1:] for row in self._describe(todo)}
            todo = list({info[oid][3] for oid in todo} - info.keys() - {_NO_BASE})
        disk = {_NO_BASE: 0}
        for oid in wanted:
            chain = []
            while oid not in disk:
                chain.append(oid)
                oid = info[oid][3]
            total = disk[oid]
            for link in reversed(chain):
                disk[link] = total = total + info[link][2]
        return {oid: (info[oid][0], info[oid][1], disk[oid]) for oid in wanted}

    def blob(self, oid: str, size: int) -> bytes:
        """The content of a file. `size` comes from sizes()."""
        return self._read(oid, "blob", size)


def _mode(mode: int) -> str:
    """The same simplification that Git makes, so old modes such as 100664 are regular files too."""
    kind = mode & 0o170000
    if kind == 0o100000:
        return "100755" if mode & 0o100 else "100644"
    return {0o040000: "040000", 0o120000: "120000"}.get(kind, "160000")
