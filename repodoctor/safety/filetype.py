"""What a file really is, by its first bytes, compared with what its name says.

One regular expression looks at the start of the file, so text files cost next to nothing.
"""

from __future__ import annotations

import re
from dataclasses import replace

from . import SUSPICIOUS, Blob, Budget, Log, Visit

# Short magic numbers (BM, MZ, ID3) also start ordinary text, so those need more bytes to match.
_MAGIC = re.compile(rb"""
    (?P<program>  \x7fELF | \xfe\xed\xfa[\xce\xcf] | [\xce\xcf]\xfa\xed\xfe
                | \xca\xfe\xba[\xbe\xbf]\0\0\0[\x01-\x2c] )      # a Java class has its version here, 45 or more
  | (?P<dos>      MZ )
  | (?P<shortcut> L\0\0\0\x01\x14\x02\0 )
  | (?P<script>   \#![ ]?/ )
  | (?P<class>    \xca\xfe\xba\xbe )
  | (?P<media>    \x89PNG\r\n\x1a\n | \xff\xd8\xff | GIF8[79]a | BM.{4}\0\0\0\0 | II\*\0 | MM\0\*
                | \0\0\x01\0[^\0]\0 | RIFF.{4}(?:WEBP|WAVE|AVI[ ]) | \0.{3}ftyp | OggS\0 | fLaC\0 | FLV\x01
                | ID3[\x02-\x04]\0 | \xff[\xfb\xf3\xf2] | \x1a\x45\xdf\xa3 )
  | (?P<pdf>      %PDF- )
  | (?P<archive>  PK\x03\x04 | PK\x05\x06\0 | \x1f\x8b\x08 | 7z\xbc\xaf\x27\x1c | Rar!\x1a\x07 | \xfd7zXZ\0
                | BZh[1-9]1AY&SY | \x28\xb5\x2f\xfd | .{257}ustar )
  | (?P<ole>      \xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1 )
  | (?P<database> SQLite[ ]format[ ]3\0 )
  | (?P<html>     (?:\xef\xbb\xbf)?\s{0,99}<(?i:!doctype\s+html|html|head|body|script)\b )
  | (?P<font>     OTTO\0 | \0\x01\0\0\0 | ttcf\0 | wOFF(?:\0\x01\0\0|OTTO|true) | wOF2(?:\0\x01\0\0|OTTO|true|ttcf) )
""", re.X | re.S)

_LABELS = {
    "program": "a compiled program", "shortcut": "a Windows shortcut", "script": "a script",
    "class": "a Java class", "media": "an image, sound or video", "pdf": "a PDF", "archive": "an archive",
    "ole": "an older Office file or installer", "database": "a database", "font": "a font",
    "html": "a web page",
}

# Extension -> (what it promises, the content that is normal for it). Extensions that are not listed
# are never compared. Images, sound and video count as one, because mixing them up is only sloppy, and so is
# an error page saved as an image or font. Plain text is never reported.
_EXPECTED = {
    ext: (promise, frozenset(normal.split()))
    for promise, normal, extensions in (
        ("an image, sound or video", "media html",
         "png jpg jpeg gif bmp webp ico tif tiff heic avif mp3 mp4 m4a m4v mov wav ogg flac avi mkv webm"),
        ("a PDF", "pdf", "pdf"),
        ("an Office document", "archive ole html", "doc docx xls xlsx ppt pptx odt ods odp rtf epub"),
        ("an archive", "archive script", "zip gz tgz bz2 xz 7z rar tar jar war whl nupkg apk"),  # script: runnable jars
        ("a font", "font html", "ttf otf woff woff2"),
        ("a text file", "script html", "txt md rst csv tsv json xml yaml yml toml ini cfg html htm css log"),
        ("source code", "script html", "py js mjs cjs jsx tsx java c h cpp cs go rs rb php sh"),
    )
    for ext in extensions.split()
}

_PROGRAM_EXTENSIONS = frozenset("exe dll so dylib sys scr pif com msi node pyd ocx cpl efi ko o bundle".split())
_DOUBLE = re.compile(
    r"\.(pdf|docx?|xlsx?|pptx?|rtf|txt|csv|jpe?g|png|gif|bmp|mp[34]|avi|zip|rar)\s*"
    r"\.(exe|scr|pif|com|msi|cpl|hta|lnk|bat|cmd|vb[se]|ws[fh]|jse|ps1)$"
)
# Characters that can turn the reading direction around. The marks that Arabic and Hebrew names need are not here.
_REORDER = re.compile("[\u202b\u202d\u202e\u2067\u2068]")
_SHELL = re.compile(rb"powershell|pwsh|cmd\.exe|mshta|[wc]script|rundll32|regsvr32", re.I)
_LISTED = 50
_LFS = b"version https://git-lfs.github.com/spec/"


def inspect(blob: Blob, log: Log, budget: Budget, visit: Visit) -> None:
    data = blob.data
    if _REORDER.search(blob.name):
        log.hit("signature", SUSPICIOUS, "reordered-name", "File name that is shown in another order",
                "The name of this file contains an invisible character that changes the order in which it is shown. "
                "This can hide the real extension.",
                "Do not open it. Remove it, or rename it without the invisible character.", blob, strong=True)
    if not data:
        return
    name = blob.name.rstrip(" .")
    ext = name.rpartition(".")[2] if "." in name else ""
    if data.startswith(_LFS):
        for control in ("signature", "malware"):
            log.gap(control, "A file is stored with Git LFS, so its content is not part of the download.")
    else:
        log.checked["signature"] += 1
        log.checked["malware"] += 1
    kind = _identify(data)
    program = kind == "program" or kind == "ole" and ext == "msi"

    if double := _DOUBLE.search(name):
        # build.zip.ps1 and export.csv.cmd are ordinary names for scripts that make such a file
        ordinary = double[1] in ("csv", "zip", "rar") and double[2] in ("ps1", "cmd", "bat")
        log.hit("signature", SUSPICIOUS, "double-extension", "Program named like a document",
                "The name of this file has two extensions. Windows hides the last one, so a program or script "
                "looks like a harmless document.",
                "Do not open it. Remove it, or give it an honest name if you know what it is.", blob,
                strong=not ordinary)
    elif ext in _EXPECTED and kind:
        promise, normal = _EXPECTED[ext]
        disguised = kind in ("program", "shortcut", "script")
        if kind not in normal:
            log.hit("signature", SUSPICIOUS, "disguised-program" if disguised else "type-mismatch",
                    "Program with the extension of another file type" if disguised
                    else "Content does not match the extension",
                    f"The name says this is {promise}, but the content is {_LABELS[kind]}.",
                    "Do not open it. Find out who added it, and remove it if nobody can explain it." if disguised
                    else "Check where the file comes from, then correct its extension or replace it.",
                    blob, strong=disguised)

    if program and ext in ("scr", "pif") or kind == "shortcut" or ext == "hta":
        shell = kind == "shortcut" and _SHELL.search(data[:65536].replace(b"\0", b""))
        what = {"shortcut": "a Windows shortcut"}.get(kind or "", f"a .{ext} file")
        log.hit("malware", SUSPICIOUS, "risky-file-type", "File type that is often used for attacks",
                f"This is {what}. " + ("It starts a command line or script program when somebody opens it."
                                       if shell else "Opening it can run a program without a clear warning."),
                "Do not open it. Remove it from the repository if the project does not need it.",
                blob, strong=program or bool(shell))
    elif program:
        _add_program(blob, ext, log)


def _identify(data: bytes) -> str | None:
    match = _MAGIC.match(data)
    if not match:
        return None
    if match.lastgroup != "dos":
        return match.lastgroup
    at = int.from_bytes(data[60:64], "little")
    return "program" if data[at:at + 4] == b"PE\0\0" else None


def _add_program(blob: Blob, ext: str, log: Log) -> None:
    """One finding for all compiled programs, because some projects ship hundreds of them."""
    kind = f".{ext}" if ext in _PROGRAM_EXTENSIONS else "with another extension"
    name = f"{blob.path} > {blob.member}" if blob.member else blob.path
    at = next((i for i, h in enumerate(log.hits) if h.rule == "compiled-program"), None)
    old = log.hits[at].details if at is not None else {"count": 0, "types": {}, "files": []}
    count = old["count"] + 1
    types = {**old["types"], kind: old["types"].get(kind, 0) + 1}
    files = old["files"] if len(old["files"]) >= _LISTED else [*old["files"], name]
    found = ", ".join(f"{n:,} {k}" for k, n in sorted(types.items(), key=lambda t: -t[1]))
    message = (f"The repository contains {count:,} compiled {'program' if count == 1 else 'programs'} ({found}). "
               "The source code cannot be read here, so RepoDoctor cannot say what they do.")
    if at is None:
        log.hit("malware", SUSPICIOUS, "compiled-program", "Compiled programs in the repository", message,
                "Check that the project explains where they come from. Build them from source if you can.",
                blob.path, count=count, types=types, files=files)
    else:
        log.hits[at] = replace(log.hits[at], message=message, details={"count": count, "types": types, "files": files})
