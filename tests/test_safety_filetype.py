"""File types by content. Every sample is only a file header."""

import time

import pytest

from repodoctor.safety import SUSPICIOUS, Blob, Budget, Log
from repodoctor.safety.filetype import inspect

PE = b"MZ" + bytes(58) + (64).to_bytes(4, "little") + b"PE\0\0" + bytes(20)
ELF = b"\x7fELF\x02\x01\x01" + bytes(20)
MACHO = b"\xcf\xfa\xed\xfe" + bytes(20)
UNIVERSAL = b"\xca\xfe\xba\xbe\0\0\0\x02" + bytes(20)
JAVA = b"\xca\xfe\xba\xbe\0\0\0\x34" + bytes(20)
OLE = bytes.fromhex("d0cf11e0a1b11ae1") + bytes(20)
LNK = b"L\0\0\0\x01\x14\x02\0" + bytes(20)
PNG = b"\x89PNG\r\n\x1a\n" + bytes(20)
JPG = b"\xff\xd8\xff\xe0" + bytes(20)
WEBP = b"RIFF\x10\0\0\0WEBPVP8 "
ZIP = b"PK\x03\x04" + bytes(20)
GZIP = b"\x1f\x8b\x08" + bytes(20)
TAR = b"a.txt".ljust(257, b"\0") + b"ustar\x0000"
PDF = b"%PDF-1.7\n"
SQLITE = b"SQLite format 3\0"
TTF = b"\0\x01\0\0\0\x0e" + bytes(20)


def look(*files: tuple[str, bytes], member=None) -> Log:
    log = Log()
    for path, data in files:
        inspect(Blob(path, data, member), log, Budget(0), lambda b: None)
    return log


def rules(log: Log) -> list[tuple]:
    assert all(h.kind == SUSPICIOUS for h in log.hits)
    return [(h.control, h.rule, h.strong) for h in log.hits]


DISGUISED = ("signature", "disguised-program", True)
MISMATCH = ("signature", "type-mismatch", False)
DOUBLE = ("signature", "double-extension", True)
SCRIPT_NAME = ("signature", "double-extension", False)
REORDERED = ("signature", "reordered-name", True)
COMPILED = ("malware", "compiled-program", False)


@pytest.mark.parametrize("path, data, expected", [
    ("invoice.pdf", PE, [DISGUISED, COMPILED]),
    ("photo.jpg", ELF, [DISGUISED, COMPILED]),
    ("data.json", MACHO, [DISGUISED, COMPILED]),
    ("notes.txt", UNIVERSAL, [DISGUISED, COMPILED]),
    ("font.woff2", PE, [DISGUISED, COMPILED]),
    ("setup.py", PE, [DISGUISED, COMPILED]),
    ("files.zip", PE, [DISGUISED, COMPILED]),
    ("logo.png", b"#!/bin/sh\n", [DISGUISED]),
    ("logo.png", ZIP, [MISMATCH]),
    ("logo.png", TAR, [MISMATCH]),
    ("logo.PNG", PDF, [MISMATCH]),
    ("report.pdf", OLE, [MISMATCH]),
    ("report.docx", PDF, [MISMATCH]),
    ("files.zip", JPG, [MISMATCH]),
    ("font.ttf", GZIP, [MISMATCH]),
    ("notes.md", SQLITE, [MISMATCH]),
    ("logo.gif", JAVA, [MISMATCH]),
    ("upload.php", b"GIF89a<?php", [MISMATCH]),
    ("report.pdf.exe", PE, [DOUBLE, COMPILED]),
    ("report.pdf   .exe ", PE, [DOUBLE, COMPILED]),
    ("photo.jpg.vbs", b"x = 1", [DOUBLE]),
    ("photo.jpg.scr", b"x", [DOUBLE]),
    ("invoice.pdf.cmd", b"x", [DOUBLE]),
    ("export.csv.exe", b"x", [DOUBLE]),
    ("build.zip.ps1", b"x", [SCRIPT_NAME]),
    ("export.csv.cmd", b"x", [SCRIPT_NAME]),
    ("unpack.rar.bat", b"x", [SCRIPT_NAME]),
    ("invoice.pdf", b"\xef\xbb\xbf\n<!DOCTYPE html><p>", [MISMATCH]),
    ("files.zip", b"<HTML>", [MISMATCH]),
    ("invoice\u202efdp.exe", PE, [REORDERED, COMPILED]),
    ("invoice\u2067fdp.js", b"x", [REORDERED]),
])
def test_mismatch(path, data, expected):
    log = look((path, data))
    assert rules(log) == expected
    assert log.checked == {"signature": 1, "malware": 1}


@pytest.mark.parametrize("path, data", [
    *((f"a.{ext}", ZIP) for ext in "zip docx xlsx pptx odt epub jar war whl apk nupkg vsix xpi kra doc".split()),
    ("a.doc", OLE), ("locked.docx", OLE), ("Thumbs.db", OLE),
    ("a.tgz", GZIP), ("a.zip", TAR), ("App.class", JAVA), ("app.jar", b"#!/bin/bash\n" + ZIP),
    ("a.jpg", PNG), ("a.jpg", WEBP), ("a.gif", b"\0\0\0\x18ftypmp42"), ("favicon.ico", PNG),
    ("a.svg", PNG), ("a.svg", b"<svg/>"), ("clip.ts", b"G" + bytes(200)), ("a.ts", b"export {}"),
    ("a.dat", ZIP), ("a.bin", GZIP), ("LICENSE", ZIP), ("a.unknown", PDF), (".png", PNG), ("a.ai", PDF),
    ("a.ttf", TTF), ("a.otf", b"OTTO\0\x0c"), ("a.woff", b"wOFF\0\x01\0\0"),
    ("site.yml", b"#!/usr/bin/env ansible-playbook\n"), ("run.py", b"#!/usr/bin/env python\n"),
    ("a.txt", b"MZ is how a program starts" + b"." * 60), ("b.txt", b"BMW is a car maker"), ("c.txt", b"ID3 tags"),
    ("d.md", b"#! not a script"), ("e.csv", b"OTTO,1"), ("f.txt", b"\xff\xfea\0"), ("g.txt", b"II*"),
    ("a.png", b"not an image"), ("a.png", b"<!doctype html>"), ("a.xls", b"<html>"), ("a.md", b"<html>"),
    ("a.pdf", b"missing"), ("\u05d0\u200f.txt", b"x"), ("\u202aa.txt", b"x"), ("jquery.min.js", b"x"), ("module.wasm", b"\0asm\x01\0\0\0"),
    ("drawing.scr", b"LINE 0,0 1,1"), ("a.pdf.txt", b"x"), ("archive.zip.sh", b"x"),
])
def test_ordinary_files_are_checked_and_not_reported(path, data):
    log = look((path, data))
    assert rules(log) == []
    assert log.checked == {"signature": 1, "malware": 1}


def test_many_programs_become_one_finding():
    files = [(f"lib/p{i}.dll", PE) for i in range(200)]
    log = look(*files, ("lib/x.so.1", ELF), ("a.node", ELF), ("setup.msi", OLE))
    assert rules(log) == [COMPILED]
    hit = log.hits[0]
    assert hit.message.startswith("The repository contains 203 compiled programs (200 .dll, 1 with another extension, 1 .node, 1 .msi).")
    assert hit.path == "lib/p0.dll"
    assert hit.details["count"] == 203 and len(hit.details["files"]) == 50
    assert log.checked["malware"] == 203


def test_one_program_inside_an_archive():
    log = look(("dist/a.whl", PE), member="pkg/core.pyd")
    assert rules(log) == [COMPILED]
    assert "contains 1 compiled program (1 .pyd)" in log.hits[0].message
    assert log.hits[0].details["files"] == ["dist/a.whl > pkg/core.pyd"]


@pytest.mark.parametrize("path, data, strong", [
    ("fun.scr", PE, True),
    ("fun.pif", PE, True),
    ("page.hta", b"<html>", False),
    ("Tool.lnk", LNK, False),
    ("Tool.lnk", LNK + "PowerShell -x".encode("utf-16-le"), True),
])
def test_risky_file_types(path, data, strong):
    assert rules(look((path, data))) == [("malware", "risky-file-type", strong)]


def test_shortcut_with_another_extension():
    assert rules(look(("a.pdf", LNK))) == [DISGUISED, ("malware", "risky-file-type", False)]


def test_git_lfs_pointer_is_a_gap():
    log = look(("setup.exe", b"version https://git-lfs.github.com/spec/v1\noid sha256:0\nsize 9\n"))
    assert not log.hits and not log.checked
    assert {k: v["count"] for k, v in log.gaps.items()} == {"signature": 1, "malware": 1}


def test_empty_file_is_ignored():
    log = look(("empty.exe", b""))
    assert not log.hits and not log.checked and not log.gaps


def test_text_files_cost_almost_nothing():
    blob, log = Blob("src/a.py", b"import os\n" * 100_000), Log()
    began = time.perf_counter()
    for _ in range(10_000):
        inspect(blob, log, Budget(0), lambda b: None)
    assert time.perf_counter() - began < 1
