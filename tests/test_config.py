"""limits.toml: optional, and never able to switch the protection off or to break the program."""

import dataclasses
from pathlib import Path
from types import SimpleNamespace

import pytest

from repodoctor import __main__ as main
from repodoctor import config, limits


@pytest.fixture(autouse=True)
def restore(monkeypatch):
    for name, value in vars(limits).items():
        if name.isupper():
            monkeypatch.setattr(limits, name, value)


@pytest.fixture
def load(tmp_path):
    def go(text: str | bytes):
        path = tmp_path / "limits.toml"
        path.write_bytes(text if isinstance(text, bytes) else text.encode())
        config.load(path)

    return go


def values() -> dict:
    return {name: value for name, value in vars(limits).items() if name.isupper()}


def test_no_file_means_defaults(tmp_path):
    before = values()
    config.load(tmp_path / "limits.toml")
    assert values() == before and not list(tmp_path.iterdir())
    assert config.current() == {
        "download_mb": 250, "file_mb": 50, "unpacked_mb": 500, "archive_depth": 3, "archive_entries": 20_000,
        "files": 50_000, "folder_depth": 64, "cpu_seconds": 900, "memory_mb": 3072, "free_disk_mb": 1024,
        "scan_seconds": 300,
    }


@pytest.mark.parametrize("end", ["low", "high"])
def test_every_setting_reaches_its_limit(load, end):
    wanted = {name: low if end == "low" else high for name, (_, _, low, high) in config.SETTINGS.items()}
    load("".join(f"{name} = {value}\n" for name, value in wanted.items()))
    assert config.current() == wanted
    for name, (attribute, factor, _, _) in config.SETTINGS.items():
        assert getattr(limits, attribute) == wanted[name] * factor


@pytest.mark.parametrize("seconds", [240, 300, 1000, 1800])
def test_timeouts_never_contradict_each_other(load, seconds):
    load(f"scan_seconds = {seconds}")
    assert limits.FETCH_TIMEOUT + limits.SAFETY_TIMEOUT + limits.FINALIZE_RESERVE < limits.SCAN_DEADLINE
    assert max(limits.CHECK_TIMEOUTS.values()) + limits.FINALIZE_RESERVE < limits.SCAN_DEADLINE
    assert limits.FINALIZE_RESERVE >= 20
    if seconds == 1000:
        assert (limits.FETCH_TIMEOUT, limits.CHECK_TIMEOUTS["ruff"], limits.FINALIZE_RESERVE) == (500, 200, 66)


def test_byte_order_mark_is_accepted(load):
    load(b"\xef\xbb\xbfarchive_depth = 2")
    assert limits.SAFETY_MAX_ARCHIVE_DEPTH == 2


BAD = [(f"{name} = {value}", f"{name} in limits.toml must be a whole number from {low} to {high}.")
       for name, (_, _, low, high) in config.SETTINGS.items() for value in (low - 1, high + 1)]
BAD += [(f"archive_depth = {value}", "archive_depth in limits.toml must be a whole number from 1 to 10.")
        for value in ("true", "2.0", '"2"', "inf", "[2]", "-1")]


@pytest.mark.parametrize(("text", "message"), BAD)
def test_bad_values_change_nothing(load, text, message):
    before = values()
    with pytest.raises(config.Invalid) as error:
        load(("" if text.startswith("files ") else "files = 2000\n") + text)
    assert str(error.value) == message
    assert values() == before


@pytest.mark.parametrize(("text", "words"), [
    ("MAX_CPU = 200", "unknown setting 'MAX_CPU'"),
    ("[limits]\nfiles = 2000", "unknown setting 'limits'"),
    ("files = ", "not valid TOML"),
    ("files = 2000\nfiles = 3000", "not valid TOML"),
    (b"\xff\xfef\0", "not valid TOML in UTF-8."),
])
def test_bad_files(load, text, words):
    with pytest.raises(config.Invalid, match=words) as error:
        load(text)
    assert "\n" not in str(error.value)


def test_start_stops_before_the_port_is_opened(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(main.socket, "create_server", lambda *_: pytest.fail("the port was opened"))
    (tmp_path / ".repodoctor").mkdir()
    (tmp_path / ".repodoctor" / "limits.toml").write_text("files = 0")
    assert main.main() == 1
    assert capsys.readouterr().err == (
        "RepoDoctor cannot start: files in limits.toml must be a whole number from 1000 to 200000.\n")


def test_a_second_click_on_the_icon_only_opens_the_page(tmp_path, monkeypatch, capsys):
    opened = []
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(main.webbrowser, "open", lambda page: opened.append(page) or True)
    (tmp_path / ".repodoctor").mkdir()
    with open(tmp_path / ".repodoctor" / "lock", "a+b") as running:
        main.msvcrt.locking(running.fileno(), main.msvcrt.LK_NBLCK, 1)
        monkeypatch.setattr(main.sys, "argv", ["repodoctor", "--open"])
        assert main.main() == 0 and opened == ["http://127.0.0.1:8765"]
        monkeypatch.setattr(main.sys, "argv", ["repodoctor"])
        assert main.main() == 1 and len(opened) == 1 and "already running" in capsys.readouterr().err


def test_only_the_clamav_from_the_installer_is_updated(tmp_path, monkeypatch, capsys):
    calls, code = [], 0
    monkeypatch.setattr(main, "PROGRAMS", tmp_path)
    monkeypatch.setattr(main, "CLAMAV", tmp_path / "clamav")
    monkeypatch.setattr(main.process, "run", lambda argv, **_: calls.append(argv) or SimpleNamespace(exit_code=code))
    (tmp_path / "clamav").mkdir()
    for name in ("freshclam.exe", "clamscan.exe"):
        (tmp_path / "clamav" / name).touch()
    main._update_signatures()  # not completely unpacked
    assert not calls and main.find_tools().clamscan != tmp_path / "clamav" / "clamscan.exe"
    (tmp_path / "clamav.ok").touch()
    main._update_signatures()
    assert len(calls) == 1 and f"--datadir={tmp_path / 'clamav' / 'database'}" in calls[0]
    assert "could not" not in capsys.readouterr().out
    code = None  # it took too long
    main._update_signatures()
    assert "could not be updated" in capsys.readouterr().out
    monkeypatch.setattr(main.process, "run", lambda *_, **__: open(tmp_path / "missing"))
    main._update_signatures()
    assert "could not be updated" in capsys.readouterr().out
    assert main.find_tools().clamscan == tmp_path / "clamav" / "clamscan.exe"


def test_clamav_is_found_where_it_was_unpacked(tmp_path, monkeypatch):
    monkeypatch.setattr(main.shutil, "which", lambda _: None)
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    monkeypatch.setenv("ProgramFiles", str(tmp_path / "programs"))
    assert dataclasses.asdict(main.find_tools())["clamscan"] is None
    for folder in (tmp_path / "home" / "clamav", tmp_path / "programs" / "ClamAV"):
        folder.mkdir(parents=True)
        (folder / "clamscan.exe").touch()
        assert main.find_tools().clamscan == folder / "clamscan.exe"
