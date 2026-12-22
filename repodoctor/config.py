"""The optional file limits.toml, where the user can change some of the limits in limits.py."""

from __future__ import annotations

import tomllib
from pathlib import Path

from . import limits

# name -> (attribute in limits.py, factor, lowest, highest). The unit is the end of the name.
# The bounds keep the protection on and the program working:
# file_mb: everything the checks may read (MAX_LOCKFILE) must fit, and a file must fit in SAFETY_MEMORY.
# memory_mb and cpu_seconds: less stops ordinary checks. The safety gate has its own, SAFETY_MEMORY and SAFETY_CPU.
# scan_seconds: download, safety gate and FINALIZE_RESERVE must fit in it together.
SETTINGS = {
    "download_mb": ("FETCH_MAX_DISK", limits.MB, 10, 2048),
    "file_mb": ("SAFETY_MAX_FILE", limits.MB, 20, 100),
    "unpacked_mb": ("SAFETY_MAX_UNPACKED", limits.MB, 100, 2048),
    "archive_depth": ("SAFETY_MAX_ARCHIVE_DEPTH", 1, 1, 10),
    "archive_entries": ("SAFETY_MAX_ARCHIVE_ENTRIES", 1, 1000, 200_000),
    "files": ("MAX_TREE_ENTRIES", 1, 1000, 200_000),
    "folder_depth": ("SAFETY_MAX_FOLDER_DEPTH", 1, 10, 200),
    "cpu_seconds": ("MAX_CPU", 1, 120, 7200),
    "memory_mb": ("JOB_MEMORY", limits.MB, 1024, 16_384),
    "free_disk_mb": ("MIN_FREE_DISK", limits.MB, 512, 102_400),
    "scan_seconds": ("SCAN_DEADLINE", 1, 240, 1800),
}


class Invalid(ValueError):
    """The message is one sentence for the user."""


def load(path: Path) -> None:
    """Read the file, if there is one, and change limits.py. Changes nothing when anything is wrong."""
    try:
        values = tomllib.loads(path.read_text("utf-8-sig"))
    except FileNotFoundError:
        return
    except OSError:
        raise Invalid("limits.toml could not be read.") from None
    except ValueError as exc:
        why = f": {exc}" if isinstance(exc, tomllib.TOMLDecodeError) else " in UTF-8"
        raise Invalid(f"limits.toml is not valid TOML{why}.") from None
    for name, value in values.items():
        if name not in SETTINGS:
            raise Invalid(f"limits.toml has the unknown setting {name!r}. The settings are {', '.join(SETTINGS)}.")
        _, _, low, high = SETTINGS[name]
        if type(value) is not int or not low <= value <= high:  # bool is an int too
            raise Invalid(f"{name} in limits.toml must be a whole number from {low} to {high}.")
    for name, value in values.items():
        attribute, factor, _, _ = SETTINGS[name]
        if name == "scan_seconds":
            _scale_timeouts(value / limits.SCAN_DEADLINE)
        setattr(limits, attribute, value * factor)


def _scale_timeouts(by: float) -> None:
    """The steps of a scan keep their share of its time, so a download always leaves time for the checks.
    FINALIZE_RESERVE only grows: below 20 seconds a large report may not be finished."""
    limits.FINALIZE_RESERVE = max(limits.FINALIZE_RESERVE, int(limits.FINALIZE_RESERVE * by))
    limits.CHECK_TIMEOUTS = {key: int(seconds * by) for key, seconds in limits.CHECK_TIMEOUTS.items()}
    for name in ("FETCH_TIMEOUT", "SAFETY_TIMEOUT", "SAFETY_CPU"):
        setattr(limits, name, int(getattr(limits, name) * by))


def current() -> dict[str, int]:
    """The names and the values in use."""
    return {name: getattr(limits, attribute) // factor for name, (attribute, factor, _, _) in SETTINGS.items()}
