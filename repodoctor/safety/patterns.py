"""Looks for code that malware uses, with YARA-X and RepoDoctor's own rules in tools/safety.yar."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from . import SUSPICIOUS, Blob, Budget, Log, Visit

RULES = Path(__file__).resolve().parents[2] / "tools" / "safety.yar"
TIMEOUT = 10  # seconds for one file
MAX_MATCHES = 1000  # for one pattern in one file

# kind -> file extensions. A file without a kind, such as documentation, only meets the rules for any file.
KINDS = {
    "python": "py pyw pyx pth ipynb",
    "javascript": "js mjs cjs jsx ts mts cts tsx vue svelte html htm hta",
    "php": "php phtml php3 php4 php5 php7 php8 pht inc",
    "shell": "sh bash zsh ksh command mk",
    "powershell": "ps1 psm1 psd1",
    "batch": "bat cmd vbs vbe wsf",
    "other": "rb pl pm lua go rs java kt kts groovy gradle scala cs vb c h cc cpp hpp swift jsp jspx asp aspx ashx",
    "config": "json jsonc yml yaml toml ini conf cfg env service",
}
BY_EXTENSION = {extension: kind for kind, names in KINDS.items() for extension in names.split()}
SHELL_NAMES = ("dockerfile", "containerfile", "makefile", "gnumakefile", "jenkinsfile", "procfile")
PROGRAMS = {b"python": "python", b"node": "javascript", b"php": "php", b"pwsh": "powershell", b"sh": "shell",
            b"ruby": "other", b"perl": "other"}


def _kind(blob: Blob) -> str | None:
    if blob.name.startswith(SHELL_NAMES) or blob.path.lower().startswith(".github/workflows/"):
        return "shell"
    if kind := BY_EXTENSION.get(blob.name.rpartition(".")[2] if "." in blob.name else ""):
        return kind
    if blob.data.startswith(b"#!"):
        first = blob.data[:200].partition(b"\n")[0]
        return next((kind for program, kind in PROGRAMS.items() if program in first), None)
    return None


@lru_cache(maxsize=1)
def _scanner():
    """(the compiled rules, the errors of a scan), or None when the rules cannot be used."""
    try:
        import yara_x

        scanner = yara_x.Scanner(yara_x.compile(RULES.read_text("utf-8")))
        scanner.set_timeout(TIMEOUT)
        scanner.max_matches_per_pattern(MAX_MATCHES)
        return scanner, (yara_x.TimeoutError, yara_x.ScanError)
    except MemoryError:
        raise
    except Exception:
        return None


def inspect(blob: Blob, log: Log, budget: Budget, visit: Visit) -> None:
    loaded = _scanner()
    if loaded is None:
        log.gap("malware", "The malware rules could not be loaded.")
        return
    scanner, errors = loaded
    kind, data = _kind(blob), blob.data
    if kind and data[:2] in (b"\xff\xfe", b"\xfe\xff"):  # Windows scripts are often UTF-16
        data = data.decode("utf-16", "replace").encode("utf-8", "replace")
    try:
        rules = scanner.scan(data).matching_rules
    except errors as error:
        log.gap("malware", "The malware rules took too long on a file." if isinstance(error, errors[0])
                else "The malware rules could not read a file.")
        return
    log.checked["malware"] += 1
    for rule in rules:
        meta = dict(rule.metadata)
        scope = meta["scope"].split()
        if "any" in scope or kind in scope or ("code" in scope and kind not in (None, "config")):
            log.hit("malware", SUSPICIOUS,
                    rule.identifier.replace("_", "-"), meta["title"], meta["message"], meta["fix"], blob,
                    strong=meta["strong"])
