"""The only route from what a tool said to what may be stored, logged or shown.

finalize() is the only place that builds a SafeFinding, and storage accepts nothing else.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from . import fingerprint, limits
from .checks import gitleaks
from .models import SEVERITIES, USABLE, CheckResult, Inventory, RawFinding

HIDDEN = "[withheld: possible secret]"
HIDDEN_LINE = "[line withheld: possible secret]"

# Well-known credential shapes. This only hides text; it never creates a finding.
_TOKEN = re.compile("|".join((
    r"(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}",
    r"gh[pousr]_[A-Za-z0-9]{20,}", r"github_pat_\w{20,}", r"glpat-[\w-]{20,}",
    r"shp(?:at|ca|pa|ss)_[A-Fa-f0-9]{32}",
    r"xox[a-z]-[\w-]{10,}", r"sk-[\w-]{20,}", r"[rs]k_(?:live|test)_\w{10,}",
    r"AIza[\w-]{30,}", r"npm_[A-Za-z0-9]{30,}", r"hf_[A-Za-z0-9]{30,}", r"pypi-[\w-]{40,}",
    r"SG\.[\w-]{16,}\.[\w-]{16,}", r"eyJ[\w-]{10,500}\.[\w-]{10,}(?:\.[\w-]*)?",
    r"-----BEGIN [A-Z ]*PRIVATE KEY[A-Z ]*-----",
    r"(?<=://)[^/\s:@]*:[^/\s@]+(?=@)", r"(?:(?<=http://)|(?<=https://))[^/\s\"'<>@]+(?=@)",
)))
_NAME = r"passw(?:or)?d|passwd|pwd|passphrase|secret|token|credential|api[\s_-]?key|access[_-]?key|private[_-]?key"
_SECRET_NAME = re.compile(_NAME, re.I)
_ASSIGNED_TEXT = re.compile(rf"(?:{_NAME})[\w-]{{0,100}}[\"']?\s{{0,20}}[=:]\s{{0,20}}[\"']?[^\s\"'&]{{6,}}", re.I)
_CONFIG_FILE = re.compile(r"(^|/)\.env[^/]*$|\.(env|ya?ml|toml|ini|cfg|conf|json|properties|tf|tfvars|xml)$", re.I)
# The part of a link that carries data: ?anything or #name=value, up to a bracket that the link did not open
_LINK_DATA = re.compile(
    r"(\?(?=[\w%&=])|#(?=[^\s?#\"<>()]*=))(?:[^\s\"<>()\[\]]|\([^\s()]*\)|\[[^\s\[\]]*\])+"
)
_INVISIBLE = re.compile(
    "[\x00-\x08\x0b-\x1f\x7f-\x9f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff\ufff9-\ufffb]"
)
_PROOF = object()


@dataclass(frozen=True)
class SafeFinding:
    check: str
    category: str
    rule_id: str
    title: str
    severity: str
    confidence: str
    path: str | None
    link_ok: bool  # False when the path was altered, so a link to GitHub would be wrong or unsafe
    start_line: int | None
    end_line: int | None
    message: str
    remediation: str
    help_url: str | None
    excerpt: list[dict] | None  # {"n": line number, "t": text, "f": flagged}
    excerpt_reason: str | None
    details: dict
    detections: list[dict]
    group_key: str
    fingerprint: str | None
    proof: object = field(repr=False, compare=False)

    def __post_init__(self) -> None:
        if self.proof is not _PROOF:
            raise TypeError("only redact.finalize() may build a SafeFinding")


def visible(text: str) -> str:
    """Show control, zero-width and text-direction characters instead of letting them act."""
    return _INVISIBLE.sub(lambda m: f"\\u{ord(m[0]):04x}", text.replace("\t", "    "))


class Cleaner:
    """Removes known secret values and secret-shaped text from any string."""

    def __init__(self, values: Iterable[str] = (), free_text: bool = True):
        # Shorter values, and passwords such as "secret", are ordinary words in other places.
        self.values = {v for v in values if len(v) >= 6 and not _SECRET_NAME.fullmatch(v)}
        self.starts: dict[str, list[str]] = {}  # by first six characters: there can be thousands of values
        for v in self.values:
            self.starts.setdefault(v[:6], []).append(v)
        self.free_text = free_text  # False when the secret check could not tell us every value

    def finds(self, text: str) -> bool:
        return any(v in text for v in self.values) or _TOKEN.search(text) is not None

    def text(self, value: object, cap: int = limits.MAX_TEXT) -> str:
        text = str(value)
        spans = [m.span() for p in (_TOKEN, _ASSIGNED_TEXT) for m in p.finditer(text)]
        for i in range(len(text) - 5):
            spans += [(i, i + len(v)) for v in self.starts.get(text[i:i + 6], ()) if text.startswith(v, i)]
        # Replacing one by one would leave the rest of a value that overlaps another.
        parts, end = [], 0
        for start, stop in sorted(spans):
            if start >= end:
                parts += [text[end:start], HIDDEN]
            end = max(end, stop)
        text = visible("".join(parts) + text[end:])
        return text if len(text) <= cap else text[: cap - 1] + "…"

    def data(self, value: object) -> object:
        """The same for JSON-like values, keys included."""
        if isinstance(value, dict):
            return {
                self.text(k, 100): "" if k == "description" and not self.free_text else self.data(v)
                for k, v in value.items()
            }
        if isinstance(value, (list, tuple)):
            return [self.data(v) for v in value]
        return value if value is None or isinstance(value, (bool, int, float)) else self.text(value)


def looks_secret(text: str) -> bool:
    return _TOKEN.search(text) is not None or _ASSIGNED_TEXT.search(text) is not None


def plain_target(target: str) -> str:
    """A link target without credentials, query or fragment."""
    try:
        parts = urlsplit(target)
        host = f"{parts.scheme}://{parts.netloc.rpartition('@')[2]}" if parts.netloc else ""
        return host + parts.path
    except ValueError:
        return target.partition("?")[0].partition("#")[0].rpartition("@")[2]


_CLOSING = {"(": ")", "[": "]", "{": "}"}


def _open_literal(value: str) -> str | None:
    """The delimiter of a multi-line string that starts on this line and does not end on it."""
    return next((q for q in ('"""', "'''", "`") if value.count(q) % 2), None)


def _assigns_secret(line: str, config_file: bool) -> tuple[bool, str | None]:
    """(hide this line, what follows): "" when the value goes on on the next line, or the delimiter
    that ends a multi-line value, or None."""
    if not (name := _SECRET_NAME.search(line)):
        return False, None
    rest = line[name.end():]
    if config_file and (first := re.search(r"[=:]", rest)):
        value = rest[first.end():].strip(" \t=>:")
        return bool(value), None if value.strip("|>-") else ""
    # "=" before ":", because ":" may only introduce a type: password: str = "..."
    _, operator, value = rest.partition("=" if "=" in rest else ":")
    value = value.strip(" \t=>:")
    if not operator:
        return False, None
    if opened := _open_literal(value):
        return True, opened
    if value in _CLOSING:
        return False, _CLOSING[value]
    return any(q in value for q in "\"'`"), "" if not value or value.endswith(("+", "\\")) else None


class _File:
    """One source file as lines, with the lines that must not be shown."""

    def __init__(self, root: Path, path: str, secret_lines: set[int], cleaner: Cleaner):
        self.reason: str | None = None
        self.lines: list[str] = []
        self.hidden = set(secret_lines)
        try:
            text = (root / path).read_bytes().decode("utf-8", "replace")
        except OSError:
            self.reason = "The file could not be read again."
            return
        text = text.removeprefix("\ufeff").replace("\r\n", "\n")
        if any(c in text for c in "\r\u2028\u2029"):
            # Tools disagree about what counts as a line here, so a withheld line could be missed.
            self.reason = "The file uses unusual line endings, so line numbers cannot be trusted."
            return
        self.lines = text.removesuffix("\n").split("\n")
        cleaner = Cleaner(v for v in cleaner.values if v in text)  # few lines, many values: keep this fast
        config_file = _CONFIG_FILE.search(path) is not None
        follows: str | None = None
        for n, line in enumerate(self.lines, 1):
            if follows:  # inside a multi-line value
                self.hidden.add(n)
                if follows in line:
                    follows = None
                continue
            expected, (here, follows) = follows == "", _assigns_secret(line, config_file)
            if expected:
                follows = follows or _open_literal(line) or ("" if line.rstrip().endswith(("+", "\\")) else None)
            if here or expected or cleaner.finds(line):
                self.hidden.add(n)
        document = path.lower().endswith((".md", ".markdown", ".mdown", ".mkd", ".html"))
        self.shown = [
            HIDDEN_LINE if n in self.hidden
            else visible(_LINK_DATA.sub(r"\1[withheld]", line) if document else line)
            for n, line in enumerate(self.lines, 1)
        ]

    def excerpt(self, start: int, end: int) -> list[dict]:
        last = min(end, start + limits.EXCERPT_LINES - 1)
        first_shown = max(1, start - limits.EXCERPT_CONTEXT)
        last_shown = min(len(self.lines), last + limits.EXCERPT_CONTEXT)
        cap = limits.EXCERPT_LINE_CHARS
        return [
            {"n": n, "t": t if len(t) <= cap else t[: cap - 1] + "…", "f": start <= n <= last}
            for n in range(first_shown, last_shown + 1)
            for t in (self.shown[n - 1],)
        ]


@dataclass(frozen=True)
class Redacted:
    findings: list[SafeFinding]
    comparable: bool  # False when excerpts were withheld for the whole scan
    clean: Cleaner


def finalize(
    results: dict[str, CheckResult],
    about: dict[str, dict],  # check key -> {"category", "tool", "version"}
    root: Path,
    inventory: Inventory,
    tick: Callable[[], None] = lambda: None,
) -> Redacted:
    """Turn every raw finding into a safe one. `tick` is called often, and may raise to stop."""
    secret = results.get("gitleaks")
    # Without a trustworthy secret check nobody knows which lines are unsafe, so show none.
    trusted = secret is not None and secret.status in USABLE and secret.lines_trusted
    secret_lines: dict[str, set[int]] = {}
    for f in secret.findings if secret else ():
        if f.path is not None and f.start_line is not None:
            secret_lines.setdefault(f.path, set()).update(range(f.start_line, (f.end_line or f.start_line) + 1))
    # Without that check, names (paths, packages, versions) are still cleaned by shape and stored, because a
    # report without them is useless. Text that people write freely is withheld: excerpts, messages, descriptions.
    clean = Cleaner((v for f in (secret.findings if secret else ()) for v in f.values), free_text=trusted)
    safe: list[SafeFinding] = []
    for key, result in results.items():
        safe += _check(key, result, about[key], root, inventory, trusted, secret_lines, clean, tick)
    return Redacted(safe, trusted, clean)


def _rank(f: RawFinding) -> tuple:
    return SEVERITIES.index(f.severity), f.rule_id, f.path or "", f.start_line or 0


def _check(key, result, about, root, inventory, trusted, secret_lines, clean, tick) -> list[SafeFinding]:
    kept = sorted(result.findings, key=_rank)[: limits.MAX_FINDINGS_PER_CHECK]
    kept.sort(key=lambda f: (f.path or "", f.start_line or 0, f.rule_id))  # one file open at a time
    rows: list[dict] = []
    identity: list[tuple[str, str | None, str]] = []
    file: _File | None = None
    file_path: str | None = None
    for i, f in enumerate(kept):
        if i % 50 == 0:
            tick()
        path = None if f.path is None else clean.text(f.path, limits.MAX_TREE_PATH_BYTES)
        rule, title, message = clean.text(f.rule_id), clean.text(f.title), clean.text(_message(f))
        excerpt, why, context = None, None, ""
        start, end = f.start_line, f.end_line or f.start_line
        entry = inventory.by_path.get(f.path) if f.path else None
        if start is None or end is None or end < start:
            pass  # this kind of finding has no source lines
        elif not trusted:
            why = "The secret check did not finish, so it is not known which lines are safe to show."
        elif entry is None or not entry.written:
            why = "This file was not written to disk."
        elif gitleaks.skips(f.path):
            why = "The secret check does not read this file, so it is not known which lines are safe to show."
        else:
            if f.path != file_path:
                file_path, file = f.path, _File(root, f.path, secret_lines.get(f.path, set()), clean)
            if file.reason or start > len(file.lines):
                why = file.reason or "The line is past the end of the file."
            else:
                context = fingerprint.context(file.shown, start, end)
                flagged_hidden = not file.hidden.isdisjoint(range(start, end + 1))
                if f.is_secret:
                    why = "Lines that hold a possible secret are never stored."
                else:
                    excerpt = file.excerpt(start, end)
                    if flagged_hidden:
                        message = title
        if (why and not excerpt or not trusted) and not f.is_secret and not f.own_words:
            message = title
        if f.context is not None:
            context = clean.text(plain_target(f.context) if key == "links" else f.context)
        group = [key, rule, f.severity, *clean.data(f.group), *([f.remediation] if f.own_words else [])]
        identity.append((rule, path, context))
        rows.append(dict(
            check=key, category=about["category"], rule_id=rule, title=title, severity=f.severity,
            confidence=f.confidence, path=path, link_ok=path == f.path, start_line=start, end_line=end,
            message=message, remediation=clean.text(f.remediation), help_url=f.help_url if f.help_url and clean.text(f.help_url) == f.help_url else None,
            excerpt=excerpt, excerpt_reason=why, details=clean.data(f.details),
            detections=[{"tool": about["tool"], "version": about["version"], "rule": rule.partition(":")[2]}],
            group_key=hashlib.sha256(json.dumps(group).encode()).hexdigest()[:16],
        ))
    prints = fingerprint.assign(identity) if trusted else [None] * len(rows)
    return [SafeFinding(**row, fingerprint=p, proof=_PROOF) for row, p in zip(rows, prints, strict=True)]


def _message(f: RawFinding) -> str:
    # Link findings quote the target, which can carry a token in its query or fragment.
    if f.rule_id.startswith("links:") and f.context:
        return f.message.replace(f.context, plain_target(f.context))
    return f.message
