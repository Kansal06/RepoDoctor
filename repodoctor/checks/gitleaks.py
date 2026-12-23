"""Possible secrets in the current files, using Gitleaks with our own rules only.

Gitleaks does not say which files it read. Two fake secrets are planted before every run: if either
is not reported, the check fails. They also measure Gitleaks' column numbers, which are one too
high after line 1 in version 8.30.1; redaction depends on knowing exactly where a secret is.
"""

from __future__ import annotations

import base64
import re
import secrets
import tomllib
import warnings
from contextlib import suppress
from functools import cache

from .. import limits, process, rules, sarif
from ..models import CheckResult, Eligible, Inventory, Probe, RawFinding, Tools
from . import base

CONFIG = base.TOOLS_DIR / "gitleaks.toml"
_WARNING = re.compile(r"\b(WRN|ERR|FTL)\b(?!.*\bleaks found: \d+)")
_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_SCANNED = re.compile(r"scanned ~(\d+) bytes")
_WORDS = {
    "api": "API", "aws": "AWS", "gcp": "GCP", "github": "GitHub", "gitlab": "GitLab", "jwt": "JWT",
    "npm": "npm", "openai": "OpenAI", "pat": "personal access token", "pypi": "PyPI", "url": "URL",
    "oauth": "OAuth", "id": "ID", "pkcs12": "PKCS #12", "sendgrid": "SendGrid", "slack": "Slack",
    "google": "Google", "stripe": "Stripe", "azure": "Azure", "anthropic": "Anthropic",
}
_REMEDIATION = (
    "If this is a real credential, revoke it and create a new one first. Then remove it from the code. "
    "Deleting it is not enough, because Git history keeps it."
)


@cache
def _config() -> tuple[list[re.Pattern], dict[str, dict]]:
    data = tomllib.loads(CONFIG.read_text("utf-8"))
    return [re.compile(p) for p in data["allowlist"]["paths"]], {r["id"]: r for r in data["rules"]}


def skips(path: str) -> bool:
    """The rules make Gitleaks ignore this file, so nobody has looked for secrets in it."""
    return any(p.search(path) for p in _config()[0])


@cache
def _pattern(rule: str) -> re.Pattern | None:
    """The rule's own pattern in Python, or None if there is none."""
    text = _config()[1].get(rule, {}).get("regex", "").replace(r"\z", r"\Z")
    # Python has no (?i) in the middle of a pattern. Ignoring case everywhere is fine: Gitleaks already matched.
    flags = re.I if "(?i)" in text else 0
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return re.compile(text.replace("(?i)", ""), flags) if text else None


def values(rule: str, match: str) -> tuple[str, ...]:
    """What to withhold everywhere. Gitleaks reports the whole match, such as api_key = "VALUE", but the
    value alone may appear in other places."""
    pattern, found = _pattern(rule), {match}
    # Gitleaks also looks inside base64. The secret is then the decoded text.
    # shortcut: one level of base64 only; add hex and percent encoding if such secrets turn up elsewhere.
    found |= set(filter(None, map(_decoded, re.findall(r"[\w+/-]{16,}={0,2}", match))))
    matches = [m for text in found if pattern and (m := pattern.search(text))]
    for m in matches:
        group = _config()[1][rule].get("secretGroup") or next((i for i, g in enumerate(m.groups(), 1) if g), 0)
        found.add(m[group])
        if rule == "curl-auth-user":
            found.add(m[group].partition(":")[2])  # the password without the user name
    if not matches:  # every long piece after the first operator
        found |= {p for p in re.split(r"[\s\"'`=:,;<>(){}\[\]]+", re.split(r"[=:,(]", match, maxsplit=1)[-1]) if len(p) >= 8}
    # Short pieces of a multi-line secret are ordinary words, so only long lines count.
    return tuple(v for text in found if text for lines in [text.splitlines()] for part in lines
                 if len(v := part.strip().strip("\"'`")) >= (6 if len(lines) == 1 else 16))


def _decoded(text: str) -> str | None:
    body = text.rstrip("=").replace("-", "+").replace("_", "/")
    try:
        return base64.b64decode(body + "=" * (-len(body) % 4)).decode()
    except ValueError:
        return None


def fake_key() -> str:
    # Gitleaks ignores keys with too little variety, so ask for 12 different characters out of 16.
    while True:
        body = "".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16))
        if len(set(body)) >= 12:
            return "AK" + "IA" + body


class GitleaksCheck:
    key = "gitleaks"
    category = "Security"
    label = "Secrets"
    tool = "Gitleaks"
    nothing = "There are no text files that the secret rules cover."

    def __init__(self, tools: Tools) -> None:
        self.exe = tools.gitleaks

    def eligible(self, inventory: Inventory) -> Eligible:
        return inventory.select(lambda p: not skips(p), generated=True)

    def probe(self, cancel: process.Cancel | None = None) -> Probe:
        return base.tool_version(self.exe, "version", name=self.tool, cancel=cancel)

    def run(self, ctx: base.Context) -> CheckResult:
        total = ctx.eligible.total
        planted, first, second = f"rd-{secrets.token_hex(8)}.txt", fake_key(), fake_key()
        fake = f'a = "{first}"\n  b = "{second}"\n'.encode()
        (ctx.root / planted).write_bytes(fake)
        report_path = ctx.scratch / "gitleaks.sarif"
        done = process.run(
            [self.exe, "dir", ".", "--config", CONFIG, "--redact=100", "--exit-code", "42",
             "--ignore-gitleaks-allow", "--no-banner", "--no-color", "--log-level", "info",
             "--report-format", "sarif", "--report-path", report_path],
            cwd=ctx.root, env=ctx.env, out_dir=ctx.scratch, name="gitleaks", cancel=ctx.cancel,
            watch=lambda: report_path.exists() and report_path.stat().st_size > limits.OUTPUT_CAP,
        )
        with suppress(OSError):  # the Fix button runs this check twice in the same folder
            (ctx.root / planted).unlink()
        if stopped := base.not_exited(done, total):
            return stopped
        if done.exit_code not in (0, 42):
            return base.failed("tool_error", "Gitleaks stopped with an error.", eligible=total, exit_code=done.exit_code)
        try:
            report = sarif.parse(report_path, ctx.root, [*ctx.eligible.paths, planted], literal_paths=True)
        except (OSError, ValueError):
            return base.failed("invalid_output", "Gitleaks returned a report that could not be read.",
                               eligible=total, exit_code=done.exit_code)
        seen = {r.start_line: (r.start_column, r.end_column) for r in report.results if r.path == planted}
        if done.exit_code == 0 or not {1, 2} <= seen.keys():
            return base.failed("self_test_failed", "Gitleaks missed a fake secret that RepoDoctor planted, "
                               "so its result cannot be trusted.", eligible=total, exit_code=done.exit_code)
        shift = {line: _shift(seen[line], start) for line, start in ((1, 6), (2, 8))}

        _, about = _config()
        findings, sources = {}, {}
        unknown_place = None in shift.values()
        for r in report.results:
            if r.path == planted:
                continue
            if r.path not in sources:
                sources[r.path] = (ctx.root / r.path).read_bytes().split(b"\n")
            place = _place(r, shift, sources[r.path])
            unknown_place |= place is None
            end_line, match = place or (r.end_line, "")
            severity, confidence = rules.secret(r.rule_id, r.path)
            found = values(r.rule_id, match)
            # Gitleaks repeats a secret when it decodes a part of it. The same rule at the same place is one problem.
            key = (r.rule_id, r.path, r.start_line, r.start_column)
            if same := findings.get(key):
                end_line, found = max(end_line or 0, same.end_line or 0) or None, (*same.values, *found)
            findings[key] = RawFinding(
                rule_id=f"gitleaks:{r.rule_id}", title=title(r.rule_id), severity=severity,
                confidence=confidence, message=about.get(r.rule_id, {}).get("description") or "This text matches a secret pattern.",
                remediation=_REMEDIATION, path=r.path, start_line=r.start_line, end_line=end_line,
                is_secret=True, values=found,
            )
        problem = None
        if report.outside or report.tool_errors or warned(done.stderr):
            problem = ("tool_warning", "Gitleaks reported a problem while reading files.")
        elif not (scanned := _SCANNED.search(_log(done.stderr))):
            problem = ("coverage_unverified", "Gitleaks did not say how much it read.")
        elif int(scanned[1]) != len(fake) + sum(ctx.inventory.by_path[p].size for p in ctx.eligible.paths):
            problem = ("coverage_unverified", "The amount of text Gitleaks read does not match the files.")
        result = base.conclude(
            ctx.eligible, None if problem else len(ctx.eligible.paths), list(findings.values()), problem=problem, exit_code=done.exit_code,
            notes=[
                "This is about the current files. Another check reads the old versions. Archives are not read.",
                "Lockfiles, images, fonts and some vendored files are skipped by the rules.",
                "Gitleaks does not list the files it reads. RepoDoctor checks each run with planted fake secrets "
                "and the amount of text read.",
                "A secret in a format that Gitleaks does not know can be missed.",
            ],
        )
        result.lines_trusted = problem is None and not unknown_place
        return result


def _log(path) -> str:
    return _ANSI.sub("", path.read_text("utf-8", "replace"))


def warned(log) -> bool:
    """Whether Gitleaks complained about anything but the secrets it found."""
    return _WARNING.search(_log(log)) is not None


def _place(r: sarif.SarifResult, shift: dict[int, int | None], lines: list[bytes]) -> tuple[int, str] | None:
    """(last line, matched text) of a result, or None if its position cannot be trusted."""
    if None in shift.values() or not r.start_line or not r.start_column or r.start_line > len(lines):
        return None
    first = r.start_column - shift[min(r.start_line, 2)]
    if r.end_line and r.end_column and r.end_line >= r.start_line:
        last_line, last = r.end_line, r.end_column - shift[min(r.end_line, 2)]
    else:  # Gitleaks 8.30.1 gives no end when a multi-line secret stops at the end of the file
        last_line = len(lines) - (lines[-1] == b"" and r.start_line < len(lines))
        last = len(lines[last_line - 1])
    if first < 1 or last_line > len(lines) or last > len(lines[last_line - 1]) or (last_line == r.start_line and last < first):
        return None
    part = lines[r.start_line - 1:last_line]
    part[-1] = part[-1][:last]
    part[0] = part[0][first - 1:]
    return last_line, b"\n".join(part).decode("utf-8", "replace")


def _shift(columns: tuple[int | None, int | None], start: int) -> int | None:
    """How far Gitleaks' columns are from the planted key's real ones, or None if they make no sense."""
    if None in columns:
        return None
    shift = columns[0] - start
    return shift if columns[1] - (start + 19) == shift and abs(shift) <= 2 else None


def title(rule: str) -> str:
    return "Possible " + " ".join(_WORDS.get(w, w) for w in rule.split("-"))
