"""The only place that decides severity. Bump VERSION whenever a rule or a severity changes."""

from __future__ import annotations

import re

VERSION = "4"

# Unused or redundant code. Every other Ruff, ESLint or PMD rule we enable is a likely bug: medium.
_LOW_RUFF = {
    "F401", "F504", "F522", "F523", "F541", "F811", "F841", "F842",
    "S113", "S324", "B005", "B007", "B009", "B010", "B011", "B013", "B014", "B018", "B904", "B905",
}
_LOW_ESLINT = {
    "@typescript-eslint/no-unused-vars", "no-empty", "no-extra-boolean-cast", "no-regex-spaces",
    "no-shadow-restricted-names", "no-unused-labels", "no-unused-private-class-members",
    "no-useless-assignment", "no-useless-catch", "no-useless-escape", "preserve-caught-error",
}
_LOW_PMD = {
    "EmptyCatchBlock", "EmptyControlStatement", "PreserveStackTrace", "UnnecessaryBooleanAssertion", "UnnecessaryImport",
    "UnusedLabel", "UnusedLocalVariable", "UnusedPrivateField", "UnusedPrivateMethod",
}
# Code that an attacker may be able to misuse
_SECURITY = re.compile(
    r"ruff:S\d+|eslint:(no-eval|no-implied-eval|no-new-func|repodoctor/.+)"
    r"|pmd:(HardCodedCryptoKey|InsecureCryptoIv|SqlInjection|CommandInjection)")
_FIXED = {
    "readme:missing": "medium",
    "readme:section": "low",
    "links:missing-file": "low",
    "links:missing-anchor": "low",
}
_EXAMPLE_PATH = re.compile(
    r"(^|/)(tests?|__tests__|spec|specs|fixtures?|examples?|samples?|docs?|testdata|mocks?)(/|$)"
    r"|(^|/)(test_[^/]*|[^/]*[._-](test|spec|example|sample)(\.[^/]*)?)$",
    re.IGNORECASE,
)


def severity(rule_id: str) -> str:
    """Severity of a lint, README or link rule. Secrets and vulnerabilities have their own functions."""
    tool, _, rule = rule_id.partition(":")
    if tool == "ruff":
        return "low" if rule in _LOW_RUFF else "medium"
    if tool == "eslint":
        return "low" if rule in _LOW_ESLINT else "medium"
    if tool == "pmd":
        return "low" if rule in _LOW_PMD else "medium"
    return _FIXED[rule_id]


def security(rule_id: str) -> bool:
    return _SECURITY.fullmatch(rule_id) is not None


def left_out(rule_id: str, path: str) -> bool:
    """Tests and examples do unsafe things on purpose, with values that nobody else can change."""
    return security(rule_id) and _EXAMPLE_PATH.search(path) is not None


def secret(rule: str, path: str) -> tuple[str, str]:
    """(severity, confidence) of a Gitleaks rule. A pattern without a known provider is a guess."""
    if rule.startswith("generic-"):
        return "medium", "low" if _EXAMPLE_PATH.search(path) else "medium"
    if _EXAMPLE_PATH.search(path):
        return "medium", "low"
    return "critical", "high"


def old_secret(rule: str, path: str) -> tuple[str, str]:
    """The same for a secret that only old versions have. It may be revoked already, and nobody can tell from here."""
    return ("high", "medium") if secret(rule, path)[0] == "critical" else ("low", "low")


def safety(kind: str, strong: bool) -> str:
    """Severity of a result of the safety gate. A size limit is information, not a problem."""
    return {"threat": "critical", "suspicious": "high" if strong else "medium", "limit": "info"}[kind]


def why(rule_id: str, level: str) -> str:
    """Why this kind of problem matters, in one sentence."""
    tool = rule_id.partition(":")[0]
    if tool == "safety":
        return {
            "critical": "This was measured, or it matches a malware signature. Do not open this file before you have checked it.",
            "info": "RepoDoctor reached one of its limits here, so it did not read everything. This says nothing about intent.",
        }.get(level, "This often has an innocent reason. Check it before you use the repository.")
    if tool in ("ruff", "eslint", "pmd"):
        if rule_id in ("ruff:invalid-syntax", "eslint:syntax"):
            return "This file cannot run as it is, and the rest of it could not be checked."
        if security(rule_id):
            return "Someone may be able to misuse this if a value in it comes from a user, a file or the internet."
        if level == "low":
            return "This code is unused, redundant or unclear. It makes the file harder to read and can hide a mistake."
        return "This is likely a bug: the code can fail or do something other than intended."
    return {
        "gitleaks": "Anyone who can read this repository can use a real credential in it.",
        "history": "Anyone who can open this repository can also open its old versions, and use a real credential there.",
        "osv": "This version has a published security flaw. Whether it can be reached depends on how it is used.",
        "links": "Readers who follow this link end up on an error page or in the wrong place.",
        "readme": "People use the README to decide whether and how to use the project.",
    }[tool]


def cvss(score: float | None) -> str:
    if score is None:
        return "unrated"
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
