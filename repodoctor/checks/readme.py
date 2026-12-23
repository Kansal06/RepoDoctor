"""Check the README GitHub displays for the repository."""

import re
import unicodedata
from pathlib import Path

from markdown_it import MarkdownIt

from .. import rules
from ..inventory import language
from ..models import CheckResult, Eligible, Inventory, RawFinding
from . import base, child

_HEADINGS = {
    "purpose": r"purpose|about|overview|description|introduction|what (?:is|does)|why|features",
    "setup": r"setup|set up|installation|install(?:ing)?|get(?:ting)? started|quick ?start|prerequisites",
    "usage": r"usage|use|using|examples?|running|run|quick ?start",
    "license": r"licen[cs]e|licensing|copyright",
    "configuration": r"configuration|config|configure|configuring|settings|environment(?: variables)?",
}
_FIXES = {
    "purpose": "Explain what the project does near the top of the README.",
    "setup": "Add setup instructions to the README.",
    "usage": "Show how to use the project in the README.",
    "license": "Add a license section or a LICENSE file.",
    "configuration": "Describe the environment settings in the README.",
}
_MANIFESTS = {
    "package.json", "pyproject.toml", "setup.py", "setup.cfg", "requirements.txt", "pipfile",
    "cargo.toml", "go.mod", "pom.xml", "build.gradle", "build.gradle.kts", "composer.json", "gemfile",
}
# What GitHub can show as a README. readme.py or readme.png is an ordinary file.
_README = re.compile(
    r"readme(?:\..+)?\.(?:md|markdown|mdown|mkdn?|mdx|rst|txt|adoc|asciidoc|asc|org|textile|rdoc|pod|creole"
    r"|mediawiki|wiki)|readme"
)
LICENSE = re.compile(
    r"(?:un)?licen[cs]e(?:[-_.][^/]*)?|copying(?:\.[^/]*)?|[^/]+[-_]licen[cs]e(?:\.[^/]*)?|licenses/.+", re.I
)
_ENGLISH = {"the", "and", "for", "with", "this", "you", "from", "your", "that"}
_ENV = re.compile(  # the build tool sets the names in the lookahead, not the user
    rb"\b(?:(?:process|import\.meta|Deno|Bun)\.env\b(?!\.(?:NODE_ENV|MODE|DEV|PROD|SSR|BASE_URL)\b)|os\.(?:environ|getenv|Getenv|LookupEnv)\b"
    rb"|(?:getenv|System\.getenv|Environment\.GetEnvironmentVariable|env::var)\s*\(|ENV\[)"
)
_REASONS = {
    "format_not_supported": "RepoDoctor found a README but only checks sections in Markdown.",
    "language_not_supported": "RepoDoctor skipped the sections because the README does not appear to be in English.",
    "configuration_unknown": "Some files could not be checked for environment settings.",
}


def _sections(tokens) -> set[str] | None:
    found = set()
    letters = latin = 0
    words = []
    for i, block in enumerate(tokens):
        headings, prose = [], ""
        if block.type == "html_block":
            html = child.HTMLText()
            html.feed(block.content)
            html.close()
            headings, prose = html.headings, " ".join(html.prose)
            text = " ".join([*headings, prose])
        elif block.type == "inline":
            text = "".join(t.content for t in block.children if t.type in ("text", "code_inline"))
            if tokens[i - 1].type == "heading_open":
                headings = [text]
            elif tokens[i - 1].type == "paragraph_open" and (
                    block.level == 1 or block.level == 2 and tokens[i - 2].type == "blockquote_open"):
                prose = " ".join(t.content for t in block.children if t.type == "text")
        else:
            continue
        for char in text:
            if char.isalpha():
                letters += 1
                latin += "LATIN" in unicodedata.name(char, "")
        words += re.findall(r"[^\W\d_]+", text.casefold())
        # The introduction is the text before the first section.
        if block.map[0] < 20 and not found:
            prose = re.sub(r"(?:https?://|www\.)\S+", "", prose)
            if len(re.findall(r"[^\W\d_]+", prose)) >= 3:
                found.add("purpose")
        for heading in headings:
            heading = " ".join(re.findall(r"[a-z]+", heading.casefold()))
            for section, synonyms in _HEADINGS.items():
                if re.search(rf"\b(?:{synonyms})\b", heading):
                    found.add(section)
    foreign = len(words) >= 30 and sum(w in _ENGLISH for w in words) * 100 < len(words)
    return None if latin * 2 < letters or foreign else found


def _needs_settings(root: Path, job: dict, names: set[str]) -> bool | None:
    """Whether the program reads its settings from the environment. None when not every file could be read."""
    if names & {".env.example", ".env.sample", ".env.template", "example.env", "sample.env"}:
        return True
    gap = job["source_gap"]
    for source in job["sources"]:
        try:
            if _ENV.search((root / source).read_bytes()):
                return True
        except OSError:
            gap = True
    return None if gap else False


def analyse(root: Path, job: dict) -> dict:
    paths = job["paths"]
    result = {"analysed": [], "findings": [], "reason_code": None}
    if not paths:
        return result
    path = paths[0]
    if path == "":
        return {"analysed": paths, "findings": ["readme"], "reason_code": None}
    if not path.lower().endswith(child.MARKDOWN):
        result["reason_code"] = "format_not_supported"
        return result
    parsed = child.parse(root, path, MarkdownIt())
    if parsed is None:
        return result
    found = _sections(parsed)
    if found is None:
        result["reason_code"] = "language_not_supported"
        return result

    names = {p.rsplit("/", 1)[-1].casefold() for p in job["tree"]}
    required = {"purpose", "usage", "license"}
    if names & _MANIFESTS or any(n.endswith((".csproj", ".fsproj")) for n in names):
        required.add("setup")
    if any(LICENSE.fullmatch(p) and language(p) in (None, "HTML") for p in job["tree"]):
        found.add("license")
    # A sentence or a code block about the settings is enough. It does not need its own heading.
    if re.search(rb"(?i)\.env\b|environment variable", (root / path).read_bytes()):
        found.add("configuration")
    if "configuration" not in found:
        needed = _needs_settings(root, job, names)
        if needed:
            required.add("configuration")
        elif needed is None:
            result["reason_code"] = "configuration_unknown"
    if result["reason_code"] is None:
        result["analysed"] = paths
    result["findings"] = [s for s in _HEADINGS if s in required and s not in found]
    result["there"] = [s for s in _HEADINGS if s in required and s in found]
    return result


class ReadmeCheck(child.Builtin):
    key = "readme"
    label = "README"

    def inputs(self, inventory: Inventory) -> dict:
        extensions = (
            ".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".go", ".rs", ".rb", ".java",
            ".kt", ".cs", ".php", ".c", ".cpp",
        )
        sources = inventory.select(lambda p: p.lower().endswith(extensions))
        return {"sources": sources.paths, "source_gap": bool(sources.gaps)}

    def eligible(self, inventory: Inventory) -> Eligible:
        candidates = []
        for entry in inventory.entries:
            folder, _, name = entry.path.casefold().rpartition("/")
            if folder in (".github", "", "docs") and _README.fullmatch(name):
                priority = (".github", "", "docs").index(folder)
                translated = name.count(".") > 1  # README.de.md is not the main one
                candidates.append((priority, translated, not name.endswith(child.MARKDOWN), entry.path))
        if not candidates:
            # The empty path represents the repository itself for the presence check.
            return Eligible([""], [])
        entry = inventory.by_path[min(candidates)[3]]
        return Eligible([entry.path], []) if entry.written and not entry.reason else Eligible([], [entry])

    def conclude(self, eligible: Eligible, data: dict) -> CheckResult:
        code = data["reason_code"]
        sections, there = data["findings"], data.get("there", [])
        if (code is not None and (code not in _REASONS or data["analysed"])
                or len(sections) != len(set(sections)) or not set(there) <= _FIXES.keys() - set(sections)):
            raise ValueError
        findings = []
        if eligible.paths == [""]:
            if sections != ["readme"] or data["analysed"] != [""]:
                raise ValueError
            findings.append(RawFinding(
                "readme:missing", "Missing README", rules.severity("readme:missing"), "high",
                "This commit has no README.", "Add a README to the repository root.",
                context="readme", group=("readme",),
            ))
        else:
            for section in sections:
                if not eligible.paths or section not in _FIXES:
                    raise ValueError
                findings.append(RawFinding(
                    "readme:section", "Missing README section", rules.severity("readme:section"), "medium",
                    f"The README may be missing a {section} section.", _FIXES[section],
                    path=eligible.paths[0], context=section, group=(section,),
                ))
        problem = (code, _REASONS[code]) if code else None
        result = base.conclude(eligible, len(data["analysed"]), findings, problem=problem, exit_code=0)
        result.facts["sections"] = {s: s in there for s in (*there, *sections)}
        return result
