"""Resolve Markdown links against the case-sensitive Git tree."""

import posixpath
import re
import unicodedata
from bisect import bisect_left, bisect_right
from collections import defaultdict
from pathlib import Path
from urllib.parse import quote, unquote

from markdown_it import MarkdownIt

from .. import rules
from ..models import CheckResult, Eligible, Inventory, RawFinding
from . import base, child

# GitHub shows these inside an issue or pull request, where ../blob/main/x is a normal link.
_TEMPLATE = re.compile(r"(?:^|/)(?:issue_template|pull_request_template)[/.]", re.I)
# A web address without https://. The endings of the second kind are more often something else, so they need a path.
_WEB = re.compile(
    r"(?:www\.)?(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:(com|org|net|io|dev|app|ai|co|edu|gov|info|xyz|tech|gg|rs)(?=[/?#]|$)"
    r"|(me|in|uk|de|fr|eu|us|ca|au|nl|ch|tv|to|ly|fm|sh)(?=/))\S*", re.I)


class _HTML(child.HTMLText):
    def __init__(self, anchors, targets, line):
        super().__init__()
        self.anchors = anchors
        self.targets = targets
        self.line = line

    def handle_starttag(self, tag, attrs):
        super().handle_starttag(tag, attrs)
        self.anchors.update(v for k, v in attrs if k in ("id", "name") and v)
        if tag in ("a", "img"):
            target = dict(attrs).get("href" if tag == "a" else "src")
            if target:
                line = self.line + self.getpos()[0] - 1
                tag_text = self.get_starttag_text()
                pos = tag_text.find(target)
                if pos >= 0:
                    line += tag_text.count("\n", 0, pos)
                self.targets[target].append(line)


def _slug(text, counts):
    slug = "".join(c for c in text.lower() if c in " -_" or c.isalnum()
                   or (unicodedata.category(c).startswith("M") and c not in "\ufe0e\ufe0f\u20e3"))
    slug = slug.replace(" ", "-")
    candidate = slug
    while candidate in counts:
        counts[slug] += 1
        candidate = f"{slug}-{counts[slug]}"
    counts[candidate] = 0
    return candidate


def _words(text):
    return re.findall(r"[^\W_]+", text.casefold())


def _heading(anchor, anchors, headings):
    """The anchor that a broken one most likely means, or None when that is not certain."""
    same = [a for a in anchors if a.casefold() == anchor.casefold()]
    if same:
        return same[0] if len(same) == 1 else None
    wanted = _words(anchor)
    exact = [slug for slug, words in headings if words == wanted]
    start = [slug for slug, words in headings if words[:len(wanted)] == wanted]
    found = exact or start
    return found[0] if wanted and len(found) == 1 else None


def _path(path, raw, dest, real):
    """The link to a file of which only the letter case is wrong."""
    if len(real) != 1:
        return None
    link = "/" + real[0] if raw.startswith("/") else posixpath.relpath(real[0], posixpath.dirname(path) or ".")
    return quote(link) if re.search(r"[\s()<>%#?&\\]", link) else link


def _document(tokens):
    # A long reference destination can be reused thousands of times.
    anchors, counts, targets, headings = set(), {}, defaultdict(list), []
    for i, block in enumerate(tokens):
        if block.type == "html_block":
            parser = _HTML(anchors, targets, block.map[0] + 1)
            parser.feed(block.content)
            parser.close()
            headings += [(_slug(" ".join(h.split()), counts), _words(h)) for h in parser.headings]
        if block.type != "inline":
            continue
        if tokens[i - 1].type == "heading_open":
            text = "".join(t.content for t in block.children if t.type in ("text", "code_inline"))
            headings.append((_slug(text, counts), _words(text)))
        start = block.map[0]
        line = start + 1
        source = block.content
        cursor = 0
        for token in block.children:
            if token.type in ("softbreak", "hardbreak"):
                line += 1
            elif token.type == "html_inline":
                parser = _HTML(anchors, targets, line)
                parser.feed(token.content)
                parser.close()
                line += token.content.count("\n")
            elif token.type in ("link_open", "image"):
                target = token.attrGet("href" if token.type == "link_open" else "src")
                location = line
                # References have no destination in the block. Search other targets in order once.
                if target and "label" not in token.meta and cursor < len(source):
                    pos = source.find(target, cursor)
                    if pos < 0:
                        cursor = len(source)
                    else:
                        start += source.count("\n", cursor, pos)
                        location = max(line, start + 1)
                        cursor = pos + len(target)
                if target:
                    targets[target].append(location)
    anchors.update(slug for slug, _ in headings)
    return anchors, targets, headings


def _folder(paths, name):
    """Whether the sorted `paths` hold a file below this folder. A set of all folders can need gigabytes."""
    index = bisect_left(paths, name + "/")
    return not name or index < len(paths) and paths[index].startswith(name + "/")


def analyse(root: Path, job: dict) -> dict:
    # CommonMark parses links in table rows without expanding a sparse table into cells.
    parser = MarkdownIt("commonmark", {"store_labels": True}).enable("strikethrough")
    # Nothing is rendered. Preserve destinations and count even schemes unsafe for HTML.
    parser.normalizeLink = lambda url: url
    parser.validateLink = lambda url: True
    anchors, targets, headings = {}, {}, {}
    for path in job["paths"]:
        parsed = child.parse(root, path, parser)
        if parsed is not None:
            anchors[path], targets[path], headings[path] = _document(parsed)

    tree = set(job["tree"])
    ordered = sorted(tree)
    endings = {p.rpartition(".")[2].lower() for p in tree}
    folded = defaultdict(list)
    for p in ordered:
        folded[p.casefold()].append(p)
    folded_ordered = sorted(folded)
    modules = sorted(p + "/" for p in job["submodules"])
    folded_anchors = {}
    findings, analysed = [], []
    external = 0
    for path, links in targets.items():
        complete = True
        for target, lines in links.items():
            url = target.strip()
            if url.startswith("//") or re.match(r"[a-zA-Z][a-zA-Z0-9+.-]*:", url):
                external += len(lines)
                continue
            raw, _, fragment = url.partition("#")
            name = unquote(raw.partition("?")[0])
            dest = path
            if name:
                joined = name.lstrip("/") if name.startswith("/") else posixpath.join(posixpath.dirname(path), name)
                dest = posixpath.normpath(joined)
                if dest == ".." or dest.startswith("../"):
                    continue
                if dest == ".":
                    dest = ""
            if dest not in tree and not _folder(ordered, dest):
                if name.startswith("../") and _TEMPLATE.search(path):
                    continue
                index = bisect_right(modules, dest) - 1
                if index >= 0 and dest.startswith(modules[index]):
                    continue
                case = dest.casefold() in folded or _folder(folded_ordered, dest.casefold())
                web = None if case else _WEB.fullmatch(url)
                if web and (web[1] or web[2]).lower() not in endings:
                    better = "https://" + url
                elif better := _path(path, raw, dest, real := folded.get(dest.casefold(), [])):
                    better += "".join(raw.partition("?")[1:])
                    if fragment:  # without its heading it would still not lead anywhere
                        slug = _heading(unquote(fragment), anchors.get(real[0], ()), headings.get(real[0], ()))
                        better = slug and f"{better}#{slug}"
                findings.extend([path, line, target, "missing-file", case, better] for line in lines)
                continue
            anchor = unquote(fragment)
            # Browsers scroll to the start for "top", and GitHub gives the README box the id "readme".
            if anchor.lower() in ("", "top", "readme") or re.fullmatch(r"L\d+(?:C\d+)?(?:-L\d+(?:C\d+)?)?", anchor):
                continue
            if not dest.lower().endswith(child.MARKDOWN) or dest not in tree or dest + "/" in modules:
                continue
            if dest not in anchors:
                complete = False
                continue
            short = anchor.removeprefix("user-content-")
            if anchor in anchors[dest] or short in anchors[dest]:
                continue
            if dest not in folded_anchors:
                folded_anchors[dest] = {a.casefold() for a in anchors[dest]}
            case = anchor.casefold() in folded_anchors[dest] or short.casefold() in folded_anchors[dest]
            better = _heading(short, anchors[dest], headings[dest])
            better = better and f"{raw}#{better}"
            findings.extend([path, line, target, "missing-anchor", case, better] for line in lines)
        if complete:
            analysed.append(path)
    return {"analysed": analysed, "findings": findings, "external": external}


class LinksCheck(child.Builtin):
    key = "links"
    label = "Links"

    def inputs(self, inventory: Inventory) -> dict:
        return {"submodules": [e.path for e in inventory.entries if e.reason == "submodule"]}

    def eligible(self, inventory: Inventory) -> Eligible:
        return inventory.select(lambda p: p.lower().endswith(child.MARKDOWN))

    def conclude(self, eligible: Eligible, data: dict) -> CheckResult:
        external = data["external"]
        if type(external) is not int or external < 0:
            raise ValueError
        notes = [f"{external} external links were not checked in this version."] if external else []
        paths = set(eligible.paths)
        findings = []
        for item in data["findings"]:
            if not isinstance(item, list):
                raise ValueError
            path, line, target, kind, case, better = item
            if (path not in paths or type(line) is not int or line < 1 or type(case) is not bool
                    or not isinstance(target, str) or not target or kind not in ("missing-file", "missing-anchor")
                    or not isinstance(better, str | None)):
                raise ValueError
            rule = "links:" + kind
            if kind == "missing-file":
                title = "Missing link target"
                message = f'The link target "{target}" does not exist in this commit.'
                fix = "Update the link to match a file or folder in this commit."
            else:
                title = "Missing link anchor"
                # Without the anchor itself: that part of a link can hold a token, so it is never stored.
                page = target.partition("#")[0]
                message = f'"{page}" has no heading for this link.' if page else "This file has no heading for this link."
                fix = "Update the link to match a heading or an HTML anchor."
            if case:
                message += " Only the letter case differs."
            findings.append(RawFinding(
                rule, title, rules.severity(rule), "high", message, fix,
                path=path, start_line=line, end_line=line, context=target,
                better=better, details={"fixable": better is not None},
            ))
        return base.conclude(eligible, len(data["analysed"]), findings, notes=notes, exit_code=0)
