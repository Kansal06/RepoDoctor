import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote

from . import limits


@dataclass(frozen=True)
class SarifResult:
    rule_id: str
    rule_name: str | None
    rule_url: str | None
    message: str | None
    path: str
    start_line: int | None
    end_line: int | None
    start_column: int | None
    end_column: int | None


@dataclass
class Parsed:
    results: list[SarifResult]
    outside: int = 0
    tool_errors: int = 0


def _object(value) -> dict:
    return value if isinstance(value, dict) else {}


def _array(value) -> list:
    return value if isinstance(value, list) else []


def _text(value) -> str | None:
    return value if isinstance(value, str) else None


def _position(value) -> int | None:
    return value if type(value) is int and value > 0 else None


def _relative(uri: str | None, root: Path) -> str | None:
    if not uri or re.search(r"[?#]|%(?![0-9a-fA-F]{2})", uri):
        return None
    try:
        path = unquote(uri, errors="strict").replace("\\", "/")
    except UnicodeError:
        return None
    if ".." in path.split("/") or "\x00" in path:
        return None
    if uri[:8].lower() == "file:///":
        prefix = root.as_posix().rstrip("/") + "/"
        # The first slash after the authority belongs to POSIX paths but not drive letters.
        path = path[8:] if root.drive else path[7:]
        if path[:len(prefix)].casefold() != prefix.casefold():
            return None
        path = path[len(prefix):]
    path = path.removeprefix("./")
    if not path or path.startswith("/") or ":" in path:
        return None
    return path


def _errors(run: dict) -> int:
    errors = 0
    for invocation in _array(run.get("invocations")):
        invocation = _object(invocation)
        errors += invocation.get("executionSuccessful") is False
        for notification in _array(invocation.get("toolExecutionNotifications")):
            errors += _object(notification).get("level") == "error"
    return errors


def _check_depth(data: bytes) -> None:
    # Bound nesting before decoding. Escaped quotes and brackets in strings do not count.
    depth = 0
    quoted = False
    for match in re.finditer(rb'\\.|["{}\[\]]', data):
        token = match[0]
        if token == b'"':
            quoted = not quoted
        elif not quoted:
            depth += 1 if token in (b"{", b"[") else -1
            if depth > 64:
                raise ValueError


def _unique(pairs: list) -> dict:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


def _invalid_number(value: str):
    raise ValueError


def _load(path: Path) -> list:
    try:
        size = path.stat().st_size
        if size > limits.OUTPUT_CAP:
            raise ValueError
        with path.open("rb") as stream:
            data = stream.read(size + 1)
        if len(data) != size:
            raise ValueError
        _check_depth(data)
        doc = json.loads(data.decode("utf-8-sig"), object_pairs_hook=_unique, parse_constant=_invalid_number)
        if _object(doc).get("version") == "2.1.0" and _array(doc.get("runs")):
            return doc["runs"]
    except (OSError, ValueError, RecursionError):
        pass
    raise ValueError("Invalid SARIF report.")


def parse(path: Path, root: Path, known: Iterable[str], *, literal_paths: bool = False) -> Parsed:
    """`literal_paths`: Gitleaks writes plain file names where the standard asks for encoded addresses."""
    parsed = Parsed([])
    # Windows may report a folder in another letter case. Intake never writes two such paths, so this is safe.
    names = {p.casefold(): p for p in known}
    for run in _load(path):
        tool = _object(_object(run).get("tool"))
        driver = _object(tool.get("driver"))
        if not _text(driver.get("name")) or not isinstance(run.get("results"), list):
            raise ValueError("Invalid SARIF report.")
        parsed.tool_errors += _errors(run)
        rules = _array(driver.get("rules"))
        by_id = {rule["id"]: rule for rule in rules if _text(_object(rule).get("id"))}
        for result in run["results"]:
            if not isinstance(_object(result).get("message"), dict):
                raise ValueError("Invalid SARIF result.")
            locations = _array(result.get("locations"))
            first = _object(locations[0]) if locations else {}
            physical = _object(first.get("physicalLocation"))
            uri = _text(_object(physical.get("artifactLocation")).get("uri"))
            relative = (uri or "").replace("\\", "/") if literal_paths else _relative(uri, root)
            relative = names.get((relative or "").casefold())
            if relative is None:
                parsed.outside += 1
                continue

            rule_id = _text(result.get("ruleId"))
            index = result.get("ruleIndex")
            if rule_id is None and type(index) is int and 0 <= index < len(rules):
                rule_id = _text(_object(rules[index]).get("id"))
            rule = by_id.get(rule_id, {})
            name = _text(rule.get("name")) or _text(_object(rule.get("properties")).get("name"))
            region = _object(physical.get("region"))
            parsed.results.append(SarifResult(
                rule_id or "unknown", name, _text(rule.get("helpUri")), _text(result["message"].get("text")), relative,
                _position(region.get("startLine")), _position(region.get("endLine")),
                _position(region.get("startColumn")), _position(region.get("endColumn")),
            ))
    return parsed
