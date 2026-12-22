import json
from pathlib import PureWindowsPath

import pytest

from repodoctor import limits
from repodoctor.sarif import Parsed, SarifResult, parse


def result(uri, **region):
    location = {"artifactLocation": {"uri": uri}, "region": region}
    return {"ruleId": "R", "message": {"text": "Message."}, "locations": [{"physicalLocation": location}]}


def run(*results, rules=None):
    driver = {"name": "Scanner", "rules": rules or []}
    return {"tool": {"driver": driver}, "results": list(results)}


def write(folder, *runs):
    path = folder / "report.sarif"
    path.write_text(json.dumps({"version": "2.1.0", "runs": runs}), encoding="utf-8")
    return path


def test_ruff_and_gitleaks_shapes(tmp_path):
    root = tmp_path / "work space"
    rule = {"id": "R", "properties": {"name": "unused-import"}, "helpUri": "https://example.org/rules/R"}
    absolute = result((root / "a #1.py").as_uri(), startLine=2, endLine=2)
    absolute.update(level="error", fixes=["ignored"])
    relative = result("dir/caf%C3%A9%2520.py", startLine=1, endLine=9, startColumn=3, endColumn=4,
                      snippet={"text": "ignored"})
    relative.update(properties={"ignored": 1}, partialFingerprints={"ignored": 2})
    path = write(tmp_path, run(absolute, rules=[rule]), run(relative))
    assert parse(path, root, {"a #1.py", "dir/café%20.py"}) == Parsed([
        SarifResult("R", "unused-import", rule["helpUri"], "Message.", "a #1.py", 2, 2, None, None),
        SarifResult("R", None, None, "Message.", "dir/café%20.py", 1, 9, 3, 4),
    ])


def test_inventory_ignores_case_and_windows_root(tmp_path):
    root = PureWindowsPath("C:/My Work/Repo")
    path = write(tmp_path, run(
        result("file:///c%3A/my%20work/REPO/Dir/a.py"),
        result("file:///C:/My%20Work/Repo/dir/a.py"),
        result("./Dir/a.py"),
        result("Dir\\a.py"),
        result("DIR/a.py"),
    ))
    parsed = parse(path, root, {"Dir/a.py"})
    assert parsed.outside == 0
    assert [r.path for r in parsed.results] == ["Dir/a.py"] * 5


@pytest.mark.parametrize("uri", [
    "file:///D:/repo/a.py", "file:///C:/repo-other/a.py", "file://server/C:/repo/a.py",
    "file:///C:/repo/../repo/a.py", "file:///C:/repo/%2e%2e/a.py", "file:////server/a.py",
    "//server/a.py", r"\\server\a.py", "https://example.org/a.py", "data:a.py",
    "../a.py", r"..\a.py", "dir/../a.py", "%2E%2e%2Fa.py", "/a.py", "a.py#fragment",
    "a.py?query", "%FF", "a%00.py", "a%zz.py", "unknown.py", "", [], None,
])
def test_outside_is_counted_and_dropped(tmp_path, uri):
    path = write(tmp_path, run(result(uri), result("a.py")))
    parsed = parse(path, PureWindowsPath("C:/repo"), {"a.py"})
    assert parsed.outside == 1
    assert [r.path for r in parsed.results] == ["a.py"]


def test_unsafe_inventory_entries_are_still_outside(tmp_path):
    known = {"../a.py", "dir/../a.py", "/a.py", "//remote/a.py", "https://remote/a.py"}
    path = write(tmp_path, run(*(result(uri) for uri in known)))
    assert parse(path, tmp_path, known) == Parsed([], len(known))


def test_tool_errors_across_runs(tmp_path):
    first, second = run(), run()
    first["invocations"] = [{"executionSuccessful": False}, {"executionSuccessful": True}]
    second["invocations"] = [{
        "executionSuccessful": False,
        "toolExecutionNotifications": [{"level": "error"}, {"level": "warning"}, {"level": "error"}],
    }]
    assert parse(write(tmp_path, first, second), tmp_path, set()) == Parsed([], 0, 4)


def test_rule_index_and_missing_locations(tmp_path):
    item = result("a")
    del item["ruleId"]
    item["ruleIndex"] = 0
    report = run(item, {"message": {"text": "No location."}}, rules=[{"id": "R1", "name": "Name"}])
    assert parse(write(tmp_path, report), tmp_path, {"a"}) == Parsed([
        SarifResult("R1", "Name", None, "Message.", "a", None, None, None, None)
    ], 1)


def test_wrong_optional_types(tmp_path):
    item = result("a", startLine=True, endLine=-1, startColumn="1", endColumn=[])
    item["message"]["text"] = {}
    report = run(item, result("b"), rules=[[], {"id": "R", "name": {}, "helpUri": 3, "properties": True}])
    report["invocations"] = [None, {"executionSuccessful": 0, "toolExecutionNotifications": [1, {}]}]
    report["results"][1]["locations"] = [None]
    assert parse(write(tmp_path, report), tmp_path, {"a", "b"}) == Parsed([
        SarifResult("R", None, None, None, "a", None, None, None, None)
    ], 1)


@pytest.mark.parametrize("data", [
    b"", b"\xff", b'{"version": "2.1.0", "runs": [', b"null", b"[]", b"{}",
    b'{"version":"2.0.0","runs":[{"results":[]}]}',
    b'{"version":"2.1.0","runs":[]}', b'{"version":"2.1.0","runs":{}}',
    b'{"version":"2.1.0","runs":[null]}',
])
def test_invalid_report(tmp_path, data):
    path = tmp_path / "report.sarif"
    path.write_bytes(data)
    with pytest.raises(ValueError) as error:
        parse(path, tmp_path, set())
    assert str(error.value) == "Invalid SARIF report."
    assert error.value.__context__ is None


@pytest.mark.parametrize("bad", [
    {}, {"results": []}, {"tool": {"driver": {"name": "Scanner"}}},
    dict(run(), results=None), dict(run(), results={}), run(None), run({}), run({"message": "content"}),
])
def test_invalid_second_run(tmp_path, bad):
    with pytest.raises(ValueError) as error:
        parse(write(tmp_path, run(), bad), tmp_path, set())
    assert "content" not in str(error.value)


def test_invalid_json_in_otherwise_valid_report(tmp_path):
    path = write(tmp_path, run())
    valid = path.read_bytes()
    for extra in (b'"extra":NaN', b'"runs":[]', b'"extra":' + b"[" * 100 + b"]" * 100,
                  b'"extra":' + b"[" * 2000 + b"]" * 2000):
        path.write_bytes(valid[:-1] + b"," + extra + b"}")
        with pytest.raises(ValueError):
            parse(path, tmp_path, set())


def test_depth_ignores_json_strings(tmp_path):
    item = result("a")
    message = '"\\' + "[{" * 100
    item["message"]["text"] = message
    report = parse(write(tmp_path, run(item)), tmp_path, {"a"})
    assert report.results[0].message == message


def test_output_cap(tmp_path, monkeypatch):
    path = write(tmp_path, run())
    monkeypatch.setattr(limits, "OUTPUT_CAP", path.stat().st_size)
    assert parse(path, tmp_path, set()) == Parsed([])
    with path.open("ab") as stream:
        stream.write(b" ")
    with pytest.raises(ValueError):
        parse(path, tmp_path, set())
