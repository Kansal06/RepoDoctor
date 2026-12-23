"""Java code: real problems, files that cannot be read, and a repository that tries to change the rules."""

import dataclasses
import json
import xml.etree.ElementTree as ET

import pytest
from conftest import checks_by_key

from repodoctor.checks import PmdCheck
from repodoctor.checks.base import TOOLS_DIR
from repodoctor.checks.pmd import _parse

BAD = """package a;
import java.util.List;
class Bad {
    private String s;
    boolean same(String o) { return s == o; }
    void quiet() { try { System.out.println(s); } catch (RuntimeException e) { } }
    int hard(int x) {
""" + "".join(f"        if (x == {i}) {{ return {i}; }}\n" for i in range(16)) + "        return x;\n    }\n}\n"


@pytest.fixture
def java(tools):
    if not tools.java or not tools.pmd:
        pytest.skip("The Java check is not installed.")


def test_finds_likely_bugs_and_unused_code(java, scan):
    report = scan({"src/Bad.java": BAD, "src/Good.java": "class Good {}\n", "Grüße (1)/Größe.JAVA": "class A {}\n"}, [PmdCheck])
    row = checks_by_key(report)["pmd"]
    assert (row["status"], row["eligible"], row["analysed"]) == ("findings", 3, 3)
    assert {(f.rule_id, f.start_line, f.severity) for f in report.findings} == {
        ("pmd:UnnecessaryImport", 2, "low"), ("pmd:UseEqualsToCompareStrings", 5, "medium"), ("pmd:EmptyCatchBlock", 6, "low")}
    assert {f.title for f in report.findings} == {"Unnecessary import", "Use equals to compare strings", "Empty catch block"}
    assert all(f.path == "src/Bad.java" and f.message and f.help_url.startswith("https://docs.pmd-code.org/") for f in report.findings)
    upkeep = next(a for a in report.score["areas"] if a["key"] == "upkeep")
    assert upkeep["items"][1]["paths"] == ["src/Bad.java, line 7"]


def test_a_file_that_cannot_be_read_is_a_gap(java, scan):
    row = checks_by_key(scan({"A.java": "class A {}\n", "B.java": "class B { void x( }\n"}, [PmdCheck]))["pmd"]
    assert (row["status"], row["eligible"], row["analysed"]) == ("partial", 2, 1)


def test_the_repository_cannot_change_the_rules(java, scan):
    empty = '<ruleset name="x" xmlns="http://pmd.sourceforge.net/ruleset/2.0.0"><description>x</description></ruleset>'
    hidden = BAD.replace("class Bad", '@SuppressWarnings("PMD")\nclass Bad').replace("import java.util.List;", "import java.util.List; // NOPMD")
    report = scan({"pmd.xml": empty, "tools/pmd.xml": empty, ".pmd": empty, "Bad.java": BAD, "Hidden.java": hidden}, [PmdCheck])
    row = checks_by_key(report)["pmd"]
    assert (row["finding_count"], row["analysed"], row["suppressed_count"]) == (3, 2, 3)


def test_not_installed_and_nothing_to_check(scan, tools):
    none = dataclasses.replace(tools, java=None, pmd=None)
    row = checks_by_key(scan({"A.java": "class A {}\n"}, [PmdCheck], tools=none))["pmd"]
    assert (row["status"], row["reason_code"]) == ("unavailable", "not_installed") and "installer" in row["reason"]
    assert checks_by_key(scan({"a.py": "x = 1\n"}, [PmdCheck], tools=none))["pmd"]["status"] == "not_applicable"


def test_a_report_about_other_files_is_refused():
    row = {"rule": "Read", "beginline": 1, "endline": 1, "description": "read"}
    data = {"files": [{"filename": "src\\A.java", "violations": [row]}], "suppressedViolations": [], "processingErrors": [], "configurationErrors": []}
    assert _parse(data, ["src/A.java"]) == ({"src/A.java"}, [], 0, False)
    with pytest.raises(KeyError):
        _parse(data, ["B.java"])
    with pytest.raises(ValueError):
        _parse(json.loads(json.dumps(data).replace(": 1,", ': "1",')), ["src/A.java"])


def test_the_rules_have_one_proof_and_one_measure():
    names = [r.get("name") or r.get("ref").rpartition("/")[2] for r in ET.parse(TOOLS_DIR / "pmd.xml").getroot() if r.tag.endswith("rule")]
    assert len(names) == len(set(names)) and {"Read", "CyclomaticComplexity"} <= set(names)
