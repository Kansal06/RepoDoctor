"""Secrets that only old versions have. Every secret here is made up."""

import dataclasses
import json

import pytest
from conftest import checks_by_key, fake_aws_key, fake_github_token

from repodoctor import limits
from repodoctor.checks import GitleaksCheck, HistoryCheck

OLD, KEPT = fake_aws_key("Q3EGRTZ7XKPLM2WN"), fake_aws_key("ZX4CV5BN6MLK7JHG")


@pytest.fixture(autouse=True)
def needs_tools(tools):
    if not tools.git or not tools.gitleaks:
        pytest.skip("Git and Gitleaks are needed.")


def versions(repo, *all_files):
    sha = None
    shas = []
    for files in all_files:
        shas.append(sha := repo.commit(files, parent=sha))
    return shas


def test_a_removed_secret_is_found_in_its_first_version(repo, scan):
    line = f'key = "{OLD}"\n'
    first, _, third, last = versions(
        repo, {"src/a.py": "x = 1\n" + line, "b.py": f'k = "{KEPT}"\n'},
        {"src/a.py": "x = 1\n", "b.py": f'k = "{KEPT}"\n'},
        {"src/a.py": line, "b.py": f'k = "{KEPT}"\n', "tests/c.py": f't = "{fake_github_token()}"\n'},
        {"src/a.py": "x = 2\n", "moved.py": f'k = "{KEPT}"\n'},
    )
    report = scan(None, [GitleaksCheck, HistoryCheck])
    row = checks_by_key(report)["history"]
    assert (row["status"], row["eligible"], row["analysed"], row["finding_count"]) == ("findings", 4, 4, 2)
    old, test = sorted((f for f in report.findings if f.check == "history"), key=lambda f: f.path)
    assert (old.path, old.severity, old.details) == ("src/a.py", "high", {"commit": first, "line": 2})  # not the third one, which is newer
    assert (test.path, test.severity, test.details["commit"]) == ("tests/c.py", "low", third)
    assert first[:7] in old.message and "2023-11-14" in old.message and old.start_line is None and old.excerpt is None
    # What is still there belongs to the other check, also in another file.
    assert [(f.path, f.severity) for f in report.findings if f.check == "gitleaks"] == [("moved.py", "critical")]
    assert OLD not in json.dumps([dataclasses.asdict(f) for f in report.findings], default=str) + json.dumps(report.checks)
    security = next(a for a in report.score["areas"] if a["key"] == "security")
    assert security["items"][0]["text"] == "1 critical, 1 high and 1 low problems"
    assert last == report.sha


def test_one_version_has_no_history(repo, scan):
    report = scan({"a.py": f'k = "{OLD}"\n'}, [HistoryCheck])
    assert checks_by_key(report)["history"]["status"] == "not_applicable"


@pytest.mark.parametrize(("limit", "reason", "status", "findings"), [
    ({"HISTORY_COMMITS": 2}, "history_too_long", "partial", 0),
    ({"HISTORY_COMMITS": 4}, None, "findings", 1),
])
def test_a_long_history_is_a_gap(repo, scan, monkeypatch, limit, reason, status, findings):
    for name, value in limit.items():
        monkeypatch.setattr(limits, name, value)
    versions(repo, {"a.py": f'k = "{OLD}"\n'}, {"a.py": "x = 1\n"}, {"a.py": "x = 2\n"})
    row = checks_by_key(scan(None, [HistoryCheck]))["history"]
    assert (row["status"], row["reason_code"], row["finding_count"]) == (status, reason, findings)


def test_a_large_history_does_not_stop_the_scan(repo, scan, monkeypatch):
    import random
    noise = random.Random(1).randbytes(600_000)
    versions(repo, {"big.bin": noise}, {"a.py": "x = 1\n"})
    monkeypatch.setattr(limits, "FETCH_MAX_DISK", 300_000)
    report = scan(None, [GitleaksCheck, HistoryCheck])
    rows = checks_by_key(report)
    assert rows["gitleaks"]["status"] == "passed"
    assert (rows["history"]["status"], rows["history"]["reason_code"]) == ("unavailable", "history_too_large")
    assert report.score["limited"]


def test_the_repository_cannot_hide_a_secret(repo, scan):
    """Its own ignore files, attributes and comments do not count, and neither does text that looks like a change."""
    versions(repo, {
        "a.py": f'k = "{OLD}"  # gitleaks:allow\ndiff --git a/x b/x\n--- a/x\n+++ b/x\n',
        ".gitattributes": "* -diff\n*.py binary\n", ".gitleaksignore": "a.py\n", ".gitleaks.toml": "[allowlist]\npaths = ['.*']\n",
    }, {"a.py": "x = 1\n"})
    row = checks_by_key(scan(None, [HistoryCheck]))["history"]
    assert (row["status"], row["finding_count"]) == ("findings", 1)


def test_a_missed_fake_secret_fails_the_check(repo, scan, tools, fake_exe):
    versions(repo, {"a.py": "x = 1\n"}, {"a.py": "x = 2\n"})
    fake = fake_exe("gitleaks", "import sys\nif 'version' in sys.argv: print('8.30.1')\nelse: open(sys.argv[sys.argv.index('--report-path') + 1], 'w').write('[]')\n")
    row = checks_by_key(scan(None, [HistoryCheck], tools=dataclasses.replace(tools, gitleaks=fake)))["history"]
    assert (row["status"], row["reason_code"]) == ("failed", "self_test_failed")
