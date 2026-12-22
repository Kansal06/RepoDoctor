from itertools import product

import pytest

from repodoctor.models import GAPS, USABLE, Status
from repodoctor.summary import verdict

NO_RESULT = "No check produced a usable result."
INCOMPLETE = "No problems found in what was checked. Checking was incomplete."
LIMIT = "These checks cannot prove the code is free of defects."


@pytest.mark.parametrize(("severity", "expected"), [
    ({"critical": 2, "high": 3, "low": 14}, "2 critical and 3 high problems found."),
    ({"critical": 1, "medium": 3}, "1 critical problem found."),
    ({"high": 1}, "1 high problem found."),
    ({"high": 2}, "2 high problems found."),
    ({"low": 1}, "1 problem found, none critical or high."),
    ({"medium": 19}, "19 problems found, none critical or high."),
    ({"unrated": 2, "low": 17}, "19 problems found, none rated critical or high. 2 have no published severity."),
    ({"unrated": 1}, "1 problem found, none rated critical or high. 1 has no published severity."),
])
def test_findings(severity, expected):
    checks = [(Status.findings, sum(severity.values()))] + [(Status.passed, 0)] * 5
    assert verdict(checks, severity) == expected


def test_true_total_before_truncation():
    checks = [(Status.findings, 14212)] + [(Status.passed, 0)] * 5
    assert verdict(checks, {"low": 10000}) == "14212 problems found, none critical or high."


def test_applicable_count():
    passed = [(Status.passed, 0)]
    skipped = [(Status.not_applicable, 0)]
    assert verdict(passed * 5 + skipped, {}) == f"No problems found by the 5 checks that apply. {LIMIT}"
    assert verdict(passed + skipped * 5, {}) == f"No problems found by the 1 check that applies. {LIMIT}"
    assert verdict(skipped * 6, {}) == NO_RESULT
    assert verdict([(Status.failed, 0)] * 6, {}) == NO_RESULT


@pytest.mark.parametrize(("gaps", "expected"), [
    ([Status.partial], "1 of 6 checks was incomplete."),
    ([Status.partial] * 2, "2 of 6 checks were incomplete."),
    ([Status.unavailable, Status.timed_out], "2 of 6 checks could not run."),
    ([Status.failed, Status.partial], "1 of 6 checks could not run and 1 was incomplete."),
    ([Status.timed_out, Status.failed] + [Status.partial] * 2, "2 of 6 checks could not run and 2 were incomplete."),
])
def test_gaps(gaps, expected):
    checks = [(status, 0) for status in gaps] + [(Status.passed, 0)] * (6 - len(gaps))
    assert verdict(checks, {}) == f"{INCOMPLETE} {expected}"
    checks[-1] = (Status.findings, 1)
    assert verdict(checks, {"high": 1}) == f"1 high problem found. {expected}"


def test_partial_with_findings():
    checks = [(Status.partial, 2)] + [(Status.not_applicable, 0)] * 5
    assert verdict(checks, {"low": 2}) == "2 problems found, none critical or high. 1 of 6 checks was incomplete."


def test_every_terminal_combination():
    terminal = [status for status in Status if status not in {Status.pending, Status.running}]
    for statuses in product(terminal, repeat=6):
        checks = [(status, int(status == Status.findings)) for status in statuses]
        count = statuses.count(Status.findings)
        text = verdict(checks, {"low": count})
        if USABLE.isdisjoint(statuses):
            assert text == NO_RESULT
            continue
        assert text != NO_RESULT
        gap = not GAPS.isdisjoint(statuses)
        assert ("No problems found by" in text) == (not count and not gap)
        assert ("incomplete" in text) == (Status.partial in statuses or (gap and not count))
        assert ("could not run" in text) == any(
            status in (Status.unavailable, Status.failed, Status.timed_out) for status in statuses
        )
        assert ("of 6 checks" in text) == gap
        assert ("No problems found" in text) == (count == 0)


def safety(critical=0, suspicious=0, blocked=False, status="passed", reason=None):
    return {"critical": critical, "suspicious": suspicious, "blocked": blocked, "controls": [{"status": status, "reason": reason}]}


PASSED = [(Status.passed, 0)] * 6


@pytest.mark.parametrize(("severities", "result", "text"), [
    ({}, safety(), "No problems found by the 6 checks that apply. These checks cannot prove the code is free of defects."),
    ({}, safety(status="unverified"), "No problems found in what was checked. The safety check was incomplete."),
    ({"info": 2}, safety(status="limit"),
     "No problems found in what was checked. 2 limits were reached, so the safety check was incomplete."),
    ({"medium": 1}, safety(suspicious=1), "1 problem found, none critical or high."),
    ({"high": 1}, safety(suspicious=1, status="suspicious", reason="ClamAV is not installed."),
     "1 high problem found. The safety check was incomplete."),
    ({"critical": 1, "high": 4}, safety(critical=1, suspicious=4, blocked=True, status="threat"),
     "1 confirmed threat found. The other checks were not run."),
    ({"critical": 2}, safety(critical=2, blocked=True), "2 confirmed threats found. The other checks were not run."),
    ({"info": 1}, safety(blocked=True, status="limit"),
     "This repository has more files than RepoDoctor reads, so it was not checked. Its size says nothing about its intent."),
])
def test_safety_overrides_or_completes_the_verdict(severities, result, text):
    assert verdict(PASSED, severities, result) == text


def test_nothing_usable_needs_no_second_sentence():
    assert verdict([(Status.failed, 0)] * 6, {"info": 1}, safety(status="limit")) == NO_RESULT
