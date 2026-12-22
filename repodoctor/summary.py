from .models import GAPS, USABLE, Status

NOTHING = "No check produced a usable result."


def verdict(checks: list[tuple[Status, int]], by_severity: dict[str, int], safety: dict | None = None) -> str:
    """The first sentence of a report. A confirmed threat overrides everything else."""
    if safety and safety["critical"]:
        n = safety["critical"]
        return f"{n} confirmed {'threat' if n == 1 else 'threats'} found. The other checks were not run."
    if safety and safety["blocked"]:
        return ("This repository has more files than RepoDoctor reads, so it was not checked. "
                "Its size says nothing about its intent.")
    if not safety:  # a report from before the safety check existed
        return _verdict(checks, by_severity, 0, True)
    # A control can be suspicious and have a gap too. Then only its reason tells.
    complete = not any(c["status"] in ("limit", "unverified") or c["reason"] for c in safety["controls"])
    text = _verdict(checks, by_severity, safety["suspicious"], complete)
    if text == NOTHING:
        return text
    if n := by_severity.get("info", 0):
        text += f" {n} {'limit was' if n == 1 else 'limits were'} reached, so the safety check was incomplete."
    elif not complete:
        text += " The safety check was incomplete."
    return text


def _verdict(checks: list[tuple[Status, int]], by_severity: dict[str, int], suspicious: int, complete: bool) -> str:
    usable = sum(status in USABLE for status, _ in checks)
    if not usable and not suspicious:
        return NOTHING

    gaps = sum(status in GAPS for status, _ in checks)
    total = sum(count for _, count in checks) + suspicious
    critical = by_severity.get("critical", 0)
    high = by_severity.get("high", 0)
    unrated = by_severity.get("unrated", 0)
    if critical or high:
        counts = [f"{n} {name}" for n, name in ((critical, "critical"), (high, "high")) if n]
        noun = "problem" if critical + high == 1 else "problems"
        text = f"{' and '.join(counts)} {noun} found."
    elif total:
        noun = "problem" if total == 1 else "problems"
        rated = "rated " if unrated else ""
        text = f"{total} {noun} found, none {rated}critical or high."
        if unrated:
            text += f" {unrated} {'has' if unrated == 1 else 'have'} no published severity."
    elif gaps:
        text = "No problems found in what was checked. Checking was incomplete."
    elif not complete:
        text = "No problems found in what was checked."
    else:
        applies = "check that applies" if usable == 1 else "checks that apply"
        return (
            f"No problems found by the {usable} {applies}. "
            "These checks cannot prove the code is free of defects."
        )

    if gaps:
        partial = sum(status == Status.partial for status, _ in checks)
        failed = gaps - partial
        of = f"of {len(checks)} checks"
        if failed:
            text += f" {failed} {of} could not run"
        if partial:
            text += f" and {partial}" if failed else f" {partial} {of}"
            text += " was incomplete" if partial == 1 else " were incomplete"
        text += "."
    return text
