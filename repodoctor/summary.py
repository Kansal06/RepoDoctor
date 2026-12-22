from .models import GAPS, USABLE, Status


def verdict(checks: list[tuple[Status, int]], by_severity: dict[str, int]) -> str:
    usable = sum(status in USABLE for status, _ in checks)
    if not usable:
        return "No check produced a usable result."

    gaps = sum(status in GAPS for status, _ in checks)
    total = sum(count for _, count in checks)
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
