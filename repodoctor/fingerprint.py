import json
from collections import Counter
from hashlib import sha256

from .limits import FINGERPRINT_LINES


def context(lines: list[str], start: int, end: int) -> str:
    start = max(start, 1)
    end = min(end, len(lines))
    if start > end:
        return ""
    before = next((lines[i] for i in range(start - 2, -1, -1) if lines[i].strip()), "")
    after = next((lines[i] for i in range(end, len(lines)) if lines[i].strip()), "")
    flagged = lines[start - 1:min(end, start - 1 + FINGERPRINT_LINES)]
    return " ".join(" ".join([before, *flagged, after]).split())


def assign(items: list[tuple[str, str | None, str]]) -> list[str]:
    seen = Counter()
    fingerprints = []
    for item in items:
        data = json.dumps(["fp1", *item, seen[item]], ensure_ascii=False, separators=(",", ":"))
        # Escape lone surrogates as JSON escapes while preserving valid UTF-8.
        fingerprints.append(sha256(data.encode("utf-8", "backslashreplace")).hexdigest())
        seen[item] += 1
    return fingerprints
