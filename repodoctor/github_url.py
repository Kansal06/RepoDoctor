import re
from urllib.parse import quote, unquote

from .models import ScanError, Target

_HOST = re.compile(r"https://(?:www\.)?github\.com/", re.ASCII | re.IGNORECASE)
_INVALID = re.compile(r"[\s\x00-\x1f\x7f-\x9f\ud800-\udfff\\]")
_RESERVED = {"explore", "issues", "marketplace", "orgs", "pulls", "settings", "topics", "trending"}


def _invalid() -> ScanError:
    return ScanError("invalid_url", "Enter a GitHub HTTPS repository URL or owner/repository.")


def _branch(value: str) -> str:
    if re.search(r"%(?![0-9a-fA-F]{2})", value):
        raise _invalid()
    try:
        ref = unquote(value, errors="strict")
    except UnicodeError:
        ref = None
    if (
        not ref or _INVALID.search(ref) or len(ref.encode()) > 255
        or ref in {"@", "HEAD"} or ref.startswith("-") or ref.endswith(".")
        or ".." in ref or "@{" in ref or any(c in ref for c in "~^:?*[")
        or any(not part or part.startswith(".") or part.endswith(".lock") for part in ref.split("/"))
    ):
        raise _invalid()
    return ref


def parse(text: str) -> Target:
    if len(text) > 2048:
        raise _invalid()
    text = text.strip()
    if _INVALID.search(text) or "?" in text or "#" in text:
        raise _invalid()
    host = _HOST.match(text)
    parts = text[host.end() if host else 0:].split("/", 3)
    if len(parts) < 2:
        raise _invalid()
    owner, repo = parts[:2]
    repo = repo.removesuffix(".git")
    if (
        not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}", owner)
        or owner.lower() in _RESERVED
        or not re.fullmatch(r"[A-Za-z0-9._][A-Za-z0-9._-]{0,99}", repo)
        or repo in {".", ".."}
    ):
        raise _invalid()
    if len(parts) == 2 or parts[2:] == [""]:
        return Target(owner, repo)
    if host and len(parts) == 4 and parts[2] == "tree":
        return Target(owner, repo, _branch(parts[3]))
    raise _invalid()


def clone_url(target: Target) -> str:
    return f"https://github.com/{target.owner}/{target.repo}.git"


def blob_url(
    target: Target, sha: str, path: str, start: int | None = None, end: int | None = None
) -> str:
    url = f"https://github.com/{target.owner}/{target.repo}/blob/{quote(sha, safe='')}/{quote(path)}"
    if start is not None:
        url += f"#L{start}"
        if end is not None and end > start:
            url += f"-L{end}"
    return url
