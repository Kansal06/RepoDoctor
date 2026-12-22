"""The GitHub key for private repositories. Windows keeps it for this user in the Credential Manager."""

from __future__ import annotations

import re

import httpx
import pywintypes
import win32cred
import winerror

from . import limits
from .models import ScanError

_NAME = "RepoDoctor GitHub key"
_KEY = re.compile(r"github_pat_[A-Za-z0-9_]{20,500}", re.ASCII)
_OTHER = re.compile(r"gh[a-z]_\w+|[0-9a-f]{40}", re.ASCII)


def _stored() -> dict | None:
    try:
        return win32cred.CredRead(_NAME, win32cred.CRED_TYPE_GENERIC)
    except pywintypes.error:
        return None


def read() -> str | None:
    found = _stored()
    return found["CredentialBlob"].decode("utf-16-le", "replace") if found else None


def view() -> dict:
    """What the page may know. Never the key."""
    found = _stored()
    return {"saved": found is not None, "login": found and found["UserName"], "expires": found and found["Comment"] or None}


def save(text: str) -> dict:
    text = text.strip()
    if _OTHER.fullmatch(text):
        raise ScanError("wrong_key", "This kind of key can change your projects on GitHub, so RepoDoctor does not take it. "
                        "Make one that can only read, with the link in step 1.")
    if not _KEY.fullmatch(text):
        raise ScanError("invalid_key", "This is not a complete GitHub key. It starts with github_pat_ and is one long line.")
    try:
        with httpx.Client(trust_env=False, timeout=limits.METADATA_TIMEOUT) as client:
            reply = client.get("https://api.github.com/user", headers=headers(text))
        login = reply.json()["login"] if reply.status_code == 200 else None
    except (httpx.HTTPError, ValueError, KeyError, TypeError):
        raise ScanError("network_error", "GitHub could not be asked about this key. Check your internet connection.") from None
    if reply.status_code == 401:
        raise ScanError("key_refused", "GitHub does not accept this key. It may be incomplete, expired or deleted.")
    if not login:
        raise ScanError("network_error", "GitHub could not check this key now. Try again in a few minutes.")
    expires = re.match(r"\d{4}-\d\d-\d\d", reply.headers.get("github-authentication-token-expiration", ""))
    try:
        win32cred.CredWrite({
            "Type": win32cred.CRED_TYPE_GENERIC, "TargetName": _NAME, "UserName": str(login)[:100], "CredentialBlob": text,
            "Comment": expires[0] if expires else "", "Persist": win32cred.CRED_PERSIST_LOCAL_MACHINE,  # not on other computers
        })
    except pywintypes.error:
        raise ScanError("key_not_saved", "Windows could not store the key.") from None
    return view()


def delete() -> None:
    try:
        win32cred.CredDelete(_NAME, win32cred.CRED_TYPE_GENERIC)
    except pywintypes.error as exc:
        if exc.winerror != winerror.ERROR_NOT_FOUND:
            raise ScanError("key_not_deleted", "Windows could not delete the key. Open Credential Manager in Windows and delete "
                            f'"{_NAME}" there.') from None


def headers(key: str | None = None) -> dict[str, str]:
    """For requests to api.github.com."""
    return {"Accept": "application/vnd.github+json", "User-Agent": "RepoDoctor",
            **({"Authorization": f"Bearer {key}"} if key else {})}
