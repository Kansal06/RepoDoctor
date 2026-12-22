import pytest

from repodoctor.github_url import blob_url, clone_url, parse
from repodoctor.models import ScanError, Target


@pytest.mark.parametrize("text", [
    " A--b-/R_e.po-1 \n",
    "A--b-/R_e.po-1.git/",
    "HTTPS://WWW.GitHub.Com/A--b-/R_e.po-1/",
    "https://github.com/A--b-/R_e.po-1.git",
])
def test_repository(text):
    target = parse(text)
    assert target == Target("A--b-", "R_e.po-1")
    assert clone_url(target) == "https://github.com/A--b-/R_e.po-1.git"


def test_lengths_and_suffix():
    owner, repo = "a" * 39, "b" * 100
    assert parse(f"{owner}/{repo}.git") == Target(owner, repo)
    assert parse("a/b.git.git") == Target("a", "b.git")
    assert parse("a/.github") == Target("a", ".github")


def test_branch_decoded_once():
    target = parse("https://github.com/a/b.git/tree/fix/caf%C3%A9%2Fv+1%252F%23")
    assert target == Target("a", "b", "fix/café/v+1%2F#")
    assert clone_url(target) == "https://github.com/a/b.git"
    assert parse("https://github.com/a/b/tree/" + "a" * 255).requested_ref == "a" * 255


@pytest.mark.parametrize("text", [
    "", "a", "a/", "/a/b", "//github.com/a/b", "github.com/a/b", "a/b/tree/x",
    "http://github.com/a/b", "git://github.com/a/b", "https://github.com:/a/b",
    "https://github.com:443/a/b", "https://a@github.com/a/b", "https://github.com@other/a/b",
    "https://github.com./a/b", "https://gist.github.com/a/b", "https://github.com.example/a/b",
    "https://gıthub.com/a/b", "https://gіthub.com/a/b", "https://github。com/a/b",
    "https://github.com/a/b?", "https://github.com/a/b#", "a/b#x", "a/b?x", "a/b//",
    "a%2fb/c", "https://github.com/a/b%2Fc", "a_b/c", "-a/b", "a/-b", "a/.", "a/..",
    "a/..git", "a/...git", "a/.git", "a/é", "ä/b", "a/b c", "a/\tb", "a/\x00b",
    "a\\b", "a" * 40 + "/b", "a/" + "b" * 101, " " * 2046 + "a/b",
    "Settings/name", "orgs/name", "topics/name", "https://github.com/a/b/blob/main",
])
def test_invalid_url(text):
    with pytest.raises(ScanError) as error:
        parse(text)
    assert error.value.code == "invalid_url"


@pytest.mark.parametrize("ref", [
    "", "/", "/a", "a/", "a//b", "-main", "%2Dmain", "a%2F%2Fb", "a/.b", ".a", "a..b",
    "a.", "a.lock", "a.lock/b", "@", "a@{b", "a~b", "a^b", "a:b", "a*b", "a[b", "a\\b",
    "a%3Fb", "a%5cb", "a%09b", "a%00", "a%7f", "a b", "a%20b", "a%FF", "a%2", "a\ud800",
    "a?x", "a#x", "a" * 256, "é" * 128,
])
def test_invalid_ref(ref):
    with pytest.raises(ScanError) as error:
        parse("https://github.com/a/b/tree/" + ref)
    assert error.value.code == "invalid_url"
    assert error.value.__context__ is None


def test_rejection_does_not_echo_credentials():
    marker = "private" + "marker"
    with pytest.raises(ScanError) as error:
        parse(f"https://user:{marker}@github.com/a/b")
    assert marker not in error.value.message
    assert marker not in repr(error.value)


def test_blob_url():
    target = Target("O", "R", "feature/a")
    path = "a b/café#1+%?.py"
    url = "https://github.com/O/R/blob/abc/a%20b/caf%C3%A9%231%2B%25%3F.py"
    assert blob_url(target, "abc", path) == url
    assert blob_url(target, "abc", path, 2) == url + "#L2"
    assert blob_url(target, "abc", path, 2, 2) == url + "#L2"
    assert blob_url(target, "abc", path, 2, 4) == url + "#L2-L4"
