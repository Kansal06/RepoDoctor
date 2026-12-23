"""Request guards, error shapes, filters and paging."""

import json
import sqlite3
import time

import pytest
from fastapi.testclient import TestClient

from repodoctor.app import create_app
from repodoctor.checks.gitleaks import GitleaksCheck
from repodoctor.checks.ruff import RuffCheck
from repodoctor.db import Database
from repodoctor.models import SEVERITIES, Probe
from repodoctor.redact import HIDDEN

FILES = {
    "a.py": "import os\nimport sys\nprint(nope)\n",
    "src/b_1.py": "import os\n",
    "README.md": "# Demo\n",
}


@pytest.fixture
def done(lab, repo):
    repo.commit(FILES)
    made = lab([RuffCheck, GitleaksCheck], metadata={"description": "A demo", "visibility": "public", "license": "MIT", "archived": False})
    made.scan = made.wait(made.submit()["id"])
    return made


def code(reply):
    body = reply.json()
    assert list(body) == ["error"] and set(body["error"]) == {"code", "message"}
    return reply.status_code, body["error"]["code"]


def test_guards(done):
    c = done.client
    for host in ("evil.example", "127.0.0.1", "localhost:80", "127.0.0.1:8765.evil.example"):
        assert code(c.get("/api/status", headers={"Host": host})) == (400, "bad_host")
    assert c.get("/api/status", headers={"Host": "localhost:8765"}).status_code == 200
    for value in ("", "0"):
        assert code(c.post("/api/scans", json={"url": "a/b"}, headers={"X-RepoDoctor": value})) == (403, "forbidden")
        assert code(c.delete("/api/repositories/1", headers={"X-RepoDoctor": value})) == (403, "forbidden")
    preflight = c.options("/api/scans", headers={
        "Origin": "https://evil.example", "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "x-repodoctor", "X-RepoDoctor": ""})
    assert preflight.status_code >= 400
    assert not [h for h in preflight.headers if h.startswith("access-control")]
    assert "default-src 'none'" in c.get("/api/status").headers["content-security-policy"]


def test_rejected_input_is_not_echoed(done, caplog):
    secret = "gh" + "p_" + "a" * 36
    for body in ({"url": f"https://x:{secret}@github.com/a/b"}, {"url": [secret]}, {"nope": secret}, secret,
                 {"url": f"https://github.com/a/b/tree/{secret}"}, {"url": f"a/{secret}"}):
        reply = done.client.post("/api/scans", json=body)
        assert code(reply)[0] == 422
        assert secret not in reply.text
    assert secret not in caplog.text
    assert code(done.client.get(f"/api/scans/{secret}")) == (422, "invalid_request")
    assert code(done.client.get("/api/scans/999")) == (404, "scan_not_found")
    assert code(done.client.get("/api/nothing"))[0] == 404


def test_groups_and_places(done):
    c, base = done.client, f"/api/scans/{done.scan['id']}"
    page = c.get(f"{base}/groups").json()
    assert [(g["title"], g["severity"], g["count"], g["files"]) for g in page["items"]] == [
        ("Undefined name", "medium", 1, 1), ("Unused import", "low", 3, 2)]
    assert (page["detected_total"], page["stored_total"], page["filtered_total"], page["group_total"]) == (4, 4, 4, 2)
    group = page["items"][1]["key"]
    places = c.get(f"{base}/findings", params={"group": group, "limit": 2}).json()
    assert places["filtered_total"] == 3 and len(places["items"]) == 2
    rest = c.get(f"{base}/findings", params={"group": group, "limit": 2, "offset": 2}).json()["items"]
    assert [(f["path"], f["start_line"]) for f in places["items"] + rest] == [("a.py", 1), ("a.py", 2), ("src/b_1.py", 1)]
    assert rest[0]["github_url"] == f"https://github.com/octo/demo/blob/{done.scan['commit']}/src/b_1.py#L1"
    assert places["items"][0]["excerpt"][0] == {"n": 1, "t": "import os", "f": True}

    def count(**params):
        return c.get(f"{base}/groups", params=params).json()["filtered_total"]

    assert count(severity="low") == 3 and count(check="ruff") == 4 and count(check="links") == 0
    assert count(q="b_1") == 1 and count(q="b%1") == 0 and count(q="_") == 1 and count(q="' OR 1=1 --") == 0
    assert code(c.get(f"{base}/groups", params={"limit": 101}))[0] == 422


def add(made, check, severity="medium", group="g", path="a.py", remediation="Do it.", **details):
    with made.db.write() as db:
        db.execute(
            "INSERT INTO finding (scan_id, check_key, category, rule_id, title, severity, severity_rank, confidence,"
            " path, link_ok, message, remediation, details, detections, group_key)"
            " VALUES (?,?,'c',?,'t',?,?,'high',?,1,'m',?,?,'[]',?)",
            (made.scan["id"], check, f"{check}:x", severity, SEVERITIES.index(severity), path, remediation,
             json.dumps(details), group))


def vulnerable(made, package, version, fixes, severity="high", ecosystem="npm", path="package-lock.json", **more):
    add(made, "osv", severity, f"{package}{version}{fixes}", path, f"Fix with {fixes}.",
        ecosystem=ecosystem, package=package, version=version, fixed_versions=fixes, **more)


@pytest.fixture
def empty(done):
    with done.db.write() as db:
        db.execute("DELETE FROM finding")
    done.steps = lambda **params: done.client.get(f"/api/scans/{done.scan['id']}/steps", params=params).json()
    return done


def test_steps_merge_a_package(empty):
    vulnerable(empty, "minimist", "1.2.0", ["1.2.3"], "medium")
    vulnerable(empty, "minimist", "1.2.0", ["1.2.6"], "critical")
    vulnerable(empty, "minimist", "0.2.0", ["0.2.1", "1.2.3"], "medium", path="web/package-lock.json")
    vulnerable(empty, "minimist", "1.2.0", ["1.2.6"], "low", "PyPI")
    add(empty, "ruff", "medium")
    add(empty, "ruff", "medium")
    add(empty, "safety", "info", "notice")
    page = empty.steps()
    npm, ruff, pypi = page["items"]
    assert page["total"] == 3
    assert npm == {
        "key": npm["key"], "check": "osv", "rule_id": "osv:x", "title": "t", "severity": "critical",
        "counts": {"critical": 1, "medium": 2}, "count": 3, "files": 2, "path": None, "package": "minimist",
        "versions": ["0.2.0", "1.2.0"], "fixed": "1.2.6",
        "remediation": "Update minimist to 1.2.6 or a later fixed version.",
        "why": "This version has a published security flaw. Whether it can be reached depends on how it is used.",
        "fixable": False,
    }
    assert ruff == {
        "key": "g", "check": "ruff", "rule_id": "ruff:x", "title": "t", "severity": "medium", "counts": {"medium": 2},
        "count": 2, "files": 1, "path": "a.py", "package": None, "versions": [], "fixed": None, "remediation": "Do it.",
        "why": "This is likely a bug: the code can fail or do something other than intended.", "fixable": False,
    }
    assert pypi["key"] != npm["key"] and pypi["path"] == "package-lock.json"
    assert empty.steps(key=npm["key"]) == {"items": [npm], "total": 1, "filtered_total": 3}
    assert empty.steps(key="' OR 1=1 --") == {"items": [], "total": 0, "filtered_total": 0}
    assert empty.steps(limit=1, offset=1) == {"items": [ruff], "total": 3, "filtered_total": 6}
    base = f"/api/scans/{empty.scan['id']}"
    for step in page["items"]:
        found = empty.client.get(f"{base}/findings", params={"step": step["key"]}).json()
        assert found["filtered_total"] == step["count"] and {f["check_key"] for f in found["items"]} == {step["check"]}
        both = {"step": step["key"], "check": step["check"]}
        assert empty.client.get(f"{base}/findings", params=both).json() == found
    assert code(empty.client.get("/api/scans/999/steps")) == (404, "scan_not_found")


@pytest.mark.parametrize(("findings", "fixed"), [
    ([("1.0", ["1.9"]), ("1.0", ["1.10"])], "1.10"),
    ([("7.3.6", ["7.3.8", "8.3.7"]), ("7.3.6", ["7.3.7", "8.0.1"])], "7.3.8"),  # no need for a new major version
    ([("1.1", ["1.2.3", "1.4.1"]), ("1.1", ["1.2.1"])], "1.4.1"),  # 1.x may still have it between 1.2.3 and 1.4.1
    ([("1.1", ["1.2.3", "2.0.5"]), ("1.1", ["2.0.1"])], "2.0.5"),  # 2.0.1 still has the first problem
    ([("1.0", ["1.1"]), ("2.0", ["2.1"])], "2.1"),
    ([("1.0", ["1.1"]), ("1.0", [])], None),
    ([("1.0", ["1.1"]), ("1.0", ["1.2rc1"])], None),
    ([("1.0rc1", ["1.0"])], None),
])
def test_step_version_leaves_nothing_open(empty, findings, fixed):
    for version, fixes in findings:
        vulnerable(empty, "p", version, fixes)
    step, = empty.steps()["items"]
    assert (step["count"], step["fixed"]) == (len(findings), fixed)
    if fixed is None and len(findings) > 1:
        assert step["remediation"].startswith("No single version")


def test_step_version_where_a_flaw_came_back(empty):
    vulnerable(empty, "p", "1.0", ["1.2"], open_from=["2.0.0-rc.1"])
    assert empty.steps()["items"][0]["fixed"] == "1.2"
    vulnerable(empty, "p", "1.0", ["2.1"])
    assert empty.steps()["items"][0]["fixed"] is None  # 2.1 has the first flaw again


def test_search_finds_a_package_whose_message_is_withheld(empty):
    vulnerable(empty, "lod%sh", "1.0", [])
    found = [empty.client.get(f"/api/scans/{empty.scan['id']}/findings", params={"q": q}).json()["filtered_total"]
             for q in ("lod%", "lod_sh")]
    assert found == [1, 0]


def test_step_of_an_unusual_package_name(empty):
    vulnerable(empty, "n" * 499 + "…", "1.0", ["1.1"])
    vulnerable(empty, HIDDEN, "1.0", ["1.1"])
    for step in empty.steps()["items"]:
        assert step["fixed"] is None  # this name can stand for several packages
        assert empty.steps(key=step["key"])["items"] == [step]


def test_step_order(empty):
    for group, *severities in (("a", "high"), ("b", "high", "low"), ("c", "high", "high"), ("e", "high"),
                               ("d", "low", "low", "low", "low"), ("f", "critical")):
        for severity in severities:
            add(empty, "ruff", severity, group)
    assert [s["key"] for s in empty.steps()["items"]] == ["f", "c", "b", "a", "e", "d"]


def test_one_finding(done):
    url = f"/api/scans/{done.scan['id']}/findings"
    every = done.client.get(url).json()
    assert (every["filtered_total"], every["stored_total"], every["detected_total"]) == (4, 4, 4)
    item = every["items"][-1]
    one = done.client.get(url, params={"id": item["id"]}).json()
    assert one == {"items": [item], "filtered_total": 1, "stored_total": 4, "detected_total": 4}
    assert item["why"].startswith("This code is unused")
    for bad in ("0", str(2**63), "x"):
        assert code(done.client.get(url, params={"id": bad})) == (422, "invalid_request")


def test_history(done):
    def scan(state="completed", branch="main", ref=None, safety='{"controls": []}', score=None):
        with done.db.write() as db:
            return db.execute(
                "INSERT INTO scan (repository_id, state, branch, requested_ref, safety, score, severities, finished_at,"
                " created_at, app_version, ruleset_version) VALUES (1,?,?,?,?,?,'{\"low\": 2}','then','','','')",
                (state, branch, ref, safety, score)).lastrowid

    def history(scan):
        return done.client.get(f"/api/scans/{scan}/history").json()["items"]

    first = done.scan["id"]
    old, other, failed, last = scan(safety=None), scan(branch="dev", ref="dev"), scan("failed", None), scan()
    assert [s["id"] for s in history(last)] == [first, old, last]
    assert [s["gaps"] for s in history(last)] == [1, 1, 0]  # no ClamAV, no safety check yet
    assert history(last)[1] == {"id": old, "finished_at": "then", "severities": {"low": 2}, "gaps": 1, "score": None}
    assert [s["id"] for s in history(old)] == [first, old]
    assert [s["id"] for s in history(failed)] == [first, old]
    assert [s["id"] for s in history(other)] == [other]
    assert [s["id"] for s in history(scan("failed", None, "dev", None))] == [other]
    listed, = done.client.get("/api/repositories").json()["items"]
    assert listed["scan"]["gaps"] == 0  # a failed scan has no safety check either
    scored = [scan(score=s) for s in ('{"version": 1, "total": 70}', '{"version": 2, "total": 60}', '{"version": 2, "total": 96}')]
    assert [s["score"] for s in history(scored[-1])][-3:] == [None, 60, 96]  # the first one was counted with other rules
    more = [scan() for _ in range(12)]
    assert [s["id"] for s in history(more[-1])] == more
    assert code(done.client.get("/api/scans/999/history")) == (404, "scan_not_found")


def test_scan_description_and_removal(done):
    s, c = done.scan, done.client
    assert s["repository"]["url"] == "https://github.com/octo/demo"
    assert s["metadata"]["license"] == "MIT"
    assert s["inventory"]["files"] == 3 and s["inventory"]["languages"] == [["Python", 4]]
    assert s["verdict"].startswith("4 problems found, none critical or high.")
    listed = c.get("/api/repositories").json()["items"]
    assert [(r["owner"], r["name"], r["scan"]["id"]) for r in listed] == [("octo", "demo", s["id"])]
    assert c.delete(f"/api/repositories/{listed[0]['id']}").status_code == 204
    assert c.get("/api/repositories").json()["items"] == []
    assert done.db.stored(s["id"]) == 0
    assert code(c.get(f"/api/scans/{s['id']}")) == (404, "scan_not_found")
    assert code(c.delete(f"/api/repositories/{listed[0]['id']}")) == (404, "repository_not_found")


def test_failures_have_plain_messages(lab, repo):
    (repo.path / "HEAD").write_text("ref: refs/heads/main\n")
    lab = lab([RuffCheck])
    empty = lab.wait(lab.submit()["id"])
    assert (empty["state"], empty["error"]["code"]) == ("failed", "no_commits")
    repo.commit(FILES)
    branch = lab.wait(lab.submit("https://github.com/octo/demo/tree/nope")["id"])
    assert branch["error"]["code"] == "branch_not_found" and "nope" not in branch["error"]["message"]


def test_other_websites_cannot_even_read(done, monkeypatch):
    c, probes = done.client, []
    for check in done.worker.checks:
        monkeypatch.setattr(check, "probe", lambda: probes.append(1) or Probe("1.0"))
    for site in ("cross-site", "same-site"):  # same-site is another port of this computer
        for path in ("/api/status", "/%61pi/status", "/api/scans/1"):
            assert code(c.get(path, headers={"Sec-Fetch-Site": site})) == (403, "forbidden")
    assert probes == []
    for headers in ({}, {"Sec-Fetch-Site": "same-origin"}, {"Sec-Fetch-Site": "none"}):
        assert c.get("/api/status", headers=headers).status_code == 200


def test_impossible_file_names_are_just_missing(done, tmp_path, caplog):
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "index.html").write_text("page")
    c = TestClient(create_app(done.db, done.worker, tmp_path / "dist"), base_url="http://127.0.0.1:8765")
    assert c.get("/", headers={"Sec-Fetch-Site": "cross-site"}).text == "page"  # a link to the page works
    for path in ("/a%3Fb", "/a%22b", "/a|b", "/" + "a" * 5000):
        assert code(c.get(path)) == (404, "not_found")
    assert "request failed" not in caplog.text


def test_removed_text_leaves_the_log_even_after_a_busy_moment(done):
    title = done.db.connection.execute("SELECT min(title) FROM finding").fetchone()[0].encode()
    log = done.db.path.with_name(done.db.path.name + "-wal")
    reader = sqlite3.connect(done.db.path, isolation_level=None)
    reader.execute("BEGIN")
    reader.execute("SELECT * FROM finding").fetchall()
    assert done.client.delete("/api/repositories/1").status_code == 204
    assert done.db.log_dirty and title in log.read_bytes()
    reader.execute("ROLLBACK")
    reader.close()
    done.worker.notify()
    end = time.monotonic() + 20
    while done.db.log_dirty and time.monotonic() < end:
        time.sleep(0.05)
    assert log.read_bytes() == b""


def test_start_empties_the_log(tmp_path):
    db = Database(tmp_path / "t.sqlite3")
    log = tmp_path / "t.sqlite3-wal"
    assert log.stat().st_size
    db.recover()
    assert log.stat().st_size == 0
    db.close()
