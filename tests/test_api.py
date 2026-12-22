"""Request guards, error shapes, filters and paging."""

import sqlite3
import time

import pytest
from fastapi.testclient import TestClient

from repodoctor.app import create_app
from repodoctor.checks.gitleaks import GitleaksCheck
from repodoctor.checks.ruff import RuffCheck
from repodoctor.db import Database
from repodoctor.models import Probe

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
