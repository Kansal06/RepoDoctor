"""The key for private repositories: where it is kept, when it is used, and that nobody else gets it."""

import base64
import json
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import fastapi.testclient  # noqa: F401 - before httpx.Client is replaced
import httpx
import pytest
import pywintypes

from repodoctor import key, process
from repodoctor.checks.links import LinksCheck
from repodoctor.models import Target

KEY = "github" + "_pat_" + "11ABCDEFG0" + "x7Qm" * 12
SIGNED = "Basic " + base64.b64encode(f"x-access-token:{KEY}".encode()).decode()


@pytest.fixture
def github(monkeypatch):
    """What api.github.com answers. The requests are kept."""
    made = type("GitHub", (), {})()
    made.reply, made.requests = httpx.Response(200, json={"login": "octo"}), []

    def answer(request):
        made.requests.append(request)
        if isinstance(made.reply, Exception):
            raise made.reply
        return made.reply

    real = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **options: real(transport=httpx.MockTransport(answer), **options))
    yield made
    key.delete()


@pytest.fixture
def server(repo, tools):
    """A Git server that wants the key, like GitHub for a private repository."""
    made = type("Server", (), {})()
    made.seen, made.public, made.refusal = [], False, (401, b"")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def _answer(self, status, body=b"", kind="text/plain"):
            self.send_response(status)
            if status == 401:
                self.send_header("WWW-Authenticate", 'Basic realm="GitHub"')
            if status == 301:
                self.send_header("Location", made.moved)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _git(self, *args, data=b""):
            return subprocess.run([tools.git, "upload-pack", "--stateless-rpc", *args, str(repo.path)], input=data,
                                  capture_output=True, check=True).stdout

        def _refused(self):
            sign = self.headers.get("Authorization")
            made.seen.append(sign)
            if made.public or sign == SIGNED and made.refusal[0] == 401 and not made.refusal[1]:
                return False
            self._answer(*(made.refusal if sign else (401, b"")))
            return True

        def do_GET(self):
            if not self._refused():
                self._answer(200, b"001e# service=git-upload-pack\n0000" + self._git("--advertise-refs"),
                             "application/x-git-upload-pack-advertisement")

        def do_POST(self):
            data = self.rfile.read(int(self.headers["Content-Length"]))
            if not self._refused():
                self._answer(200, self._git(data=data), "application/x-git-upload-pack-result")

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    made.address = f"http://127.0.0.1:{httpd.server_port}/octo/demo.git"
    yield made
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture
def private(lab, repo, server, monkeypatch):
    repo.commit({"README.md": "# Demo\n\n[Guide](GUIDE.md)\n", "Guide.md": "# Guide\n", "a.py": "print(1)\n"})
    made = lab([LinksCheck])
    remote = made.worker.remote
    made.key, made.asked = None, []
    monkeypatch.setattr(remote, "protocol", "http")
    monkeypatch.setattr(remote, "url", lambda _: server.address)
    monkeypatch.setattr(remote, "key", lambda: made.key)
    monkeypatch.setattr(remote, "metadata", lambda _, used=None: made.asked.append(used))
    return made


def test_kept_by_windows_and_never_shown(lab, github):
    client = lab([]).client
    assert client.get("/api/key").json() == {"saved": False, "login": None, "expires": None}
    github.reply.headers["GitHub-Authentication-Token-Expiration"] = "2027-03-22 10:00:00 UTC"
    saved = client.put("/api/key", json={"key": f"  {KEY}\n"})
    assert saved.json() == client.get("/api/key").json() == {"saved": True, "login": "octo", "expires": "2027-03-22"}
    assert KEY not in saved.text and key.read() == KEY
    assert github.requests[0].headers["Authorization"] == f"Bearer {KEY}" and github.requests[0].url.host == "api.github.com"
    assert client.delete("/api/key").status_code == client.delete("/api/key").status_code == 204
    assert key.read() is None and client.get("/api/key").json()["saved"] is False


@pytest.mark.parametrize(("text", "reply", "code"), [
    ("gh" + "p_" + "a" * 36, None, "wrong_key"), ("a1" * 20, None, "wrong_key"),
    ("", None, "invalid_key"), (KEY[:20], None, "invalid_key"), (KEY + " " + KEY, None, "invalid_key"), (KEY + "é", None, "invalid_key"),
    ("x" * 1001, None, "invalid_request"),
    (KEY, httpx.Response(401, json={"message": "Bad credentials"}), "key_refused"),
    (KEY, httpx.Response(403, json={}), "network_error"), (KEY, httpx.Response(200, text="<html>"), "network_error"),
    (KEY, httpx.Response(200, json=[]), "network_error"), (KEY, httpx.ConnectError(KEY), "network_error"),
])
def test_refused_keys_are_not_kept_or_repeated(lab, github, caplog, text, reply, code):
    github.reply = reply
    answer = lab([]).client.put("/api/key", json={"key": text})
    assert (answer.status_code, answer.json()["error"]["code"]) == (422, code)
    assert key.read() is None and bool(github.requests) == (reply is not None)
    assert not text or text not in answer.text + caplog.text


def test_only_pages_of_repodoctor_can_change_it(lab, github):
    client = lab([]).client
    for headers in ({"X-RepoDoctor": ""}, {"Sec-Fetch-Site": "cross-site"}, {"Host": "evil.example"}):
        assert client.put("/api/key", json={"key": KEY}, headers=headers).status_code in (400, 403)
        assert client.delete("/api/key", headers=headers).status_code in (400, 403)
    assert key.read() is None


def test_private_repository(private, server, monkeypatch, caplog):
    ended = private.wait(private.submit()["id"])
    assert (ended["state"], ended["error"]["code"]) == ("failed", "not_found_or_private")
    assert "add a key on the start page" in ended["error"]["message"] and set(server.seen) == {None}

    started, real = [], process._start
    monkeypatch.setattr(process, "_start", lambda argv, *a, **k: started.append((list(map(str, argv)), k["env"])) or real(argv, *a, **k))
    private.key = KEY
    server.seen.clear()
    scan = private.wait(private.submit()["id"])
    assert scan["state"] == "completed" and scan["severities"] == {"low": 1} and private.asked == [KEY]
    assert server.seen[0] is None and set(server.seen[1:]) == {SIGNED}  # without it first

    # Only Git commands that go online have it, and never on the command line.
    secret = (KEY, SIGNED.split()[1])
    holders = [argv for argv, env in started if any(s in str(env) for s in secret)]
    assert holders and all({"ls-remote", "init", "fetch"} & set(argv) for argv in holders) and len(holders) < len(started)
    assert not any(s in str(argv) for argv, _ in started for s in secret)
    files = b"".join(p.read_bytes() for p in private.folder.rglob("*") if p.is_file() and "remote.git" not in p.parts and p.name != "lock")
    assert not any(s in caplog.text + json.dumps(scan) or s.encode() in files for s in secret)

    private.client.post(f"/api/scans/{scan['id']}/fix")
    end = time.monotonic() + 60
    while (fix := private.client.get(f"/api/scans/{scan['id']}/fix").json())["state"] == "running" and time.monotonic() < end:
        time.sleep(0.05)
    assert fix["state"] == "done" and fix["result"]["fixed"]["links"] == 1


def test_a_public_repository_never_gets_the_key(private, server):
    server.public, private.key = True, KEY
    assert private.wait(private.submit()["id"])["state"] == "completed"
    assert set(server.seen) == {None} and private.asked == [None]


@pytest.mark.parametrize(("refusal", "code", "words"), [
    ((401, b"expired"), "key_refused", "no longer accepts your key"),
    ((403, b"Write access to repository not granted."), "not_found_or_private", "your key cannot open it"),
    ((404, b"Repository not found."), "not_found_or_private", "your key cannot open it"),
])
def test_a_key_that_does_not_fit(private, server, refusal, code, words):
    server.refusal, private.key = refusal, KEY
    ended = private.wait(private.submit()["id"])
    assert ended["error"]["code"] == code and words in ended["error"]["message"]


def test_the_key_does_not_follow_a_redirect(private, server, monkeypatch):
    seen = []

    class Elsewhere(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            seen.append(self.headers.get("Authorization"))
            self.send_error(404)

    with ThreadingHTTPServer(("127.0.0.1", 0), Elsewhere) as other:
        threading.Thread(target=other.serve_forever, daemon=True).start()
        server.refusal, server.moved, private.key = (301, b""), f"http://localhost:{other.server_port}/new/demo.git/info/refs", KEY
        ended = private.wait(private.submit()["id"])
        other.shutdown()
    assert ended["error"]["code"] == "repository_moved" and SIGNED in server.seen and seen == []


def test_a_key_that_windows_does_not_delete(lab, monkeypatch):
    def fail(*_):
        raise pywintypes.error(5, "CredDelete", "Access is denied.")

    monkeypatch.setattr(key.win32cred, "CredDelete", fail)
    reply = lab([]).client.delete("/api/key")
    assert (reply.status_code, reply.json()["error"]["code"]) == (500, "key_not_deleted")


def test_the_real_remote(github):
    from repodoctor.intake import GitHub

    github.reply = httpx.Response(200, json={"visibility": "private"})
    remote, target = GitHub(), Target("octo", "demo")
    assert remote.key() is None
    assert remote.metadata(target)["visibility"] == remote.metadata(target, KEY)["visibility"] == "private"
    assert [r.headers.get("Authorization") for r in github.requests] == [None, f"Bearer {KEY}"]
