"""Follow credentials through a live scan, including progress updates and failed checks."""

import dataclasses
import logging
from base64 import b64encode
from hashlib import sha256

import pytest
from conftest import fake_aws_key, fake_github_token

from repodoctor.checks import EslintCheck, GitleaksCheck, LinksCheck, ReadmeCheck, RuffCheck
from repodoctor.redact import HIDDEN, HIDDEN_LINE

pytestmark = pytest.mark.real


@pytest.fixture
def canary(repo):
    aws, github = fake_aws_key(), fake_github_token()
    shop = "sh" + "pat_" + "cd12ab50fe968374" + "758cafe03a9b2d46"
    weak = "hunter" + "2-canary"
    encoded = b64encode(github.encode()).decode()
    body = b64encode(b"parcel test material " * 4).decode()
    key = "-----BEGIN " + "PRIVATE KEY-----\n" + body[:64] + "\n" + body[64:] + "\n-----END " + "PRIVATE KEY-----"
    branch = f"release/{github}"
    repo.commit({
        "service.py": f'def start():\n    preview = "{github}"\n    password = "{weak}"\n    return True\n',
        "client.ts": f'const header = "{aws}";\n',
        "README.md": f"# {github}\n\n[Manual](lost.md?session={aws}#{github})\n[Build](build/{aws}/info.md)\n",
        f"cache/{github}.py": "import math\n",
        f"{aws}/worker.py": "import json\n",
        "windows.py": f'# store\r\npayload = "{shop}"\r\nsend(payload)\r\n',
        "classic.py": f'# legacy\rlaunch("{aws}")\r',
        "broken.py": f'record = "{github}" +\n',
        "signing.py": f'bundle = """{key}"""\nregister(bundle)\n',
        "encoded.py": f'encoded = "{encoded}"\ntransmit(encoded)\n',
    }, branch=branch)
    (repo.path / "HEAD").write_text(f"ref: refs/heads/{branch}\n")
    values = [aws, github, shop, weak, encoded, key, body]
    # Every longer fragment contains at least one of these overlapping windows.
    needles = {v.encode() for v in values}
    needles.update(v[i:i + 12].encode() for v in values for i in range(len(v) - 11))
    return {"description": f"Deploy with {aws}"}, needles


@pytest.mark.parametrize(("mode", "status", "reason"), [
    ("real", "findings", None),
    ("missing", "unavailable", "not_installed"),
    ("crash", "failed", "tool_error"),
])
def test_secret_canary(canary, lab, tools, fake_exe, caplog, tmp_path, mode, status, reason):
    if not tools.git or not tools.ruff or not EslintCheck(tools).probe().version:
        pytest.skip("The canary requires Git, Ruff and ESLint.")
    if mode == "missing":
        tools = dataclasses.replace(tools, gitleaks=None)
    elif mode == "crash":
        crash = fake_exe("gitleaks", """
import pathlib, sys
if "version" in sys.argv:
    print("8.30.1")
    sys.exit(0)
print(pathlib.Path("service.py").read_text(), file=sys.stderr)
raise RuntimeError("scanner crashed")
""")
        tools = dataclasses.replace(tools, gitleaks=crash)
    elif not tools.gitleaks:
        pytest.skip("Gitleaks is missing.")

    metadata, needles = canary
    outputs = []
    live = []

    def capture(response):
        request = response.request
        headers = b"\n".join(b": ".join(pair) for pair in response.headers.raw)
        outputs.append((str(request.url), headers + b"\n" + response.read()))
        if request.method == "GET" and request.url.path.rsplit("/", 1)[-1].isdigit():
            live.append(response.json()["state"])

    caplog.set_level(logging.DEBUG)
    logfile = tmp_path / "canary.log"
    handler = logging.FileHandler(logfile, encoding="utf-8")
    logging.getLogger().addHandler(handler)
    try:
        app = lab([RuffCheck, EslintCheck, GitleaksCheck, ReadmeCheck, LinksCheck], tools=tools, metadata=metadata)
        app.client.event_hooks["response"].append(capture)
        scan_id = app.submit()["id"]
        # Lab.wait polls the scan endpoint. The hook sees every response, including the POST.
        scan = app.wait(scan_id)
        assert scan["state"] == "completed", scan["error"]
        assert app.wait_clean(scan_id)["source_deleted"] is True
        pages = {}
        for endpoint, count in (("groups", "group_total"), ("findings", "filtered_total")):
            items = pages[endpoint] = []
            while True:
                page = app.client.get(f"/api/scans/{scan_id}/{endpoint}", params={
                    "limit": 3, "offset": len(items),
                }).json()
                assert page["items"]
                items.extend(page["items"])
                assert len(items) <= page[count]
                if len(items) == page[count]:
                    break
        repos = app.client.get("/api/repositories").json()["items"]
    finally:
        logging.getLogger().removeHandler(handler)
        handler.close()

    log_bytes = logfile.read_bytes()
    outputs.extend([("caplog", caplog.text.encode()), ("file log", log_bytes)])
    for suffix in ("", "-wal", "-shm"):
        path = app.db.path.with_name(app.db.path.name + suffix)
        outputs.append((path.name, path.read_bytes()))
    assert [name for name, data in outputs if any(piece in data for piece in needles)] == []
    assert "running" in live
    assert "check gitleaks" in caplog.text and b"check gitleaks" in log_bytes
    assert scan["branch"] == f"release/{HIDDEN}"
    assert scan["metadata"] == {"description": f"Deploy with {HIDDEN}" if mode == "real" else HIDDEN}
    assert [(r["scan"]["id"], r["scan"]["branch"]) for r in repos] == [(scan_id, scan["branch"])]
    checks = {c["key"]: c for c in scan["checks"]}
    assert {k: c["status"] for k, c in checks.items()} == {
        "ruff": "partial", "eslint": "findings", "gitleaks": status, "links": "findings", "readme": "findings",
    }
    assert checks["gitleaks"]["reason_code"] == reason
    findings = pages["findings"]
    assert sum(g["count"] for g in pages["groups"]) == len(findings) == app.db.stored(scan_id)
    assert {(f["rule_id"], f["path"], f["start_line"]) for f in findings
            if f["check_key"] in ("ruff", "eslint", "links")} == {
        ("ruff:F841", "service.py", 2), ("ruff:F841", "service.py", 3),
        ("ruff:F401", f"cache/{HIDDEN}.py", 1), ("ruff:F401", f"{HIDDEN}/worker.py", 1),
        ("ruff:F821", "windows.py", 3), ("ruff:F821", "classic.py", 2),
        ("ruff:F821", "signing.py", 5), ("ruff:F821", "encoded.py", 2),
        ("ruff:invalid-syntax", "broken.py", 1),
        ("eslint:@typescript-eslint/no-unused-vars", "client.ts", 1),
        ("links:missing-file", "README.md", 3), ("links:missing-file", "README.md", 4),
    }
    assert all(f["github_url"] is None for f in findings if HIDDEN in f["path"])
    assert scan["comparable"] is (mode == "real")
    if mode == "real":
        secrets = [f for f in findings if f["check_key"] == "gitleaks"]
        assert all(f["excerpt"] is None for f in secrets)
        assert {(f["rule_id"], f["path"], f["start_line"], f["end_line"]) for f in secrets
                if f["path"] in ("signing.py", "windows.py", "encoded.py", "service.py")} == {
            ("gitleaks:private-key", "signing.py", 1, 4),
            ("gitleaks:shopify-access-token", "windows.py", 2, 2),
            ("gitleaks:github-pat", "encoded.py", 1, 1),
            ("gitleaks:github-pat", "service.py", 2, 2),
        }
        weak, = [f for f in findings if f["path"] == "service.py" and f["start_line"] == 3]
        assert [line["t"] for line in weak["excerpt"]] == ["def start():", HIDDEN_LINE, HIDDEN_LINE, "    return True"]
    else:
        rows, total = app.db.findings(scan_id, len(findings), 0)
        assert len(rows) == total == len(findings)
        assert all(f["excerpt"] is None and f["fingerprint"] is None for f in [*rows, *findings])
        assert all(f["message"] == f["title"] for f in findings)
        assert app.db.scan(scan_id)["comparable"] == 0


def test_fingerprints(scan, tools):
    if not tools.git or not tools.ruff or not tools.gitleaks:
        pytest.skip("Fingerprints require Git, Ruff and Gitleaks.")
    block = "    # ready\n    dispatch(batch)\n    # sent\n"
    original = "def ship(batch):\n" + block * 2
    expected = [
        sha256(f'["fp1","ruff:F821","ship.py","# ready dispatch(batch) # sent",{i}]'.encode()).hexdigest()
        for i in range(2)
    ]
    for source, lines in [
        (original, [3, 6]), (original, [3, 6]),
        ("# Scheduled deliveries\n\n" + original, [5, 8]),
        (original.replace("    ", "\t"), [3, 6]),
    ]:
        report = scan({"ship.py": source}, [RuffCheck, GitleaksCheck])
        assert report.comparable is True
        assert [(f.rule_id, f.path, f.start_line, f.fingerprint) for f in report.findings] == [
            ("ruff:F821", "ship.py", n, fp) for n, fp in zip(lines, expected, strict=True)
        ]
