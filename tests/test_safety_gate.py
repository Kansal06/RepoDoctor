"""The safety gate from download to report: what stops a scan, what does not, and what a dead gate means."""

import gzip
import io
import json
import logging
import subprocess
import sys
import textwrap
import time
import zipfile
from pathlib import Path

import pytest
from conftest import LINK, checks_by_key, fake_github_token

from repodoctor import limits, process, summary
from repodoctor.checks.ruff import RuffCheck
from repodoctor.models import Probe, ScanError, Status
from repodoctor.redact import HIDDEN
from repodoctor.safety import CONTROLS, Blob, Budget, Log, child, clamav, gate

PLAIN = {"a.py": "print(1)\n", "README.md": "# Demo\n\nPrints one number.\n"}
INCOMPLETE = " The safety check was incomplete."


def controls(report) -> dict:
    return {c["key"]: c for c in report.safety["controls"]}


def verdict(report) -> str:
    checks = [(Status(c["status"]), c["finding_count"] or 0) for c in report.checks]
    return summary.verdict(checks, report.severities, report.safety)


class Watch(RuffCheck):
    """Ruff, but it remembers whether it was asked to do anything."""

    calls: list = []

    def run(self, ctx):
        self.calls.append(sorted(p.name for p in ctx.root.iterdir()))
        return super().run(ctx)


@pytest.fixture(autouse=True)
def calls():
    Watch.calls = []
    return Watch.calls


def zeros(size: int) -> bytes:
    return gzip.compress(bytes(size), mtime=0)


def test_ordinary_repository_passes_and_missing_clamav_is_not_a_pass(scan, calls):
    report = scan(PLAIN, [Watch])
    now = controls(report)
    assert list(now) == list(CONTROLS)
    assert now["malware"]["status"] == "unverified" and "ClamAV" in now["malware"]["reason"]
    assert {k for k, c in now.items() if c["status"] not in ("passed", "not_applicable")} == {"malware"}
    assert all(now[k]["status"] == "passed" for k in ("file_size", "file_count", "folders", "git_objects", "resources"))
    assert (report.safety["status"], report.safety["blocked"], report.safety["critical"]) == ("unverified", False, 0)
    assert report.safety["usage"]["peak_memory"] > 0
    assert calls == [["README.md", "a.py"]]
    assert verdict(report).endswith(INCOMPLETE)


def test_a_bomb_stops_everything_before_a_file_is_written(scan, calls, monkeypatch, tmp_path):
    monkeypatch.setattr(limits, "SAFETY_MAX_UNPACKED", limits.MB)
    report = scan({**PLAIN, "data.gz": zeros(4 * limits.MB)}, [Watch])
    assert calls == [] and report.inventory is None
    assert not any(p.name == "a.py" for p in tmp_path.rglob("*"))
    finding, = report.findings
    assert (finding.check, finding.rule_id, finding.severity, finding.path) == (
        "safety", "safety:decompression-bomb", "critical", "data.gz")
    assert finding.message != finding.title  # our own words stay, although no secret check ran
    assert (report.safety["status"], report.safety["blocked"], report.safety["critical"]) == ("threat", True, 1)
    assert controls(report)["decompression"]["status"] == "threat"
    check = checks_by_key(report)["ruff"]
    assert (check["status"], check["reason_code"], check["finding_count"]) == ("unavailable", "blocked", 0)
    assert verdict(report) == "1 confirmed threat found. The other checks were not run."


def test_a_large_but_honest_repository_is_a_limit_and_never_a_threat(scan, calls, monkeypatch):
    monkeypatch.setattr(limits, "MAX_TREE_ENTRIES", 20)
    report = scan({f"src/{i % 5}/file{i}.py": f"x = {i}\n" for i in range(30)}, [Watch])
    assert calls == []
    assert (report.safety["status"], report.safety["blocked"]) == ("limit", True)
    assert (report.safety["critical"], report.safety["suspicious"]) == (0, 0)
    assert [(f.rule_id, f.severity) for f in report.findings] == [("safety:file-count", "info")]
    # Nothing was opened, so nothing but the shape of the repository can have passed.
    assert {k for k, c in controls(report).items() if c["status"] != "unverified"} == {
        "file_count", "folders", "resources"}
    assert verdict(report) == ("This repository has more files than RepoDoctor reads, so it was not checked. "
                               "Its size says nothing about its intent.")


def test_suspicious_files_are_reported_and_the_scan_goes_on(scan, calls):
    report = scan({**PLAIN, "link": (LINK, "/etc/passwd")}, [Watch])
    assert calls == [["README.md", "a.py"]]
    assert [(f.rule_id, f.path, f.severity) for f in report.findings] == [("safety:link-outside", "link", "high")]
    assert (report.safety["status"], report.safety["blocked"], report.safety["suspicious"]) == ("suspicious", False, 1)
    assert verdict(report) == "1 high problem found." + INCOMPLETE


@pytest.mark.parametrize(("name", "value", "act", "sentence"), [
    ("SAFETY_MEMORY", 60 * limits.MB, "keep = [bytearray(1 << 20) for _ in range(200)]", "too much memory"),
    ("SAFETY_CPU", 1, "while True: pass", "too much processor time"),
    ("SAFETY_TIMEOUT", 2, "import time; time.sleep(60)", "too long"),
])
def test_a_gate_that_is_stopped_verifies_nothing(scan, calls, monkeypatch, tmp_path, name, value, act, sentence):
    monkeypatch.setattr(limits, name, value)
    stand_in = tmp_path / "stand_in.py"
    stand_in.write_text(f"import json, sys\nprint(json.dumps('dir/odd.bin'), file=sys.stderr, flush=True)\n{act}\n")
    monkeypatch.setattr(gate, "_CHILD", stand_in)
    report = scan(PLAIN, [Watch])
    finding, = report.findings
    assert (finding.rule_id, finding.path, finding.severity) == ("safety:resource-limit", "dir/odd.bin", "info")
    now = controls(report)
    assert now["resources"]["status"] == "limit"
    others = {k: (c["status"], sentence in (c["reason"] or "")) for k, c in now.items() if k != "resources"}
    assert set(others.values()) == {("unverified", True)}
    assert report.safety["critical"] == 0 and not report.safety["blocked"]
    assert calls and verdict(report).endswith(" 1 limit was reached, so the safety check was incomplete.")


@pytest.mark.parametrize("what", ["processor time", "the scan deadline"])
def test_a_later_file_that_exhausts_a_limit_cannot_hide_a_proven_threat(scan, calls, monkeypatch, tmp_path, what):
    monkeypatch.setattr(limits, "SAFETY_MAX_UNPACKED", limits.MB)
    monkeypatch.setattr(limits, "SAFETY_CPU", 4 if what == "processor time" else 100)
    slow = tmp_path / "slow.py"
    slow.write_text(textwrap.dedent(f"""
        import sys
        sys.path.insert(0, {str(Path(child.__file__).parents[2])!r})
        from repodoctor.safety import child
        def burn(blob, *_):
            while blob.path == "z.txt":
                pass
        child.INSPECTORS += ((burn, ()),)
        sys.exit(child.main())
    """))
    monkeypatch.setattr(gate, "_CHILD", slow)
    seconds = 120 if what == "processor time" else limits.FINALIZE_RESERVE + 6
    report = scan({"a.gz": zeros(4 * limits.MB), "z.txt": "x"}, [Watch], seconds=seconds)
    assert {(f.rule_id, f.path) for f in report.findings} == {
        ("safety:decompression-bomb", "a.gz"), ("safety:resource-limit", "z.txt")}
    assert report.safety["blocked"] and calls == []
    assert controls(report)["decompression"]["status"] == "threat"


def test_gate_invalid_answer_verifies_nothing(scan, monkeypatch):
    original = json.loads
    monkeypatch.setattr("repodoctor.safety.gate.json.loads", lambda text: {**original(text), "hits": [{"control": "x"}]}
                        if '"hits"' in text else original(text))
    assert {c["status"] for c in controls(scan(PLAIN, [Watch])).values()} == {"unverified"}


HIT = {"control": "xml", "kind": "threat", "rule": "entity-expansion", "title": "XML bomb", "message": "m", "fix": "f",
       "path": "a.xml", "strong": False, "details": {}}


@pytest.mark.parametrize("answer", ["", "{", "[]", "[" * 100_000, '{"names": {}, "hits": [], "dropped": 0, "checked": {"xml": "a"}, "gaps": {}}',
                                    '{"names": {}, "hits": [], "dropped": 0, "checked": {}, "gaps": {"xml": 3}}'])
def test_a_damaged_answer_passes_nothing_and_keeps_a_proven_threat(scan, monkeypatch, tmp_path, answer):
    stand_in = tmp_path / "stand_in.py"
    monkeypatch.setattr(gate, "_CHILD", stand_in)
    noise = "print('{' + '\\\"a\\\":{' * 50000, file=sys.stderr)"
    stand_in.write_text(f"import sys\nprint({answer!r}, end='')\n{noise}\n")
    assert {c["status"] for c in controls(scan(PLAIN, [Watch])).values()} == {"unverified"}
    stand_in.write_text(f"import sys\nprint({answer!r}, end='')\nprint({json.dumps(HIT)!r}, file=sys.stderr)\n")
    report = scan(PLAIN, [Watch])
    assert report.safety["blocked"] and [f.path for f in report.findings] == ["a.xml"]


def test_clamav_that_exhausts_a_limit_is_abnormal_resource_use(scan, monkeypatch):
    monkeypatch.setattr(clamav, "probe", lambda *_: Probe("1.0"))
    monkeypatch.setattr(clamav, "scan", lambda *a, log, **k: log.gap("malware", "x") or "memory_limit")
    now = controls(scan(PLAIN, [Watch]))
    assert (now["resources"]["status"], now["resources"]["reason"]) == (
        "limit", "ClamAV used too much memory and was stopped.")
    assert now["malware"]["status"] == "unverified"


def test_clamav_never_gets_a_file_of_a_repository_with_a_proven_threat(scan, monkeypatch):
    monkeypatch.setattr(limits, "SAFETY_MAX_UNPACKED", limits.MB)
    monkeypatch.setattr(clamav, "probe", lambda *_: Probe("1.0"))
    monkeypatch.setattr(clamav, "scan", lambda *a, **k: pytest.fail("ClamAV was started"))
    now = controls(scan({**PLAIN, "data.gz": zeros(4 * limits.MB)}, [Watch]))
    assert "another confirmed threat" in now["malware"]["reason"]


def test_thousands_of_hostile_names_do_not_use_up_the_time_of_the_report(scan):
    name = "token-" * 40 + "x"
    link = (LINK, "/etc/passwd")
    long = {"/".join([f"{i:03}", *[name] * 16]): link for i in range(300)}
    started = time.monotonic()
    report = scan({**PLAIN, **long}, [Watch])
    assert time.monotonic() - started < 40
    assert 0 < report.safety["suspicious"] <= 200 and controls(report)["symlinks"]["status"] == "suspicious"


def test_a_noisy_rule_cannot_push_out_another_one():
    log = Log()
    for i in range(500):
        log.hit("malware", "suspicious", "noisy", "t", "m", "f", f"{i}")
    log.hit("xml", "suspicious", "rare", "t", "m", "f", "x")
    log.hit("malware", "suspicious", "noisy", "t", "m", "f", "strong", strong=True)
    assert [h.path for h in log.hits[-2:]] == ["x", "strong"]
    assert (len(log.hits), log.dropped, log.gaps["malware"]["count"]) == (102, 400, 400)


def test_a_file_above_the_limit_is_not_even_read_by_git(scan, monkeypatch):
    monkeypatch.setattr(limits, "SAFETY_MAX_FILE", 3000)
    sent = []
    original = process.Stream.send
    monkeypatch.setattr(process.Stream, "send", lambda self, data: sent.append(data) or original(self, data))
    report = scan({**PLAIN, "big.txt": "x" * 5000}, [Watch])
    assert len(sent) == len(PLAIN)
    assert {s["reason"]: s["examples"] for s in report.inventory["skipped"]} == {"too_large": ["big.txt"]}


def test_a_later_check_that_exhausts_a_limit_is_abnormal_resource_use(scan):
    class Greedy(RuffCheck):
        def run(self, ctx):
            from repodoctor.checks import base
            done = process.Result("timed_out", None, 1, ctx.scratch, ctx.scratch, 0, 0)
            return base.not_exited(done, 1)

    resources = controls(scan(PLAIN, [Greedy]))["resources"]
    assert (resources["status"], resources["reason"]) == ("limit", "Python code: It took too long and was stopped.")


@pytest.mark.parametrize("path", ["big.gz", "d/" * 12 + "a.gz"])
def test_a_file_that_is_never_opened_leaves_no_control_passed(scan, monkeypatch, path):
    monkeypatch.setattr(limits, "SAFETY_MAX_FILE", 3000)
    monkeypatch.setattr(limits, "SAFETY_MAX_FOLDER_DEPTH", 10)
    now = controls(scan({**PLAIN, path: zeros((4 if path == "big.gz" else 1) * limits.MB)}, [Watch]))
    opened = ("decompression", "nested_archive", "archive_paths", "xml", "sparse", "signature", "malware", "install_scripts")
    assert {k: now[k]["status"] for k in opened} == dict.fromkeys(opened, "unverified")


def test_an_archive_that_cannot_be_opened_leaves_malware_unverified(scan):
    now = controls(scan({**PLAIN, "a.7z": b"7z\xbc\xaf\x27\x1c" + bytes(40)}, [Watch]))
    assert {k: now[k]["status"] for k in ("decompression", "nested_archive", "archive_paths", "malware")} == dict.fromkeys(
        ("decompression", "nested_archive", "archive_paths", "malware"), "unverified")
    assert "7z" in now["malware"]["reason"]
    assert "ClamAV is not installed" in now["malware"]["reason"]  # both reasons are shown


@pytest.mark.parametrize(("outcome", "code"), [("memory_limit", "resource_limit"), ("cpu_limit", "resource_limit"),
                                               ("disk_limit", "disk_full")])
def test_git_that_breaks_a_limit_is_not_called_a_network_error(scan, monkeypatch, outcome, code):
    original = process.run
    monkeypatch.setattr(process, "run", lambda *a, name, **k: process.Result(outcome, None, 1, Path(), Path())
                        if name.startswith("fetch") else original(*a, name=name, **k))
    with pytest.raises(ScanError) as error:
        scan(PLAIN, [Watch])
    assert error.value.code == code


def test_names_inside_archives_are_cleaned(scan):
    data, token = io.BytesIO(), fake_github_token()
    with zipfile.ZipFile(data, "w") as z:
        z.writestr(f"../{token}/x.txt", "x")
    report = scan({**PLAIN, "a.zip": data.getvalue()}, [Watch])
    finding, = [f for f in report.findings if f.rule_id == "safety:archive-path-escape"]
    text = json.dumps([finding.message, finding.details])
    assert token not in text and HIDDEN in text


def test_the_log_names_controls_and_never_files(scan, caplog):
    caplog.set_level(logging.INFO, "repodoctor")
    scan({**PLAIN, "private-name": (LINK, "/etc/shadow")}, [Watch])
    event, = [json.loads(r.message) for r in caplog.records if '"event": "safety"' in r.message]
    assert (event["status"], event["controls"]["symlinks"]) == ("suspicious", "suspicious")
    assert "private-name" not in caplog.text and "shadow" not in caplog.text


def test_api_and_storage(lab, repo, monkeypatch):
    monkeypatch.setattr(limits, "SAFETY_MAX_UNPACKED", limits.MB)
    repo.commit({**PLAIN, "data.gz": zeros(4 * limits.MB)})
    lab = lab([Watch])
    scan = lab.wait(lab.submit()["id"])
    assert (scan["state"], scan["inventory"], scan["severities"]) == ("completed", None, {"critical": 1})
    assert scan["verdict"] == "1 confirmed threat found. The other checks were not run."
    assert scan["safety"]["controls"][0] == {
        "key": "decompression", "label": "Decompression bombs", "group": "bombs", "status": "threat", "count": 1,
        "checked": None, "reason": None,  # it was stopped, so it was not examined to its end
    }
    group, = lab.client.get(f"/api/scans/{scan['id']}/groups?check=safety").json()["items"]
    assert (group["severity"], group["category"], group["details"]["kind"]) == ("critical", "Security", "threat")
    assert group["why"] and group["remediation"]
    listed, = lab.client.get("/api/repositories").json()["items"]
    # the check that was not run, and malware without ClamAV
    assert (listed["scan"]["gaps"], listed["scan"]["checked"]) == (2, False)
    assert lab.wait_clean(scan["id"])["source_deleted"]


def test_missing_clamav_is_a_gap_in_the_list_and_a_missing_tool(lab, repo):
    repo.commit(PLAIN)
    lab = lab([Watch])
    lab.wait(lab.submit()["id"])
    listed, = lab.client.get("/api/repositories").json()["items"]
    assert (listed["scan"]["severities"], listed["scan"]["gaps"], listed["scan"]["checked"]) == ({}, 1, True)
    tools = {t["tool"]: t for t in lab.client.get("/api/status").json()["tools"]}
    assert (tools["ClamAV"]["found"], tools["ClamAV"]["reason"]) == (False, "ClamAV is not installed on this computer.")


def test_a_report_from_before_the_safety_check_says_so(lab, repo):
    repo.commit(PLAIN)
    lab = lab([Watch])
    scan = lab.wait(lab.submit()["id"])
    with lab.db.write() as db:
        db.execute("UPDATE scan SET safety=NULL")
    old = lab.get(scan["id"])
    assert old["safety"] is None
    assert old["verdict"].endswith(" This report is from before the safety check existed. Scan again to add it.")
    assert lab.client.get("/api/repositories").json()["items"][0]["scan"]["gaps"] == 1


def test_an_inspector_that_crashes_is_a_gap(monkeypatch):
    def crash(*_):
        raise KeyError("text from the repository")

    seen = []
    monkeypatch.setattr(child, "INSPECTORS", ((crash, ("xml",)), (lambda blob, *_: seen.append(blob.path), ())))
    log = Log()
    child.look(Blob("a.xml", b"<a/>"), log, Budget(10))
    assert log.gaps["xml"]["count"] == 1 and "text from" not in str(log.gaps)
    assert seen == ["a.xml"]  # the other inspectors still ran


def test_the_child_cannot_use_the_network_start_programs_or_write_elsewhere(tmp_path):
    (tmp_path / "in").mkdir()
    code = textwrap.dedent("""
        import _winapi, os, socket, sqlite3, subprocess, sys
        from pathlib import Path
        sys.path.insert(0, sys.argv[1])
        from repodoctor.safety import child
        inside, outside = Path(sys.argv[2], "in"), Path(sys.argv[2])
        (outside / "old").write_text("x")
        child._lock_down(str(inside))
        (inside / "ok").write_text("x")
        assert (outside / "old").read_text() == "x"
        for name, act in {
            "network": lambda: socket.create_connection(("127.0.0.1", 9), 1),
            "program": lambda: subprocess.run([sys.executable, "-V"]),
            "system": lambda: os.system("ver"),
            "write": lambda: (outside / "new").write_text("x"),
            "sibling": lambda: Path(str(inside) + "side").write_text("x"),
            "delete": lambda: (outside / "old").unlink(),
            "raw program": lambda: _winapi.CreateProcess(None, "cmd /c ver", None, None, False, 0, None, None, None),
            "empty": lambda: os.truncate(outside / "old", 0),
            "folder": lambda: (outside / "folder").mkdir(),
            "database": lambda: sqlite3.connect(outside / "db"),
            "share": lambda: open(r"\\\\127.0.0.1\\none\\x"),
            "share 2": lambda: open("//127.0.0.1/none/x"),
        }.items():
            try:
                act()
                print(name, "was allowed")
            except PermissionError:
                pass
    """)
    root = str(Path(child.__file__).parents[2])
    done = subprocess.run([sys.executable, "-I", "-c", code, root, str(tmp_path)], capture_output=True, text=True)
    assert (done.stdout, done.stderr, done.returncode) == ("", "", 0)
