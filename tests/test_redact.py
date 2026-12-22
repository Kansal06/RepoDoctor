"""What may be stored after a secret was found, and after the search for secrets failed."""

import dataclasses
import json
from base64 import b64encode

import pytest
from conftest import checks_by_key, fake_aws_key, fake_github_token

from repodoctor.checks import GitleaksCheck, RuffCheck, gitleaks
from repodoctor.models import CheckResult, FileEntry, Inventory, RawFinding, Status
from repodoctor.redact import HIDDEN, HIDDEN_LINE, Cleaner, SafeFinding, finalize

# No known shape, so only Gitleaks' generic rule can find it, and only next to a telling name.
PLAIN = "zK9+xQ4v/" + "Tn2LpW7rB1m"
# A shape that Gitleaks knows and Python's own list of shapes does not.
AGE = "AGE-SECRET-" + "KEY-1" + "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L" + "QPZRY9X8GF2TVDW0S3JN54KHCE"
PEM_BODY = b64encode(b"parcel test material " * 4).decode()
PEM = ["-----BEGIN " + "PRIVATE KEY-----", PEM_BODY[:64], PEM_BODY[64:], "-----END " + "PRIVATE KEY-----"]
ABOUT = {"category": "Code quality", "tool": "T", "version": "1"}


def raw(path="a.py", line=1, end=None, **more):
    return RawFinding(**{"rule_id": "ruff:F401", "title": "Unused import", "severity": "low", "confidence": "high",
                         "message": "raw message", "remediation": "Remove it.", "path": path, "start_line": line,
                         "end_line": end or line} | more)


@pytest.fixture
def redact(tmp_path):
    """redact(files, findings, secrets) -> Redacted, as if these were the results of two checks."""

    def go(files, findings, secrets=(), *, key="ruff", secret_status=Status.findings, trusted=True):
        for path, data in files.items():
            (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / path).write_bytes(data if isinstance(data, bytes) else data.encode())
        return finalize({
            key: CheckResult(Status.findings, findings=findings),
            "gitleaks": CheckResult(secret_status, findings=list(secrets), lines_trusted=trusted),
        }, {key: ABOUT, "gitleaks": ABOUT}, tmp_path, Inventory([FileEntry(p, 1, True) for p in files]))

    return go


@pytest.fixture
def shown(redact):
    """shown(text, line) -> the excerpt's lines for a finding there, when no secret was detected."""

    def go(text, line=1, path="a.py"):
        finding, = redact({path: text}, [raw(path, line)]).findings
        return finding.excerpt and [row["t"] for row in finding.excerpt]

    return go


def secret(value, path="a.py", line=1, end=None):
    return raw(path, line, end, rule_id="gitleaks:x", is_secret=True, values=(value,))


# The cleaner

@pytest.mark.parametrize(("values", "text", "expected"), [
    (["abcdefgh"], "x abcdefgh y abcdefgh", f"x {HIDDEN} y {HIDDEN}"),
    (["abcdefgh", "efghijkl"], "<abcdefghijkl>", f"<{HIDDEN}>"),
    (["abcdefgh", "xabcdefghx"], "xabcdefghx abcdefgh", f"{HIDDEN} {HIDDEN}"),
    (["ababab"], "<abababab>", f"<{HIDDEN}>"),
    (["a.c+(d)[e]*$\\"], "a.c+(d)[e]*$\\ abc+d", f"{HIDDEN} abc+d"),
    (["possible"], "possible", HIDDEN),
])
def test_known_values(values, text, expected):
    assert Cleaner(values).text(text) == expected


@pytest.mark.parametrize("value", ["", "a", "admin", "secret", "password", "Token"])
def test_ordinary_words_are_not_blanked(value):
    text = "Possible secret: a Token or password of the admin"
    assert Cleaner([value]).text(text) == text


def test_the_cut_comes_after_the_cleaning():
    assert Cleaner([PLAIN]).text("x" * 8 + PLAIN, 14) == "x" * 8 + HIDDEN[:5] + "…"


@pytest.mark.parametrize(("text", "expected"), [
    ("see https://" + "user:" + "pw@host/x", f"see https://{HIDDEN}@host/x"),
    ("see https://" + PLAIN[:3] + "@host/x", f"see https://{HIDDEN}@host/x"),
    ("https://host/@user", "https://host/@user"),
])
def test_credentials_in_an_address(text, expected):
    assert Cleaner().text(text) == expected


# Which text is the secret

@pytest.mark.parametrize(("rule", "match", "value"), [
    ("generic-api-key", f'api_key = "{PLAIN}"', PLAIN),
    ("generic-api-key", f"api_key = {PLAIN}\r", PLAIN),
    ("curl-auth-user", "curl -u bob:" + "zK9Qw7x ", "zK9Qw7x"),
    ("curl-auth-header", f'curl https://api.example.com/v1 -H "Authorization: Bearer {PLAIN}"', PLAIN),
    ("generic-api-key", b64encode(f'api_key = "{PLAIN}"'.encode()).decode(), PLAIN),
    ("private-key", "\r\n".join(PEM), PEM[1]),
])
def test_value_is_taken_out_of_the_match(rule, match, value):
    values = gitleaks._values(rule, match)
    assert value in values
    assert not {"Authorization", "//api.example.com/v1", "api_key"} & set(values)


def test_every_rule_can_be_read():
    # A rule that Python cannot read would leave its secrets unknown.
    assert [r for r, about in gitleaks._config()[1].items() if "regex" in about and not gitleaks._pattern(r)] == []


# Every stored field

def test_no_field_keeps_a_known_value(redact):
    finding = raw(f"lib/{PLAIN}.py", 1, rule_id=f"osv:{PLAIN}", title=f"T {PLAIN}", message=f"M {PLAIN}",
                  remediation=f"R {PLAIN}", help_url=f"https://e.com/{PLAIN}",
                  details={"package": PLAIN, "advisories": [PLAIN], PLAIN: 1}, group=("npm", PLAIN))
    files = {f"lib/{PLAIN}.py": f"use({PLAIN})\n", "env.txt": f"api_key = {PLAIN}\n"}
    result = redact(files, [finding], [secret(PLAIN, "env.txt")], key="osv")
    safe = next(f for f in result.findings if f.check == "osv")
    assert PLAIN not in repr(result.findings)
    assert (safe.path, safe.link_ok, safe.help_url) == (f"lib/{HIDDEN}.py", False, None)
    assert safe.details == {"package": HIDDEN, "advisories": [HIDDEN], HIDDEN: 1}
    assert [row["t"] for row in safe.excerpt] == [HIDDEN_LINE]
    # The hash of the group must come from the cleaned name, or a short secret could be guessed from it.
    again = raw("env.txt", 1, rule_id=f"osv:{HIDDEN}", group=("npm", HIDDEN))
    other = redact(files, [again], [secret(PLAIN, "env.txt")], key="osv").findings[0]
    assert safe.group_key == other.group_key


def test_only_finalize_builds_a_safe_finding(redact):
    safe = redact({"a.py": "x\n"}, [raw()]).findings[0]
    with pytest.raises(TypeError):
        SafeFinding(**{f.name: getattr(safe, f.name) for f in dataclasses.fields(safe)} | {"proof": None})


# Excerpts

@pytest.mark.parametrize(("source", "hidden"), [
    ('import os\npassword = """\nhunter2\n"""\nx = 1', {2, 3, 4}),
    ('import os\npassword: str = (\n    "hunter"\n    "2"\n)\nx = 1', {3, 4, 5}),
    ('import os\npassword = "hunter" \\\n    "2" \\\n    "3"\nx = 1', {2, 3, 4}),
    ('import os\nconst apiKey = "hunter" +\n  "2" +\n  "3";\nx = 1', {2, 3, 4}),
    ('import os\npassword =\\\n  "hunter2"\nx = 1', {3}),
    ('import os\nif password == "hunter2":\n    x = 1', {2}),
    ('import os\nx = {"api-key": "hunter2"}\ny = 1', {2}),
    ("import os\ntokens = 3\ny = 1", set()),
])
def test_weak_values_are_withheld(shown, source, hidden):
    lines = source.split("\n")
    seen = {n: shown(source, n)[min(n, 3) - 1] for n in range(1, len(lines) + 1)}
    assert seen == {n: HIDDEN_LINE if n in hidden else line for n, line in enumerate(lines, 1)}


@pytest.mark.parametrize(("line", "expected"), [
    ("[a](x.md?sig=demo#private) end", "[a](x.md?[withheld]) end"),
    ("[a](x.md?demo) end", "[a](x.md?[withheld]) end"),
    ("[a](x.md?a[]=demo(1)&b=2), [b](y.md)", "[a](x.md?[withheld]), [b](y.md)"),
    ("[a](x.md#key=demo) end", "[a](x.md#[withheld]) end"),
    ('<a href="x.md?k=demo">', '<a href="x.md?[withheld]">'),
    ("[a](x.md#setup) Why? (See #4 = done)", "[a](x.md#setup) Why? (See #4 = done)"),
])
def test_link_data_is_withheld_in_documents(shown, line, expected):
    assert shown(line, path="a.md") == [expected]


def test_link_message_and_context(redact):
    target = "x.md?sig=demo#private"
    link = raw("a.md", rule_id="links:missing-file", message=f'"{target}" does not exist.', context=target)
    safe = redact({"a.md": f"[a]({target})\n"}, [link], key="links").findings[0]
    assert safe.message == '"x.md" does not exist.'


@pytest.mark.parametrize("source", ["a\rb\n", "a\u2028b\n"])
def test_unusual_line_endings_show_nothing(shown, source):
    assert shown(source) is None


def test_file_that_gitleaks_ignores_shows_nothing(redact):
    result = redact({"src/bootstrap.js": f"go('{PLAIN}')\n"}, [raw("src/bootstrap.js")])
    safe, = result.findings
    assert (safe.path, safe.excerpt, safe.message) == ("src/bootstrap.js", None, "Unused import")
    assert "secret check does not read this file" in safe.excerpt_reason
    assert result.comparable is True


@pytest.mark.parametrize(("status", "trusted"), [
    (Status.failed, False), (Status.unavailable, False), (Status.timed_out, True), (Status.findings, False),
])
def test_untrusted_secret_check(redact, status, trusted):
    finding = raw("lib/a.py", details={"package": "left-pad"})
    result = redact({"lib/a.py": "import os\n"}, [finding], secret_status=status, trusted=trusted)
    safe, = result.findings
    assert (safe.excerpt, safe.message, safe.fingerprint, result.comparable) == (None, "Unused import", None, False)
    # Names stay, because a report without them is useless. Free text goes.
    assert (safe.path, safe.link_ok, safe.details) == ("lib/a.py", True, {"package": "left-pad"})
    assert result.clean.data({"description": "Any words", "license": "MIT"}) == {"description": HIDDEN, "license": "MIT"}
    assert result.clean.data({"description": ""}) == {"description": ""}


def test_untrusted_names_are_still_cleaned_by_shape(redact):
    path = f"{fake_github_token()}/a.py"
    safe, = redact({path: "import os\n"}, [raw(path)], secret_status=Status.failed, trusted=False).findings
    assert (safe.path, safe.link_ok) == (f"{HIDDEN}/a.py", False)


# The real Gitleaks

needs_gitleaks = pytest.mark.real


@pytest.fixture
def secrets_in(scan, tools):
    if not tools.git or not tools.gitleaks:
        pytest.skip("Git or Gitleaks is missing.")

    def go(files, checks=(GitleaksCheck,), **more):
        report = scan(files, list(checks), **more)
        assert report.comparable is True
        return report, [(f.rule_id.partition(":")[2], f.path, f.start_line, f.end_line)
                        for f in report.findings if f.check == "gitleaks"]

    return go


@needs_gitleaks
def test_places(secrets_in):
    aws, pem = fake_aws_key(), "\n".join(PEM)
    _, found = secrets_in({
        "bom.txt": b"\xef\xbb\xbf" + f"\nkey {aws}\n".encode(),
        "crlf.pem": pem.replace("\n", "\r\n") + "\r\n",
        "end.pem": f"x\n{pem}",
        "latin.txt": b"\xe9\xe8 " + aws.encode() + b"\n",
        "one.txt": aws,
        "quoted.txt": f"data: {b64encode(pem.encode()).decode()}\n",
        "two.txt": f"{aws} {fake_aws_key('ZX7YTRW2QKPLM3NV')} {aws}\n",
    })
    # Gitleaks reports each key file twice. Three keys on one line are three problems.
    assert sorted(found) == [
        ("aws-access-token", "bom.txt", 2, 2),
        ("aws-access-token", "latin.txt", 1, 1),
        ("aws-access-token", "one.txt", 1, 1),
        *[("aws-access-token", "two.txt", 1, 1)] * 3,
        ("private-key", "crlf.pem", 1, 4),
        ("private-key", "end.pem", 2, 5),
        ("private-key", "quoted.txt", 1, 1),
    ]


@needs_gitleaks
def test_value_is_withheld_everywhere_else(secrets_in, tools):
    if not tools.ruff:
        pytest.skip("Ruff is missing.")
    name = "zK9xQ4v7" + "Tn2LpW7rB1m"
    report, found = secrets_in({
        "conf.txt": f"api_key = {name}\n",
        "use.py": f"import os\nsend('{name}')\n",
        f"{name}/b.py": "import os\n",
        f"{name}.bin": b"\0",
        "age.txt": AGE,
        "c.py": f"import os\nsend('{AGE}')\n",
    }, [RuffCheck, GitleaksCheck], metadata={"description": f"Use {name} and {AGE}"})
    assert ("generic-api-key", "conf.txt", 1, 1) in found
    assert report.metadata == {"description": f"Use {HIDDEN} and {HIDDEN}"}
    stored = repr(report)
    assert name not in stored and AGE not in stored
    excerpts = {f.path: [row["t"] for row in f.excerpt] for f in report.findings if f.rule_id == "ruff:F401"}
    assert excerpts == {
        "use.py": ["import os", HIDDEN_LINE], "c.py": ["import os", HIDDEN_LINE], f"{HIDDEN}/b.py": ["import os"],
    }


# A Gitleaks that misbehaves

FAKE = """
import json, pathlib, sys
if "version" in sys.argv:
    print("8.30.1"); sys.exit(0)
plan = json.loads((pathlib.Path(__file__).parent / "plan").read_text())
planted, = pathlib.Path(".").glob("rd-*.txt")
def result(uri, region):
    return {"ruleId": "generic-api-key", "message": {"text": ""}, "locations": [
        {"physicalLocation": {"artifactLocation": {"uri": uri}, "region": region}}]}
def at(line, first, last): return {"startLine": line, "endLine": line, "startColumn": first, "endColumn": last}
results = [result(planted.name, at(1, 6, 25)), result(planted.name, at(2, 9, 28))]
results += [result(uri, region) for uri, region in plan["results"]]
pathlib.Path(sys.argv[sys.argv.index("--report-path") + 1]).write_text(json.dumps({"version": "2.1.0", "runs": [
    {"tool": {"driver": {"name": "f", "rules": []}}, "results": results}]}))
total = sum(p.stat().st_size for p in pathlib.Path(".").rglob("*") if p.is_file())
print(f"INF scanned ~{total - plan['unread']} bytes", file=sys.stderr)
sys.exit(42)
"""


@pytest.fixture
def fake_gitleaks(scan, fake_exe, tools):
    if not tools.git or not tools.ruff:
        pytest.skip("Git or Ruff is missing.")
    exe = fake_exe("gitleaks", FAKE)

    def go(files, results=(), unread=0):
        (exe.parent / "plan").write_text(json.dumps({"results": list(results), "unread": unread}))
        report = scan(files, [RuffCheck, GitleaksCheck], tools=dataclasses.replace(tools, gitleaks=exe))
        return report, checks_by_key(report)["gitleaks"]

    return go


def test_unread_bytes_are_not_hidden_by_the_planted_file(fake_gitleaks):
    files = {"a.py": "import os\n"}
    report, row = fake_gitleaks(files)
    assert (row["status"], row["analysed"], report.comparable) == ("passed", 1, True)
    report, row = fake_gitleaks(files, unread=10)
    assert (row["status"], row["reason_code"], row["analysed"]) == ("partial", "coverage_unverified", None)
    assert report.comparable is False and all(f.excerpt is None for f in report.findings)


def test_encoded_name_is_taken_literally(fake_gitleaks):
    line = f"api_key = {PLAIN}"
    region = {"startLine": 1, "endLine": 1, "startColumn": 1, "endColumn": len(line)}
    report, _ = fake_gitleaks({"a%20b.txt": line + "\n", "a b.txt": "x\n"}, [("a%20b.txt", region)])
    assert [f.path for f in report.findings] == ["a%20b.txt"]


@pytest.mark.parametrize("region", [
    {}, {"startLine": 1}, {"startLine": 9, "endLine": 9, "startColumn": 1, "endColumn": 5},
    {"startLine": 1, "endLine": 1, "startColumn": 1, "endColumn": 900},
])
def test_unknown_place_withholds_excerpts_but_keeps_other_values(fake_gitleaks, region):
    line = f"api_key = {PLAIN}"
    good = {"startLine": 1, "endLine": 1, "startColumn": 1, "endColumn": len(line)}
    name = PLAIN.replace("/", "")
    files = {"a.py": "import os\n", "b.txt": line.replace(PLAIN, name) + "\n", f"{name}.py": "import os\n"}
    good["endColumn"] -= 1
    report, _ = fake_gitleaks(files, [("a.py", region), ("b.txt", good)])
    assert report.comparable is False
    assert all(f.excerpt is None for f in report.findings)
    assert name not in repr(report) and f"{HIDDEN}.py" in {f.path for f in report.findings}
