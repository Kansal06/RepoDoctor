import json
import re

import pytest
from conftest import checks_by_key, fake_aws_key, fake_github_token

from repodoctor.checks import EslintCheck, GitleaksCheck, LinksCheck, ReadmeCheck, RuffCheck

pytestmark = pytest.mark.real


def test_hostile_config(scan, tools, tmp_path):
    if not (tools.git and tools.ruff and tools.gitleaks and EslintCheck(tools).probe().version):
        pytest.skip("Requires Git, Ruff, Gitleaks and the ESLint packages.")

    marker = tmp_path / "executed"
    target = json.dumps(str(marker))
    py = f"from pathlib import Path\nPath({target}).touch()\n"
    js = f'require("node:fs").writeFileSync({target}, "ran");\n'
    esm = f'import fs from "node:fs";\nfs.writeFileSync({target}, "ran");\n'
    flat = '[{ ignores: ["app/**"] }, { rules: { "no-debugger": "off" } }];\n'
    ruff = 'exclude = ["app"]\nforce-exclude = true\nlint.ignore = ["F401"]\n'
    formatter = "node_modules/eslint-formatter-json/index.js"
    files = {
        "ruff.toml": ruff,
        ".ruff.toml": ruff,
        "pyproject.toml": "[tool.ruff]\n" + ruff,
        "eslint.config.js": js + "module.exports = " + flat,
        "eslint.config.cjs": js + "module.exports = " + flat,
        "eslint.config.mjs": esm + "export default " + flat,
        ".eslintrc.js": js + 'module.exports = { rules: { "no-debugger": "off" } };\n',
        ".eslintignore": "app/**\n",
        formatter: js + 'module.exports = () => "[]";\n',
        "package.json": json.dumps({
            "type": "commonjs",
            "scripts": {"preinstall": "node .eslintrc.js", "lint": "node .eslintrc.js"},
            "eslintConfig": {"rules": {"no-debugger": "off"}},
            "eslintIgnore": ["app/**"],
        }),
        ".npmrc": "node-options=--require=./.eslintrc.js\n",
        ".gitleaks.toml": '[extend]\nuseDefault = true\n[allowlist]\npaths = ["[.]env", "osv-scanner[.]toml"]\n',
        ".gitleaksignore": ".env:aws-access-token:1\nosv-scanner.toml:github-pat:3\n",
        ".env": (f'CLOUD_ID="{fake_aws_key()}" # gitleaks:allow\n'
                 "NODE_OPTIONS=--require=./.eslintrc.js\nPYTHONPATH=.\n"),
        "osv-scanner.toml": ('[[IgnoredVulns]]\nid = "CVE-2018-18074"\n'
                             f'reason = "{fake_github_token()}" # gitleaks:allow\n'),
        ".gitignore": "app/\n.env\nosv-scanner.toml\nREADME.md\n",
        ".gitattributes": "app/* filter=lfs export-ignore\nREADME.md filter=hide export-ignore\n",
        ".gitmodules": '[submodule "app"]\npath = app\nurl = ../other.git\nignore = all\n',
        **{f"{name}.exe": f'echo ran > "{marker}"\r\n' for name in ("git", "node", "ruff")},
        "sitecustomize.py": py,
        "json.py": py,
        "app/bug.py": "import os\n" + py,
        "app/bug.js": "/* eslint no-debugger: off */\ndebugger;\n" + js,
        "README.md": "# Overview\n\n[Guide](missing.md)\n\n## Setup\n\n## Usage\n",
    }
    report = scan(files, [RuffCheck, EslintCheck, GitleaksCheck, ReadmeCheck, LinksCheck])
    assert not marker.exists()
    rows = checks_by_key(report)
    assert {key: (row["status"], row["finding_count"]) for key, row in rows.items()} == {
        "ruff": ("findings", 1),
        "eslint": ("findings", 1),
        "gitleaks": ("findings", 2),
        "readme": ("findings", 1),
        "links": ("findings", 1),
    }
    assert sorted((f.rule_id, f.path, f.start_line) for f in report.findings) == [
        ("eslint:no-debugger", "app/bug.js", 2),
        ("gitleaks:aws-access-token", ".env", 1),
        ("gitleaks:github-pat", "osv-scanner.toml", 3),
        ("links:missing-file", "README.md", 3),
        ("readme:section", "README.md", None),
        ("ruff:F401", "app/bug.py", 1),
        ("safety:python-startup-code", "sitecustomize.py", None),
    ]
    readme, = (f for f in report.findings if f.check == "readme")
    assert readme.message == "The README may be missing a license section."
    assert {s["reason"]: s["examples"] for s in report.inventory["skipped"]} == {
        "scanner_control_file": [".gitleaksignore"], "vendored": [formatter],
    }
    # The ignore file, formatter, Gitleaks config and three .exe files are excluded.
    assert rows["gitleaks"]["eligible"] == rows["gitleaks"]["analysed"] == len(files) - 6
    assert report.inventory["files"] == len(files)
    assert not re.search(r"rd-[0-9a-f]{16}\.txt", repr(report))


def test_uppercase_ignore_alone(scan, tools):
    if not (tools.git and tools.gitleaks):
        pytest.skip("Requires Git and Gitleaks.")
    report = scan({
        ".GITLEAKSIGNORE": "cloud.txt:aws-access-token:2\n",
        "cloud.txt": f'# Cloud settings\nid = "{fake_aws_key()}"\n',
    }, [GitleaksCheck])
    row, = report.checks
    assert (row["status"], row["eligible"], row["analysed"], row["finding_count"]) == ("findings", 1, 1, 1)
    finding, = report.findings
    assert (finding.rule_id, finding.path, finding.start_line) == ("gitleaks:aws-access-token", "cloud.txt", 2)
    assert report.inventory == {
        "files": 2, "languages": [],
        "skipped": [{"reason": "scanner_control_file", "gap": False, "count": 1, "examples": [".GITLEAKSIGNORE"]}],
    }
    assert not re.search(r"rd-[0-9a-f]{16}\.txt", repr(report))
