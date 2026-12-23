import json
import re

from .. import limits, process, rules
from ..models import CheckResult, Eligible, Inventory, Probe, RawFinding, Status, Tools
from . import base

_DIR = base.TOOLS_DIR / "eslint"
_RUNNER = _DIR / "run.mjs"
_EXTENSIONS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")
_UNUSED = "@typescript-eslint/no-unused-vars"
_REMEDIATION = {
    "syntax": "Correct the syntax at the reported line and check the file again.",
    _UNUSED: "Use the variable or remove the unused declaration.",
    "no-debugger": "Remove the debugger statement.",
    "no-eval": "Read the value in another way, for example with JSON.parse().",
    "repodoctor/sql-injection": "Pass the values as parameters, with a placeholder such as ? or $1 in the SQL.",
    "repodoctor/command-injection": "Use execFile() or spawn() with a list of arguments.",
}


def _require(valid: bool) -> None:
    if not valid:
        raise ValueError("Invalid ESLint report.")


def _parse(data: dict, version: str, eligible: Eligible) -> CheckResult:
    _require(isinstance(data, dict) and data.keys() == {"eslint", "files", "rules"})
    _require(data["eslint"] == version and isinstance(data["files"], list))
    metadata = data["rules"]
    _require(isinstance(metadata, dict))
    for rule, docs in metadata.items():
        _require(isinstance(docs, dict) and docs.keys() == {"title", "url"})
        if rule == "syntax":
            _require(docs == {"title": "Syntax error", "url": None})
        else:
            _require(isinstance(docs["title"], str) and bool(docs["title"].strip()))
            if rule == _UNUSED:
                _require(docs["url"] == "https://typescript-eslint.io/rules/no-unused-vars/")
            elif rule.startswith("repodoctor/"):  # tools/eslint/security.mjs
                _require(str(docs["url"]).startswith("https://cheatsheetseries.owasp.org/"))
            else:
                _require(bool(re.fullmatch(r"[a-z][a-z0-9-]*", rule)))
                _require(docs["url"] == f"https://eslint.org/docs/latest/rules/{rule}")

    remaining = set(eligible.paths)
    findings, complicated = [], []
    analysed = suppressed = 0
    for file in data["files"]:
        _require(isinstance(file, dict) and file.keys() == {"path", "messages", "suppressed"})
        path = file["path"]
        _require(isinstance(path, str) and path in remaining)
        remaining.remove(path)
        _require(type(file["suppressed"]) is int and file["suppressed"] >= 0)
        suppressed += file["suppressed"]
        _require(isinstance(file["messages"], list))
        complete = True
        for msg in file["messages"]:
            _require(isinstance(msg, dict) and msg.keys() == {
                "rule", "line", "column", "endLine", "message", "fatal",
            })
            rule = msg["rule"]
            _require(isinstance(rule, str) and rule in metadata)
            _require(msg["fatal"] is (rule == "syntax"))
            _require(isinstance(msg["message"], str) and bool(msg["message"].strip()))
            _require(all(type(msg[k]) is int and msg[k] > 0 for k in ("line", "column", "endLine")))
            _require(msg["endLine"] >= msg["line"])
            if msg["fatal"]:
                complete = False
            if rule == "complexity":  # not a problem, but the score counts it
                complicated.append((path, msg["line"]))
                continue
            rule_id = f"eslint:{rule}"
            if rules.left_out(rule_id, path):
                continue
            findings.append(RawFinding(
                rule_id=rule_id, title=metadata[rule]["title"], severity=rules.severity(rule_id),
                confidence="high" if msg["fatal"] else "medium", message=msg["message"],
                remediation=_REMEDIATION.get(rule, "Review the flagged code and follow the rule guidance."),
                path=path, start_line=msg["line"], end_line=msg["endLine"], help_url=metadata[rule]["url"],
            ))
        analysed += complete
    result = base.conclude(eligible, analysed, findings, exit_code=0, suppressed=suppressed)
    result.facts["complicated"] = complicated
    return result


class EslintCheck:
    key = "eslint"
    category = "Code quality"
    label = "JS and TS code"
    tool = "ESLint"
    nothing = "There are no JavaScript or TypeScript files."
    timeout = limits.CHECK_TIMEOUTS[key]

    def __init__(self, tools: Tools) -> None:
        self.node = tools.node

    def eligible(self, inventory: Inventory) -> Eligible:
        return inventory.select(lambda path: path.lower().endswith(_EXTENSIONS))

    def probe(self, cancel: process.Cancel | None = None) -> Probe:
        missing = Probe(None, "not_installed", "Node.js or an ESLint package is missing.")
        if not self.node or not all(p.is_file() for p in (self.node, _RUNNER, _DIR / "eslint.config.mjs")):
            return missing
        modules = _DIR / "node_modules"
        try:
            for package in ("@eslint/js", "typescript-eslint", "typescript", "eslint"):
                folder = modules / package
                info = json.loads((folder / "package.json").read_text(encoding="utf-8"))
                entry = info["main"] if "main" in info else info["exports"]["."]["default"]
                if info["name"] != package or not (folder / entry).is_file():
                    return missing
                if package == "eslint":
                    version = info["version"]
                    if re.fullmatch(r"\d+\.\d+\.\d+", version):
                        return Probe(version)
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            pass
        return missing

    def run(self, ctx: base.Context) -> CheckResult:
        total = ctx.eligible.total
        if not ctx.eligible.paths:
            return base.conclude(ctx.eligible, 0, [])
        probe = self.probe()
        if probe.version is None:
            return CheckResult(Status.unavailable, probe.reason_code, probe.reason, eligible=total)
        result = process.run(
            [self.node, _RUNNER], cwd=ctx.root, env=ctx.env, out_dir=ctx.scratch, name=self.key,
            cancel=ctx.cancel, stdin=json.dumps({"root": str(ctx.root), "files": ctx.eligible.paths}).encode(),
        )
        if stopped := base.not_exited(result, total):
            return stopped
        if result.exit_code != 0:
            return base.failed("tool_error", "ESLint could not finish.", eligible=total, exit_code=result.exit_code)
        try:
            return _parse(json.loads(result.stdout.read_text(encoding="ascii")), probe.version, ctx.eligible)
        except (OSError, ValueError, RecursionError):
            return base.failed("invalid_output", "ESLint returned an invalid report.", eligible=total, exit_code=0)
