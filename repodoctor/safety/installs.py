"""Code that runs by itself when a project is installed or opened. It is read here and never run.

An install script alone is normal. A hit needs more: code that is downloaded and run, code that is
hidden, or secrets that are sent away. Not covered, because ordinary projects do the same things there:
Rust build.rs, Ruby extconf.rb, dev container commands and Git hook folders.
"""

from __future__ import annotations

import ast
import json
import posixpath
import re
import tomllib
import warnings
from weakref import WeakKeyDictionary

from .. import limits
from . import SUSPICIOUS, Blob, Budget, Log, Visit

CONTROL = "install_scripts"
MAX_COMMAND, MAX_PARTS = 20_000, 200  # one command, before the files it runs are looked up
MAX_CODE = 512 * 1024  # a Python syntax tree needs a few hundred times the memory of its source

NPM = ("preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare",
       "dependencies", "pnpm:devPreinstall")
COMPOSER = ("pre-install-cmd", "post-install-cmd", "pre-update-cmd", "post-update-cmd", "pre-autoload-dump",
            "post-autoload-dump", "post-root-package-install", "post-create-project-cmd")

DOWNLOAD, HIDDEN, SECRETS = "install-download-run", "install-hidden-code", "install-sends-secrets"
RULES = {
    DOWNLOAD: ("Install script runs downloaded code", "downloads code and runs it"),
    HIDDEN: ("Install script hides what it does", "contains hidden code that is decoded or disguised"),
    SECRETS: ("Install script sends secrets", "reads secrets, such as environment variables or keys, and sends them away"),
}
FIX = {
    "npm": "Read the script before you install. Until then, install with npm ci --ignore-scripts.",
    "composer": "Read the script before you install. Until then, install with composer install --no-scripts.",
    "pip": "Read the file before you install. Until then, install only prebuilt packages with "
           "pip install --only-binary :all:, which does not run it.",
    "python": "Read the file, and do not add its folder to a Python environment until you know what it does.",
    "editor": "Read .vscode/tasks.json before you trust this folder. Until then, open it in Restricted Mode.",
}

# Shell commands. Every repeat is bounded, because the text is hostile.
_SHELL = r"(?:sudo\s{1,5}(?:-\w{1,9}\s{1,5})?)?(?:[\w/]{0,20}/)?(?:env\s{1,5})?(?:ba|z|da|k)?sh\b(?![\w.-])"
# "| python -m json.tool" only reads data. A bare interpreter runs it.
_RUNS_INPUT = rf"\|\s{{0,9}}(?:{_SHELL}|(?:sudo\s{{1,5}})?(?:python[\d.]{{0,5}}|node|perl|ruby)\s{{0,5}}(?:-\s{{0,5}})?(?:$|[;&|)\"'\n]))"
_DECODE64 = r"\bbase64\s{1,5}(?:-d|-D|--decode)\b"
_SECRET_FILE = r"(?:\.npmrc|\.pypirc|\.netrc|\.git-credentials|\.ssh[/\\]|\bid_rsa\b|\bid_ed25519\b|\.aws[/\\]credentials)"
_SENDER = r"\b(?:curl|wget|nc|ncat)\b"
_ALL_ENV = r"(?:\$\(|`)\s{0,5}(?:env|printenv)\b"

SHELL_DOWNLOAD = re.compile(
    rf"\b(?:curl|wget)\b[^|;\n]{{0,300}}(?:\|[^|;\n]{{0,200}}){{0,3}}?{_RUNS_INPUT}"
    r"|\b(?:(?:ba|z|da|k)?sh|eval|source)\s{1,5}(?:-\w{1,5}\s{1,5})?[\"']?(?:<\(|\$\(|`)\s{0,5}(?:curl|wget)\b"
    r"|\b(?:npx|pnpx|bunx|dlx|npm\s{1,5}exec)(?:\s{1,5}(?:-y|--yes|-q|--quiet|-p|--package|--)){0,5}[\s=]{1,5}[\"']?(?:https?://|git\+)"
    r"|\bmshta(?:\.exe)?\s{1,5}[\"']?https?:|\bcertutil(?:\.exe)?\b[^\n]{0,80}-urlcache", re.I)
POWERSHELL_RUN = re.compile(r"\b(?:iex|invoke-expression|start-process)\b", re.I)
POWERSHELL_GET = re.compile(
    r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|downloaddata|downloadfile)\b", re.I)
SHELL_HIDDEN = re.compile(
    rf"{_DECODE64}[^|;\n]{{0,200}}(?:\|[^|;\n]{{0,200}}){{0,3}}?{_RUNS_INPUT}"
    rf"|\b(?:eval|sh\s{{1,5}}-c)\s{{1,5}}[\"']?(?:\$\(|`)[^\n]{{0,500}}?{_DECODE64}"
    r"|\b(?:powershell|pwsh)(?:\.exe)?\b[^\n;|&]{0,200}\s-e(?:c|nc?|nco[a-z]{0,12})?\s{1,5}[\"']?[A-Za-z0-9+/=]{20}", re.I)
SHELL_SECRETS = re.compile(
    rf"(?:^|[;&|(\s])(?:env|printenv|set)\s{{0,5}}\|[^;&\n]{{0,200}}{_SENDER}"
    rf"|\bcat\s[^;&|\n]{{0,200}}{_SECRET_FILE}[^;&|\n]{{0,200}}\|[^;&\n]{{0,200}}{_SENDER}"
    rf"|{_SENDER}[^;\n]{{0,200}}(?:{_ALL_ENV}|\s(?:-d|-F|-T|--data[a-z-]{{0,12}}|--form|--upload-file|--post-file)[\s=][^;|\n]{{0,200}}{_SECRET_FILE}"
    rf"|(?:\$\(|`)\s{{0,5}}(?:cat|base64)\s[^;|\n]{{0,100}}{_SECRET_FILE})", re.I | re.M)
SAVED = re.compile(
    r"\b(?:curl|wget)\b[^;|&\n]{0,300}?(?:(?:\s(?:-\w{0,5}[oO]|--output|--output-document)[\s=]{1,5}|>\s{0,5})[\"']?(?!https?:)([\w./~-]{1,120})"
    r"|https?://[^\s\"';|&]{1,200}/([\w.-]{1,120}))", re.I)
DISGUISED = re.compile(r"(?:\\{1,2}(?:x[0-9a-f]{2}|u[0-9a-f]{4})){12}|[A-Za-z0-9+/]{160}", re.I)
# Text that is only printed, such as a hint how to install a tool by hand.
# It is run after all when it goes to a shell or into a file.
PRINTED = re.compile(r"\b(?:echo|printf)\s{1,5}(?:-\w{1,3}\s{1,5})?(?:\"[^\"\n$`]{0,1000}\"|'[^'\n]{0,1000}')"
                     rf"(?![^\n;&>]{{0,200}}(?:>(?!&)|{_RUNS_INPUT}))")
COMMENT = re.compile(r"^[ \t]{0,40}#.*$", re.M)
JS_COMMENT = re.compile(r"^[ \t]{0,40}//.*$", re.M)
PYTHON_LINE = re.compile(r"\bpython[\d.]{0,5}\s{1,5}-c\b")
PYTHON_LINE_RUNS = re.compile(r"\b(?:exec|eval|system|popen|subprocess)\b", re.I)
PYTHON_LINE_GETS = re.compile(r"\b(?:urlopen|urlretrieve|requests)\b")
PYTHON_LINE_DECODES = re.compile(r"\b(?:b64decode|fromhex|decompress|unhexlify)\b")

# JavaScript
JS_NET = re.compile(
    r"\bfetch\s{0,5}\(|\bhttps?\.(?:get|request)\s{0,5}\(|\baxios\b"
    r"|(?:\brequire\s{0,5}\(|\bfrom|\bimport\s{0,5}\(?)\s{0,5}[\"'](?:node:)?(?:https?|http2|net|dns|axios|node-fetch|got|request|undici)[\"']")
_JS_DECODE = r"(?:\batob\s{0,5}\(|\bBuffer\.from\s{0,5}\([^()\n]{1,20000},\s{0,5}[\"'](?:base64|hex)[\"'])"
# "/pattern/.exec(...)" is not a process.
_JS_RUN = (r"(?:(?<![\w.$])(?:eval|exec|(?:new\s{1,5})?Function(?:\.constructor)?)|\bchild_process[\"']?\)?\.exec"
           r"|\b(?:execSync|execFile|execFileSync|spawn|spawnSync|runInThisContext|runInNewContext))\s{0,5}\(")
JS_DECODE = re.compile(_JS_DECODE)
JS_DECODE_RUN = re.compile(rf"{_JS_RUN}[^;\n]{{0,80}}?{_JS_DECODE}|\beval\s{{0,5}}\(\s{{0,5}}[\"'`](?:\\(?:x|u)[0-9a-fA-F]{{2,4}}){{10}}")
JS_DECODED_NAME = re.compile(rf"\b([\w$]{{1,60}})\s{{0,5}}=\s{{0,5}}[^;=\n]{{0,60}}?{_JS_DECODE}")
JS_RUN_NAME = re.compile(rf"{_JS_RUN}\s{{0,5}}(?:[\"']\w{{1,30}}[\"']\s{{0,5}},\s{{0,5}}){{0,5}}([\w$]{{1,60}})")
# eval("require") and Function("return this") are ordinary in bundles, so the argument must not be a literal.
JS_EVAL = re.compile(
    r"(?<![\w.$])eval\s{0,5}\(\s{0,5}(?![\"'`)\s])|\.then\s{0,5}\(\s{0,5}eval\s{0,5}\)"
    r"|(?<![\w.$])(?:new\s{1,5})?Function(?:\.constructor)?\s{0,5}\(\s{0,5}(?:[\"']\w{1,30}[\"']\s{0,5},\s{0,5}){0,5}[\w$.]{1,60}\s{0,5}\)\s{0,5}\("
    r"|\brunIn(?:This|New)Context\s{0,5}\(\s{0,5}[\w$]")
JS_COMMAND = re.compile(r"\b(?:exec|execSync|spawn|spawnSync)\s{0,5}\(\s{0,5}([\"'`][^\n]{1,1000})")
JS_OBFUSCATED = re.compile(r"\b_0x[0-9a-f]{4,6}\b")
JS_ALL_ENV = re.compile(r"\bstringify\s{0,5}\(\s{0,5}process\.env\s{0,5}[,)]")
JS_SEND = re.compile(r"[\"'](?:POST|PUT)[\"']|\.post\s{0,5}\(|\bdns\.(?:lookup|resolve)", re.I)
SECRET_FILE = re.compile(_SECRET_FILE)
JS_LINE = re.compile(r"\b(?:node|bun)(?:\.exe)?\s[^\n]{0,60}?(?:-e|-p|-pe|--eval|--print)\b")

# PHP
_PHP_DECODE = r"\b(?:base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin)\s{0,5}\("
_PHP_GET = r"(?:\bcurl_exec\s{0,5}\(|\bfile_get_contents\s{0,5}\(\s{0,5}[\"']https?:)"
_PHP_RUN = r"(?<![\w>:$])(?:exec|system|shell_exec|passthru|popen|proc_open)\s{0,5}\("
PHP_LINE = re.compile(r"\bphp[\d.]{0,5}\s[^\n]{0,60}?-r\b")
PHP_EVAL = re.compile(r"(?<![\w>:$])(?:eval|create_function)\s{0,5}\(")
PHP_DECODE, PHP_GET = re.compile(_PHP_DECODE), re.compile(_PHP_GET)
PHP_RUN_DECODE = re.compile(rf"{_PHP_RUN}[^;\n]{{0,200}}?{_PHP_DECODE}")
PHP_RUN_GET = re.compile(rf"{_PHP_RUN}[^;\n]{{0,200}}?{_PHP_GET}")
PHP_COMMAND = re.compile(rf"{_PHP_RUN}\s{{0,5}}([\"'][^\n]{{1,1000}})")

# Which file a command runs.
SPLIT = re.compile(r"&&|\|\||[;|&\n]")
WORDS = re.compile(r"[\s\"'`()]+")
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "cmd", "pwsh", "powershell"}
RUNNERS = SHELLS | {"node", "nodejs", "bun", "deno", "tsx", "ts-node", "ts-node-esm", "vite-node", "esno", "jiti",
                    "babel-node", "python", "py", "pypy", "php", "ruby", "perl", "source"}
SCRIPT_RUNNERS = {"npm", "yarn", "pnpm", "bun", "run-s", "run-p", "npm-run-all", "composer"}
# Words in front of the program.
PREFIXES = {"cross-env", "env", "sudo", "exec", "command", "time", "nohup", "xargs", "call", "start", "npx", "pnpx", "bunx",
            "if", "then", "else", "elif", "while", "until", "do", "!", "{"}
JAVASCRIPT = (".js", ".cjs", ".mjs", ".ts", ".cts", ".mts")
SHELL_FILES = (".sh", ".bash", ".ps1", ".cmd", ".bat")
SCRIPTS = (*JAVASCRIPT, *SHELL_FILES, ".py", ".php")
ENDINGS = ("", *JAVASCRIPT, ".py", ".cmd", ".bat", "/index.js", "/index.cjs", "/index.mjs", "/index.ts", "/__init__.py", "/__main__.py")
PRELOADS = {"-r", "--require", "--import", "--loader", "--experimental-loader"}
TAKES_VALUE = PRELOADS | {"-W", "-X", "-ExecutionPolicy"}
INLINE = {"-e", "-p", "-pe", "-c", "-m", "--eval", "--print"}
PATH = re.compile(r"[\w@.+~%${}-]*(?:[/\\][\w@.+~%${}-]*)+|[\w@.+-]+\.(?:[cm]?[jt]s|sh|bash|ps1|cmd|bat|py|php|rb|pl)")
# Outside the repository. "$PWD/x.sh" is not.
ELSEWHERE = re.compile(r"[/~]|\$\{?HOME\b|[A-Za-z]:")
CLASS_METHOD = re.compile(r"[\w\\]*?(\w+)::\w+")
UNREAD = "An install script starts a file that RepoDoctor cannot read."
# setuptools, Hatch and PDM run these by their name.
BUILD_FILES = ("setup.py", "hatch_build.py", "pdm_build.py")
GYP_COMMAND = re.compile(r"<!@?\(([^\n]{1,500})|[\"']action[\"']\s{0,9}:\s{0,9}\[([^\]]{1,1000})")
# Comments and commas that VS Code accepts and JSON does not. A string always matches, so the time is linear.
JSON_EXTRAS = re.compile(r"(\"(?:[^\"\\\n]|\\.)*+\"?)|//[^\n]*|/\*.*?(?:\*/|\Z)", re.S)
JSON_COMMA = re.compile(r"(\"(?:[^\"\\\n]|\\.)*+\"?)|,(?=\s{0,200}[}\]])", re.S)
# The lines that Python runs, with the line ends of str.splitlines.
_LINE_END = r"\n\r\x0b\x0c\x1c-\x1e\x85\u2028\u2029"
PTH_CODE = re.compile(rf"(?:\A|[{_LINE_END}])(import[ \t][^{_LINE_END}]*)")
REQUIRED = re.compile(r"\b(?:require|import)\s{0,5}\(\s{0,5}[\"'](\.{1,2}/[^\"'\n]{1,200})[\"']")

# Python
PY_DECODE = {"b64decode", "b32decode", "b16decode", "b85decode", "a85decode", "urlsafe_b64decode", "decodebytes",
             "fromhex", "unhexlify", "decompress", "chr"}
PY_NET = {"urlopen", "urlretrieve"}
PY_NET_MODULES = {"requests", "httpx"}
PY_SEND = {"urlopen", "Request", "post", "put", "request", "send", "sendall", "sendto"}
PY_PROCESS = {"system", "popen", "Popen", "run", "call", "check_call", "check_output", "getoutput", "startfile", "run_path"}
PY_INTERPRETER = re.compile(r"\s{0,5}(?:\S{0,200}/)?(?:python[\d.]{0,5}|node|(?:ba|z|da)?sh|powershell|pwsh|cmd)(?:\.exe)?(?:\s|$)", re.I)
# A file can be named before or after it is read, so every script is judged. This keeps that cheap.
PY_WORTH = re.compile(rb"\b(?:exec|eval|system|popen|Popen|subprocess|startfile|run_path|urlopen|requests|httpx|sendall|sendto|send)\b")


class _State:
    """What one run remembers, because the inspector sees one file at a time and in any order."""

    def __init__(self) -> None:
        self.seen: dict[tuple, list[tuple[Blob, set | None]]] = {}  # None: could not be read
        self.wanted: dict[tuple, tuple[str, str]] = {}  # file -> tool, subject
        self.needed: list[list[tuple]] = []  # one of these files has to be seen


# Keyed by the log, so that every run starts empty.
_states: WeakKeyDictionary[Log, _State] = WeakKeyDictionary()


def inspect(blob: Blob, log: Log, budget: Budget, visit: Visit) -> None:
    name = blob.name
    place = _place(blob)[1].lower()
    if name == "package.json":
        _manifest(blob, log, "npm", NPM)
    elif name == "composer.json":
        _manifest(blob, log, "composer", COMPOSER)
    elif name in BUILD_FILES:
        _judge(blob, log, "pip", f"This {name}", _python(blob.data))
    elif name in (".pnpmfile.cjs", ".pnpmfile.mjs"):
        _judge(blob, log, "npm", "This file, which pnpm runs at every installation,", _code(blob))
    elif name == "pyproject.toml":
        _backend(blob, log)
    elif name == "binding.gyp":  # npm builds it without any script in package.json
        _gyp(blob, log)
    elif name.endswith(".pth"):
        _pth(blob, log, place)
    elif name in ("sitecustomize.py", "usercustomize.py"):
        _startup(blob, log, _python(blob.data), unusual="/" not in place and not blob.member)
    elif place.endswith(".vscode/tasks.json"):
        _tasks(blob, log)
    elif name.endswith(SCRIPTS) or blob.data.startswith(b"#!"):
        _script(blob, log)


def finish(log: Log) -> None:
    """Call once after the last file: a script that was named but never seen was not checked."""
    state = _state(log)
    for keys in state.needed:
        if not any(key in state.seen for key in keys):
            log.gap(CONTROL, UNREAD)


def _state(log: Log) -> _State:
    return _states.setdefault(log, _State())


def _judge(blob: Blob, log: Log, tool: str, subject: str, verdict: set | None) -> None:
    if verdict is None:
        log.gap(CONTROL, "A file that runs during an installation could not be read as code.")
        return
    log.checked[CONTROL] += 1
    for rule in sorted(verdict):
        title, does = RULES[rule]
        log.hit(CONTROL, SUSPICIOUS, rule, title, f"{subject} {does}.", FIX[tool], blob, strong=True)


# Manifests

def _manifest(blob: Blob, log: Log, tool: str, keys: tuple[str, ...]) -> None:
    try:
        if len(blob.data) > MAX_CODE:
            raise ValueError
        data = json.loads(blob.data.decode("utf-8-sig"))
    except (ValueError, RecursionError):
        log.gap(CONTROL, f"A {blob.name} file could not be read.")
        return
    log.checked[CONTROL] += 1
    scripts = data.get("scripts") if isinstance(data, dict) else None
    if not isinstance(scripts, dict):
        return
    if tool == "npm" and (blob.member or "node_modules/" in blob.path):
        keys = NPM[:3]  # npm runs the others only in the project itself, and packages often leave out their files
    for key in keys:
        verdict: set = set()
        todo, done = [key], set()
        while todo:  # "npm run build" leads to another entry
            entry = todo.pop()
            if entry in done:
                continue
            done.add(entry)
            value = scripts.get(entry)
            for command in value if isinstance(value, list) else [value]:
                if not isinstance(command, str):
                    continue
                verdict |= _command(command)
                for e in _follow(blob, log, command, tool, f"The {key} script runs this file, which", scripts):
                    todo += [e, f"pre{e}", f"post{e}"]
        for rule in sorted(verdict):
            title, does = RULES[rule]
            log.hit(CONTROL, SUSPICIOUS, rule, title, f"The {key} script {does}.", FIX[tool], blob,
                    strong=True, script=key)


def _follow(blob: Blob, log: Log, command: str, tool: str, subject: str, scripts: dict | None = None,
            folder: str = "") -> list[str]:
    """Note the files that a command runs. Returns the other script entries it runs."""
    folders, entries, runners = [folder], [], 0
    parts = SPLIT.split(command)
    if len(parts) > MAX_PARTS or len(command) > MAX_COMMAND:
        log.gap(CONTROL, UNREAD)
        return []
    for file in REQUIRED.findall(command):
        if not file.endswith((".json", ".node")):
            _want(blob, log, [f"{folder}/{file}"], tool, subject)
    for part in parts:
        words = _command_words(part)
        if not words or tool == "composer" and _composer_step(blob, log, words, subject, entries):
            continue
        if words[0] == "cd" and len(words) > 1:
            if len(folders) < 9:
                folders.append(f"{folders[-1]}/{words[1]}")
            continue
        files = []
        if words[0] in ("make", "gmake", "rake"):
            log.gap(CONTROL, UNREAD)
        elif words[0] == "." and len(words) > 1:
            files.append(words[1])
        elif PATH.fullmatch(words[0]):
            files.append(words[0])
        found, modules, runners = _programs(log, words, tool, scripts, len(folders) > 1, runners, entries)
        if runners > MAX_PARTS:
            log.gap(CONTROL, UNREAD)
            return entries
        for file in files + found:
            if not ELSEWHERE.match(file):
                _want(blob, log, [f"{f}/{file}" for f in folders], tool, subject)
        for module in modules:
            _want(blob, log, [f"{f}/{module.replace('.', '/')}" for f in folders], tool, subject, needed=False)
    return entries


def _command_words(part: str) -> list[str]:
    """The words from the program on. Empty when the command only prints text."""
    words = [w for w in WORDS.split(part) if w]
    while words and (words[0] in PREFIXES or words[0].startswith("-") or re.match(r"\w{1,99}=", words[0])):
        words.pop(0)
    prints = words and words[0] in ("echo", "printf") and "$(" not in part and "`" not in part
    return [] if prints else words


def _composer_step(blob: Blob, log: Log, words: list[str], subject: str, entries: list[str]) -> bool:
    """Whether this is a PHP method or another script entry, and no command."""
    if method := CLASS_METHOD.fullmatch(words[0]):
        _want(blob, log, [f"*/{method[1]}.php"], "composer", subject, needed=False)  # or a class of a dependency
        return True
    if words[0].startswith("@"):
        words[0] = words[0][1:]
        if words[0] not in ("php", "composer", "putenv"):
            entries.append(words[0])
            return True
    return False


def _programs(log: Log, words: list[str], tool: str, scripts: dict | None, moved: bool, runners: int,
              entries: list[str]) -> tuple[list[str], list[str], int]:
    """The files and Python modules that the programs of a command get, and how many programs ran so far.
    Adds the script entries that it runs to `entries`."""
    files, modules = [], []
    for i, word in enumerate(words):
        after = words[i + 1:]
        program = word.replace("\\", "/").rpartition("/")[2].removesuffix(".exe").rstrip("0123456789.")
        if program in SCRIPT_RUNNERS:
            known = scripts if (program == "composer") == (tool == "composer") else None
            named = [w for w in after if w in known] if known else []
            entries += named
            # The entry of another package.json. This inspector sees one file at a time.
            elsewhere = "run" in after[:-1] and (moved or not named and (known is None or any(w.startswith("-") for w in after)))
            if elsewhere and (program != "bun" or not PATH.fullmatch(words[-1])):
                log.gap(CONTROL, UNREAD)
            if named or program != "bun":
                break
        if program in RUNNERS:
            runners += 1
            if runners > MAX_PARTS:
                break
            found, module = _arguments(program, after, sure=i == 0)
            files += found
            modules += module
    return files, modules, runners


def _arguments(program: str, words: list[str], sure: bool) -> tuple[list[str], list[str]]:
    """The files and the Python module that an interpreter gets. Not sure: only what looks like a path."""
    files: list[str] = []
    before = ""
    for word in words:
        option, _, value = word.partition("=")
        if before:
            if before in PRELOADS and word.startswith("."):
                files.append(word)
            before = ""
        elif program == "cmd" and word.startswith("/") or program in SHELLS and re.fullmatch(r"(?i)-\w{0,5}c|-command", word):
            sure = False  # a command follows, not a file
        elif program == "php" and word == "-r" or word in INLINE and not (word == "-e" and program in SHELLS):
            return files, words[words.index(word) + 1:][:1] if word == "-m" and program in ("python", "py", "pypy") else []
        elif word.startswith("-"):
            if option in PRELOADS and value.startswith("."):
                files.append(value)
            elif word in TAKES_VALUE or word.lower() == "-executionpolicy" or program == "php" and word == "-d":
                before = word
        elif word != "run":
            if sure or PATH.fullmatch(word):
                files.append(word)
            break
    return files, []


def _gyp(blob: Blob, log: Log) -> None:
    if len(blob.data) > MAX_CODE:
        _judge(blob, log, "npm", "", None)
        return
    text = re.sub(r"\\([\"'])", r"\1", _text(blob.data)).replace("<(module_root_dir)", ".")
    _judge(blob, log, "npm", "This build file", _shell(text))
    for match in GYP_COMMAND.finditer(text):
        _follow(blob, log, match[1] or match[2].replace(",", " "), "npm", "The build file binding.gyp runs this file, which", {})


def _backend(blob: Blob, log: Log) -> None:
    """A build backend inside the repository is normal, but it is code that runs on installation."""
    try:
        if len(blob.data) > MAX_CODE:
            raise ValueError
        data = tomllib.loads(blob.data.decode("utf-8-sig"))
    except (ValueError, RecursionError):
        log.gap(CONTROL, "A pyproject.toml file could not be read.")
        return
    log.checked[CONTROL] += 1
    build = data.get("build-system")
    if isinstance(build, dict):
        backend, folders = build.get("build-backend"), build.get("backend-path")
        if isinstance(backend, str) and isinstance(folders, list):
            module = backend.partition(":")[0].replace(".", "/")
            paths = [f"{f}/{module}" for f in folders if isinstance(f, str)]
            if paths:
                _want(blob, log, paths, "pip", "The build backend in pyproject.toml is this file, which")
    tool = data.get("tool")
    poetry = tool.get("poetry") if isinstance(tool, dict) else None
    if isinstance(poetry, dict):  # build = "build.py", or build = {script = "build.py"}
        script = poetry.get("build")
        script = script.get("script") if isinstance(script, dict) else script
        if isinstance(script, str):
            _want(blob, log, [script], "pip", "The build script in pyproject.toml is this file, which")
    # Hatch: tool.hatch...hooks.custom.path, instead of hatch_build.py
    todo = [tool.get("hatch")] if isinstance(tool, dict) else []
    while todo:
        node = todo.pop()
        if isinstance(node, dict):
            custom = node.get("custom")
            if isinstance(custom, dict) and isinstance(custom.get("path"), str):
                _want(blob, log, [custom["path"]], "pip", "A build hook in pyproject.toml is this file, which")
            todo += node.values()


def _tasks(blob: Blob, log: Log) -> None:
    try:
        if len(blob.data) > MAX_CODE:
            raise ValueError
        text = JSON_EXTRAS.sub(lambda m: m[1] or " ", _text(blob.data))
        data = json.loads(JSON_COMMA.sub(lambda m: m[1] or "", text), strict=False)
    except (ValueError, RecursionError):
        log.gap(CONTROL, "A tasks.json file could not be read.")
        return
    commands, starts, todo = [], False, [data]
    while todo:
        node = todo.pop()
        if isinstance(node, list):
            todo += node
        elif isinstance(node, dict):
            todo += node.values()
            starts = starts or node.get("runOn") == "folderOpen"
            args = node.get("args")
            words = [node.get("command"), *(args if isinstance(args, list) else [])]
            words = [w.get("value") if isinstance(w, dict) else w for w in words]
            commands.append(" ".join(w for w in words if isinstance(w, str)))
            if node.get("type") == "npm" and isinstance(node.get("script"), str):
                commands.append(f"npm run {node['script']}")
    verdict: set = set()
    if starts:  # one task can start the others, so all of them count
        for command in commands:
            command = command.replace("${workspaceFolder}", ".").replace("${workspaceRoot}", ".")
            verdict |= _command(command)
            _follow(blob, log, command, "editor", "A task that starts with the folder in VS Code runs this file, which",
                    folder="..")
    _judge(blob, log, "editor", "A task that starts when the folder is opened in VS Code", verdict)


# Named files

def _place(blob: Blob) -> tuple[str, str]:
    """The archive that holds the file ("" for the repository) and the path in it."""
    if not blob.member:
        return "", blob.path
    outer, _, inner = blob.member.rpartition(" > ")
    return f"{blob.path} > {outer}", inner.replace("\\", "/")


def _want(blob: Blob, log: Log, files: list[str], tool: str, subject: str, *, needed: bool = True) -> None:
    """Judge a file that an install script runs, now or when it is seen. `files` are the places it can be."""
    archive, manifest = _place(blob)
    keys = []
    for file in files:
        if file.startswith("*/"):  # by name, in any folder
            keys.append((archive, file.lower()))
            continue
        file = file.replace("\\", "/").removeprefix("/")
        path = posixpath.normpath(posixpath.join(posixpath.dirname(manifest), file)).lower()
        if posixpath.basename(path) in BUILD_FILES:  # always checked
            return
        if "node_modules" in path.split("/") and "node_modules" not in manifest or \
                tool == "composer" and "vendor" in path.split("/"):
            needed = False  # a dependency, which is not part of the repository
        keys += [(archive, posixpath.normpath(path + end)) for end in ENDINGS]
    state = _state(log)
    if needed:
        state.needed.append(keys)
    for key in keys:  # every match: a harmless setup.cjs must not hide setup.js
        if key not in state.wanted:
            state.wanted[key] = tool, subject
            for seen, verdict in state.seen.get(key, ()):
                _judge(seen, log, tool, subject, verdict)


def _script(blob: Blob, log: Log) -> None:
    state = _state(log)
    archive, path = _place(blob)
    verdict = _code(blob)
    # Without the content: a large repository has many scripts.
    seen = Blob(blob.path, b"", blob.member, blob.depth), verdict
    # In lower case, as Windows finds them. A list, because Git can hold Setup.js and setup.js.
    for key in [(archive, path.lower())] + [(archive, f"*/{blob.name}")] * blob.name.endswith(".php"):
        state.seen.setdefault(key, []).append(seen)
        if key in state.wanted:
            _judge(blob, log, *state.wanted[key], verdict)


def _code(blob: Blob) -> set | None:
    first = blob.data[:200].partition(b"\n")[0] if blob.data.startswith(b"#!") else b""
    if blob.name.endswith(".py") or b"python" in first:
        return _python(blob.data) if PY_WORTH.search(blob.data) else set()
    if blob.name.endswith(".php") or b"php" in first:
        return _php(_text(blob.data)) if len(blob.data) <= limits.MAX_FILE else None
    if blob.name.endswith((".cmd", ".bat")):
        return _shell(_text(blob.data).replace("^", "")) if len(blob.data) <= MAX_CODE else None
    if blob.name.endswith(SHELL_FILES) or first and b"node" not in first:
        return _shell(_text(blob.data)) if len(blob.data) <= MAX_CODE else None
    return _javascript(_text(blob.data)) if len(blob.data) <= limits.MAX_FILE else None


# Python files that run at every start

def _pth(blob: Blob, log: Log, place: str) -> None:
    # As site.py reads it. PyTorch models have the same ending, and Python cannot decode them.
    try:
        text = blob.data.decode("utf-8-sig")
    except UnicodeDecodeError:
        try:
            text = blob.data.decode("cp1252")
        except UnicodeDecodeError:
            return
    code = PTH_CODE.findall(text)
    if not code and ("\0" in text or blob.data.startswith(b"\x80")):
        return
    verdict = _python("\n".join(code).encode())
    _startup(blob, log, verdict, unusual=bool(code) and not blob.member and "site-packages/" not in place)


def _startup(blob: Blob, log: Log, verdict: set | None, *, unusual: bool) -> None:
    _judge(blob, log, "python", "This Python startup file", verdict)
    if unusual and not verdict:
        log.hit(CONTROL, SUSPICIOUS, "python-startup-code", "Code that runs whenever Python starts",
                "Python runs this file by itself at every start when its folder is part of an environment. "
                "Few projects need that.", FIX["python"], blob)


# What a piece of code does. Each returns the rules it matches, or None when it cannot be read.

def _command(text: str) -> set:
    """One command of a manifest: shell, often with a line of JavaScript or Python in it."""
    found = _shell(text)
    if DISGUISED.search(text):
        found.add(HIDDEN)
    if JS_LINE.search(text):
        found |= _javascript(text)
        if JS_DECODE.search(text) and (JS_NET.search(text) or "child_process" in text):
            found.add(HIDDEN)
    if PHP_LINE.search(text):
        found |= _php(text)
    if PYTHON_LINE.search(text) and PYTHON_LINE_RUNS.search(text):
        if PYTHON_LINE_GETS.search(text):
            found.add(DOWNLOAD)
        if PYTHON_LINE_DECODES.search(text):
            found.add(HIDDEN)
    return found


def _shell(text: str) -> set:
    # Comments first: a backslash at the end of a comment does not continue it.
    text = PRINTED.sub("echo", re.sub(r"\\\r?\n", " ", COMMENT.sub("", text)))
    found = set()
    if SHELL_DOWNLOAD.search(text) or POWERSHELL_RUN.search(text) and POWERSHELL_GET.search(text) or _saved_and_run(text):
        found.add(DOWNLOAD)
    if SHELL_HIDDEN.search(text) or re.search("frombase64string", text, re.I) and POWERSHELL_RUN.search(text):
        found.add(HIDDEN)
    if SHELL_SECRETS.search(text):
        found.add(SECRETS)
    return found


def _saved_and_run(text: str) -> bool:
    for count, match in enumerate(SAVED.finditer(text)):
        if count == 20:  # shortcut: only the first downloads of a script, raise it if real ones have more
            break
        name = re.escape((match[1] or match[2]).removeprefix("./"))
        if re.search(rf"(?:\b(?:(?:ba|z|da)?sh|node|python[\d.]{{0,5}}|source)\s{{1,5}}(?:-\w{{1,5}}\s{{1,5}})?|[;&|\n]\s{{0,9}}(?:sudo\s{{1,5}})?)"
                     rf"[\"']?(?:\./)?{name}(?![\w./-])", text[match.end():]):
            return True
    return False


def _javascript(text: str) -> set:
    text = JS_COMMENT.sub("", text)
    found = set()
    net = JS_NET.search(text)
    if net and JS_EVAL.search(text):
        found.add(DOWNLOAD)
    for match in JS_COMMAND.finditer(text):
        found |= _shell(match[1])
    if JS_DECODE_RUN.search(text) or sum(1 for _ in JS_OBFUSCATED.finditer(text)) >= 20:
        found.add(HIDDEN)
    elif JS_DECODE.search(text):
        if set(JS_DECODED_NAME.findall(text)) & {m[1] for m in JS_RUN_NAME.finditer(text)}:
            found.add(HIDDEN)
    # Reading .npmrc for a proxy is normal in an installer, so a file needs a request that sends data.
    if net and (JS_ALL_ENV.search(text) or SECRET_FILE.search(text) and JS_SEND.search(text)):
        found.add(SECRETS)
    return found


def _php(text: str) -> set:
    found = set()
    runs = PHP_EVAL.search(text)
    if runs and PHP_GET.search(text) or PHP_RUN_GET.search(text):
        found.add(DOWNLOAD)
    if runs and PHP_DECODE.search(text) or PHP_RUN_DECODE.search(text):
        found.add(HIDDEN)
    for match in PHP_COMMAND.finditer(text):
        found |= _shell(match[1])
    return found


def _python(source: bytes) -> set | None:
    if len(source) > MAX_CODE:
        return None
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    nodes = list(ast.walk(tree))
    names = _origins(nodes)
    commands = {t.id: n.value for n in nodes if isinstance(n, ast.Assign) for t in n.targets
                if isinstance(t, ast.Name) and isinstance(n.value, (ast.List, ast.Tuple, ast.BinOp, ast.JoinedStr))}
    found = set()
    for node in nodes:
        if not isinstance(node, ast.Call):
            continue
        called = _called(node.func)
        last = called.rpartition(".")[2]
        args = [*node.args, *(k.value for k in node.keywords)]
        if called in ("exec", "eval", "builtins.exec", "builtins.eval") and args:
            found |= _origin(args[0], names) & {DOWNLOAD, HIDDEN}
        elif last in PY_PROCESS and args:
            found |= _process(args[0], names, commands)
        if (last in PY_SEND or called.partition(".")[0] in PY_NET_MODULES) and any(SECRETS in _origin(a, names) for a in args):
            found.add(SECRETS)
    return found


def _process(command: ast.expr, names: dict, commands: dict) -> set:
    """A command is a problem when the program, or the script for an interpreter, was downloaded or decoded."""
    if isinstance(command, ast.Name):
        command = commands.get(command.id, command)
    parts = command.elts if isinstance(command, (ast.List, ast.Tuple)) else [command]
    if not parts:
        return set()
    words = [n.value for p in parts for n in ast.walk(p) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
    found = _shell(" ".join(words))
    head = parts[0]
    while isinstance(head, (ast.BinOp, ast.JoinedStr, ast.FormattedValue)):  # "tar xf " + path starts with tar
        head = head.left if isinstance(head, ast.BinOp) else head.value if isinstance(head, ast.FormattedValue) \
            else head.values[0] if head.values else ast.Constant("")
    if isinstance(head, ast.Attribute) and head.attr == "executable" \
            or isinstance(head, ast.Constant) and isinstance(head.value, str) and PY_INTERPRETER.match(head.value):
        checked = parts
    else:
        checked = [head]
    return found.union(*(_origin(part, names) & {DOWNLOAD, HIDDEN} for part in checked))


def _called(func: ast.expr) -> str:
    """"os.system" for os.system(...), and only the last name when the start is not a plain name."""
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return f"{func.value.id}.{func.attr}" if isinstance(func.value, ast.Name) else func.attr
    return ""


def _links(node: ast.AST) -> list[tuple[list[ast.expr], ast.expr]]:
    """(targets, value) for everything in this node that gives a value to a name or a file."""
    links: list[tuple[list[ast.expr], ast.expr]] = []
    if isinstance(node, ast.Assign):
        links.append((node.targets, node.value))
    elif isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)) and node.value:
        links.append(([node.target], node.value))
    elif isinstance(node, (ast.For, ast.comprehension)):
        links.append(([node.target], node.iter))
    elif isinstance(node, ast.withitem) and node.optional_vars:
        links.append(([node.optional_vars], node.context_expr))
        opened = node.context_expr
        if isinstance(opened, ast.Call) and _called(opened.func) == "open" and opened.args:
            links.append((opened.args[:1], node.optional_vars))  # what is written to f is in the file
    elif isinstance(node, ast.FunctionDef):
        links += [([ast.Name(node.name)], r.value) for r in ast.walk(node) if isinstance(r, ast.Return) and r.value]
    elif isinstance(node, ast.Call):
        last = _called(node.func).rpartition(".")[2]
        if last == "urlretrieve" and len(node.args) > 1:
            links.append(([node.args[1]], node))
        elif last in ("write", "write_bytes", "write_text") and node.args and isinstance(node.func, ast.Attribute):
            target = node.func.value
            if isinstance(target, ast.Call) and target.args:  # open(path, "wb").write(data)
                target = target.args[0]
            links.append(([target], node.args[0]))
    return links


def _origins(nodes: list[ast.AST]) -> dict[str, set]:
    """name (or literal file name) -> where its value came from: downloaded, decoded or a secret.

    shortcut: one table for the whole file, without scopes. Enough for a setup.py, not for a program.
    """
    links = [link for node in nodes for link in _links(node)]
    names: dict[str, set] = {}
    for _ in range(6):  # each round follows one more step
        changed = False
        for targets, value in links:
            origin = _origin(value, names)
            if not origin:
                continue
            for target in targets:
                for key in _keys(target):
                    if not origin <= names.setdefault(key, set()):
                        names[key] |= origin
                        changed = True
        if not changed:
            break
    return names


def _keys(target: ast.expr) -> list[str]:
    if isinstance(target, (ast.Tuple, ast.List)):
        return [t.id for t in target.elts if isinstance(t, ast.Name)]
    if isinstance(target, ast.Name):
        return [target.id]
    return [target.value] if isinstance(target, ast.Constant) and isinstance(target.value, str) else []


def _origin(expr: ast.AST, names: dict[str, set]) -> set:
    found: set = set()
    todo: list[tuple[ast.AST, bool]] = [(expr, True)]
    while todo:
        node, whole = todo.pop()
        here: set = set()
        if isinstance(node, ast.Compare):  # "CI" in os.environ
            continue
        if isinstance(node, ast.Name):
            here = names.get(node.id, set())
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            here = names.get(node.value, set()) | ({SECRETS} if SECRET_FILE.search(node.value) else set())
        elif isinstance(node, ast.Attribute) and node.attr == "environ":
            here = {SECRETS}
        elif isinstance(node, ast.Call):
            called = _called(node.func)
            last = called.rpartition(".")[2]
            if last in PY_DECODE or called in ("codecs.decode", "marshal.loads"):
                here = {HIDDEN}
            elif last in PY_NET or called.partition(".")[0] in PY_NET_MODULES:
                here = {DOWNLOAD}
        # One variable of the environment, such as a proxy, is not a secret by itself.
        found |= here if whole else here - {SECRETS}
        part = isinstance(node, ast.Subscript) or isinstance(node, ast.Attribute) and node.attr in ("get", "setdefault", "pop")
        todo += [(child, not (part and child is node.value)) for child in ast.iter_child_nodes(node)]
    return found


def _text(data: bytes) -> str:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):  # PowerShell files
        return data.decode("utf-16", "replace")
    return data.decode("utf-8-sig", "replace")
