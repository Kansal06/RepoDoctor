"""Start RepoDoctor: one process, one worker, this computer only."""

from __future__ import annotations

import logging
import msvcrt
import os
import shutil
import socket
import sys
import tempfile
import webbrowser
from logging.handlers import RotatingFileHandler
from pathlib import Path

import uvicorn

from . import app as web
from . import config, process
from .checks import ALL
from .db import Database
from .intake import GitHub
from .models import Tools
from .worker import Worker

ROOT = Path(__file__).resolve().parents[1]
PROGRAMS = ROOT / "programs"  # filled by the installer. ClamAV, Java and PMD only if the user chose them
CLAMAV = PROGRAMS / "clamav"


def find_tools() -> Tools:
    def find(name: str) -> Path | None:
        found = shutil.which(name)
        if not found:
            return None
        path = Path(found).resolve()
        # Scoop puts a small launcher on PATH; use the program it points to.
        shim = path.with_suffix(".shim")
        if shim.exists():
            path = Path(shim.read_text("utf-8").partition('"')[2].partition('"')[0])
        return path if path.suffix.lower() == ".exe" and path.exists() else None

    here = Path(sys.executable)
    ruff = here.with_name("ruff.exe")
    # ClamAV for Windows has no installer that sets PATH.
    clamav = [Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "ClamAV", Path.home() / "clamav"]
    clamscan = _our_clamav("clamscan.exe") or find("clamscan") or next((p for f in clamav if (p := f / "clamscan.exe").exists()), None)
    node = find("node")
    return Tools(python=here, git=find("git"), node=node, ruff=ruff if ruff.exists() else find("ruff"),
                 gitleaks=find("gitleaks"), osv=find("osv-scanner"), clamscan=clamscan,
                 npm=node and _npm(node), uv=find("uv"), java=_ours("java", "bin/java.exe"), pmd=_ours("pmd", "lib") and PROGRAMS / "pmd")


def _npm(node: Path) -> Path | None:
    """The npm that comes with Node.js, if it can be told to refuse packages from anywhere but the registry."""
    home = node.with_name("node_modules") / "npm"
    try:
        known = (home / "node_modules/@npmcli/config/lib/definitions/definitions.js").read_text("utf-8")
    except (OSError, ValueError):
        return None
    return home / "bin" / "npm-cli.js" if all(f"allow-{x}" in known for x in ("git", "remote", "file", "directory")) else None


def _ours(folder: str, name: str) -> Path | None:
    """A part of a program that the installer added. It writes the .ok file when everything is unpacked."""
    path = PROGRAMS / folder / name
    return path if path.exists() and (PROGRAMS / f"{folder}.ok").exists() else None


def _our_clamav(name: str) -> Path | None:
    return _ours("clamav", name)


def _update_signatures() -> None:
    """Only for the ClamAV from the installer. Another one belongs to the user, who keeps it up to date."""
    freshclam = _our_clamav("freshclam.exe")
    if not freshclam:
        return
    print("Updating the list of known viruses. This can take a minute.", flush=True)
    try:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            tmp = Path(folder)
            updated = process.run(
                [freshclam, f"--config-file={ROOT / 'tools' / 'freshclam.conf'}", f"--datadir={CLAMAV / 'database'}"],
                cwd=tmp, env=process.clean_env(tmp / "home"), out_dir=tmp / "out", name="freshclam",
                cancel=process.Cancel().within(300),
            ).exit_code == 0
    except OSError:
        updated = False
    if not updated:
        print("The list could not be updated now. RepoDoctor tries again the next time you open it.")


def main() -> int:
    page = f"http://127.0.0.1:{web.PORT}"
    window = "--open" in sys.argv[1:]  # started with the icon that the installer makes
    # Not in the project folder (OneDrive may lock it) and not in AppData, which Windows
    # redirects to a private copy when RepoDoctor is started from inside a packaged app.
    data = Path.home() / ".repodoctor"
    data.mkdir(exist_ok=True)
    lock = open(data / "lock", "a+b")  # held until the process ends
    try:
        lock.seek(0)
        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
    except OSError:
        if window and webbrowser.open(page):  # a second click on the icon
            return 0
        print(f"RepoDoctor is already running. Open {page}", file=sys.stderr)
        return 1
    try:
        config.load(data / "limits.toml")  # before anything uses a limit
    except config.Invalid as exc:
        print(f"RepoDoctor cannot start: {exc}", file=sys.stderr)
        return 1
    try:
        listener = socket.create_server(("127.0.0.1", web.PORT))  # before the worker can start a scan
    except OSError:
        print(f"RepoDoctor cannot start: port {web.PORT} is not available, probably because another program uses it.",
              file=sys.stderr)
        return 1
    handler = RotatingFileHandler(data / "repodoctor.log", maxBytes=1_000_000, backupCount=2, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logging.getLogger("repodoctor").addHandler(handler)
    logging.getLogger("repodoctor").setLevel(logging.INFO)

    _update_signatures()  # before a scan can read them
    tools = find_tools()
    db = Database(data / "repodoctor.sqlite3")
    worker = Worker(db, data / "w", tools, GitHub(), [check(tools) for check in ALL])
    app = web.create_app(db, worker, ROOT / "frontend" / "dist")
    if window:
        print(f"RepoDoctor is running. If your browser does not open, go to {page}\n"
              "Keep this window open while you use it. Close it to stop.")
        webbrowser.open(page)  # the port is open already, so the page waits until the server answers
    else:
        print(f"RepoDoctor is running at {page}  (Ctrl+C to stop)")
    # access_log off: request addresses can hold search text from a repository.
    server = uvicorn.Server(uvicorn.Config(app, access_log=False, log_level="warning"))
    try:
        server.run(sockets=[listener])
    except KeyboardInterrupt:
        pass  # Ctrl+C, after a clean stop
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
