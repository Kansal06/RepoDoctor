"""Builds the ZIP for other people: release/RepoDoctor-<version>.zip. Only committed files and the built page go in."""

import re
import shutil
import subprocess
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAGE = ROOT / "frontend"
LICENSES = {
    "Instrument Sans": "node_modules/@fontsource-variable/instrument-sans/LICENSE", "JetBrains Mono": "node_modules/@fontsource/jetbrains-mono/LICENSE",
    "Lucide": "src/icons.LICENSE", "React": "node_modules/react/LICENSE",
    "GSAP": "node_modules/gsap/README.md", "Lenis": "node_modules/lenis/LICENSE", "Three.js": "node_modules/three/LICENSE",
    "Vanta": "node_modules/vanta/LICENSE.md",
}


def committed(*paths: str) -> list[str]:
    listing = subprocess.run(["git", "ls-files", "-z", "--", *paths], cwd=ROOT, capture_output=True, check=True).stdout
    return listing.decode().split("\0")[:-1]


def files() -> dict[str, Path]:
    """Name in the ZIP -> file."""
    found = {f"app/{p}": ROOT / p for p in committed("repodoctor", "tools", "README.md", "CHANGELOG.md", "LICENSE", "docs", "requirements.lock")}
    page = {p.relative_to(PAGE / "dist").as_posix(): p for p in (PAGE / "dist").rglob("*") if p.is_file()}
    # Vite copies everything from public/, also a private file that Git ignores.
    known = {"index.html", *(p.removeprefix("frontend/public/") for p in committed("frontend/public"))}
    if strange := [p for p in page if p not in known and not re.fullmatch(r"assets/[\w.-]+\.(js|css|woff2?)", p)]:
        raise SystemExit(f"Not committed, so it must not go into the ZIP: {', '.join(strange)}")
    found |= {f"app/frontend/dist/{name}": p for name, p in page.items()}
    found |= {f"app/licenses/{name}.txt": PAGE / p for name, p in LICENSES.items()}
    found |= {f"app/{name}": ROOT / "installer" / name for name in ("setup.ps1", "RepoDoctor.cmd", "repodoctor.ico")}
    return found | {name: ROOT / "installer" / name for name in ("Install RepoDoctor.cmd", "Read me first.txt")}


def main() -> None:
    if subprocess.run(["git", "status", "--porcelain"], cwd=ROOT, capture_output=True, check=True).stdout:
        raise SystemExit("Commit your changes first, so that the ZIP is a known version.")
    subprocess.run([shutil.which("npm"), "run", "build"], cwd=PAGE, check=True)
    version = re.search(r'__version__ = "(.+)"', (ROOT / "repodoctor" / "__init__.py").read_text("utf-8"))[1]
    target = ROOT / "release" / f"RepoDoctor-{version}.zip"
    target.parent.mkdir(exist_ok=True)
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as z:
        for name, path in sorted(files().items()):
            z.write(path, f"RepoDoctor-{version}/{name}")
    print(f"{target}  {target.stat().st_size / 1024:.0f} KB")


if __name__ == "__main__":
    main()
