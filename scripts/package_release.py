"""Prepare bounded release archives without copying any profile or cache data."""

import hashlib
import logging
import re
import runpy
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

logger = logging.getLogger(__name__)
ROOT = Path(__file__).resolve().parents[1]
VERSION = runpy.run_path(str(ROOT / "src/easymessage/__init__.py"))["__version__"]


def archive(folder: Path, destination: Path) -> None:
    """Zip a release directory with a single top-level folder."""
    with zipfile.ZipFile(
        destination, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6
    ) as output:
        for file in sorted(folder.rglob("*")):
            if file.is_file():
                output.write(file, file.relative_to(folder.parent))


def copy_root_document(source: Path, destination: Path) -> None:
    """Preserve repository-relative links when placing documentation at the archive root."""

    def relocate(match: re.Match[str]) -> str:
        target = match[1]
        if ":" in target or target.startswith("#"):
            return match[0]
        path, anchor, fragment = target.partition("#")
        relative = (source.parent / path).resolve().relative_to(ROOT).as_posix()
        return f"]({relative}{anchor}{fragment})"

    destination.write_text(
        re.sub(r"\]\(([^)]+)\)", relocate, source.read_text(encoding="utf-8")),
        encoding="utf-8",
    )


def main() -> None:
    """Collect documentation, dependency licenses, source archive and SHA-256 hashes."""
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    folder = ROOT / "dist" / "EasyMessage"
    if not (folder / "EasyMessage.exe").is_file():
        raise FileNotFoundError("Сначала выполните сборку PyInstaller")
    for source, name in [
        ("README.md", "README.md"),
        ("CHANGELOG.md", "CHANGELOG.md"),
        ("docs/QUICKSTART.md", "QUICKSTART.md"),
        ("SECURITY.md", "SECURITY.md"),
        ("THIRD_PARTY_NOTICES.md", "THIRD_PARTY_NOTICES.md"),
        ("docs/VALIDATION.md", "VALIDATION.md"),
        (f"docs/releases/v{VERSION}.md", "RELEASE_NOTES.md"),
    ]:
        copy_root_document(ROOT / source, folder / name)
    shutil.copytree(ROOT / "docs", folder / "docs", dirs_exist_ok=True)
    # Preserve the original package-provided license texts; do not substitute a summary.
    license_folder = folder / "third-party-licenses"
    license_folder.mkdir(exist_ok=True)
    shutil.copytree(ROOT / "packaging/licenses", license_folder / "upstream", dirs_exist_ok=True)
    tor_licenses = ROOT / ".cache/tor-runtime/docs"
    if tor_licenses.is_dir():
        shutil.copytree(tor_licenses, license_folder / "tor", dirs_exist_ok=True)
    shutil.copy2(ROOT / "packaging/tor-manifest.json", folder / "TOR-RUNTIME.json")
    site_packages = Path(sys.prefix) / "Lib" / "site-packages"
    for pattern in (
        "pyside6*",
        "shiboken6*",
        "pynacl*",
        "cffi*",
        "pycparser*",
        "pyinstaller*",
        "numpy*",
        "av*",
    ):
        for info in site_packages.glob(pattern + ".dist-info"):
            if (info / "licenses").is_dir():
                shutil.copytree(info / "licenses", license_folder / info.name, dirs_exist_ok=True)
            for source in info.glob("*LICENSE*"):
                if source.is_file():
                    target = license_folder / info.name
                    target.mkdir(exist_ok=True)
                    shutil.copy2(source, target / source.name)
    python_license = Path(sys.base_prefix) / "LICENSE.txt"
    if python_license.is_file():
        shutil.copy2(python_license, license_folder / "PYTHON-LICENSE.txt")
    releases = ROOT / "dist" / "releases"
    releases.mkdir(parents=True, exist_ok=True)
    windows_zip = releases / f"EasyMessage-{VERSION}-windows-x64.zip"
    archive(folder, windows_zip)
    source_zip = releases / f"EasyMessage-{VERSION}-source.zip"
    tracked = (
        subprocess.check_output(
            ["git", "-c", f"safe.directory={ROOT.as_posix()}", "ls-files", "-z"], cwd=ROOT
        )
        .decode()
        .split("\0")
    )
    with zipfile.ZipFile(source_zip, "w", compression=zipfile.ZIP_DEFLATED) as output:
        for name in tracked:
            if name and (ROOT / name).is_file():
                output.write(ROOT / name, f"EasyMessage-{VERSION}/{name}")
    hashes = []
    for path in (windows_zip, source_zip):
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        hashes.append(f"{digest}  {path.name}\n")
        logger.info("Prepared %s (%.1f MB)", path.name, path.stat().st_size / 1024**2)
    (releases / "SHA256SUMS.txt").write_text("".join(hashes), encoding="ascii")
    (releases / f"SHA256SUMS-{VERSION}.txt").write_text("".join(hashes), encoding="ascii")
    shutil.copy2(ROOT / f"docs/releases/v{VERSION}.md", releases / "RELEASE_NOTES.md")


if __name__ == "__main__":
    main()
