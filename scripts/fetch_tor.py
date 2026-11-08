"""Fetch the pinned, signature-verified upstream Tor runtime for development and packaging."""

import hashlib
import json
import logging
import os
import tarfile
import tempfile
import urllib.request
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / ".cache" / "tor-runtime"
logger = logging.getLogger(__name__)


def digest(path: Path) -> str:
    """Hash a file without loading the executable or large geoip data into memory."""
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main() -> None:
    """Download only the pinned HTTPS archive and extract regular, whitelisted files."""
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    manifest = json.loads((ROOT / "packaging/tor-manifest.json").read_text(encoding="utf-8"))
    files: dict[str, str] = manifest["files"]
    missing = []
    for name, expected in files.items():
        part = PurePosixPath(name)
        if part.is_absolute() or ".." in part.parts:
            raise ValueError("Invalid Tor manifest path")
        path = RUNTIME / part
        if not path.is_file() or digest(path) != expected:
            missing.append(name)
    if not missing:
        logger.info("Tor %s runtime verified", manifest["tor_version"])
        return
    url = manifest["url"]
    if not url.startswith("https://dist.torproject.org/torbrowser/"):
        raise ValueError("Invalid Tor source")
    cache = ROOT / ".cache" / "tor-download"
    cache.mkdir(parents=True, exist_ok=True)
    archive = cache / url.rsplit("/", 1)[-1]
    if not archive.is_file() or digest(archive) != manifest["sha256"]:
        handle, temporary = tempfile.mkstemp(prefix="tor-download-", dir=cache)
        try:
            with (
                os.fdopen(handle, "wb") as output,
                urllib.request.urlopen(url, timeout=45) as source,
            ):
                total = 0
                while chunk := source.read(1024 * 1024):
                    total += len(chunk)
                    if total > 64 * 1024**2:
                        raise ValueError("Tor download exceeds the pinned runtime size limit")
                    output.write(chunk)
            if digest(Path(temporary)) != manifest["sha256"]:
                raise ValueError("Tor archive SHA-256 mismatch")
            os.replace(temporary, archive)
        finally:
            Path(temporary).unlink(missing_ok=True)
    with tarfile.open(archive, "r:gz") as bundle:
        for name in missing:
            member = bundle.getmember(name)
            if not member.isfile() or member.size > 64 * 1024**2:
                raise ValueError("Unexpected Tor archive member")
            source = bundle.extractfile(member)
            if source is None:
                raise ValueError("Missing Tor archive member")
            with source:
                data = source.read(64 * 1024**2 + 1)
            if hashlib.sha256(data).hexdigest() != files[name]:
                raise ValueError("Tor member SHA-256 mismatch")
            target = RUNTIME / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
    logger.info("Tor %s runtime prepared and verified", manifest["tor_version"])


if __name__ == "__main__":
    main()
