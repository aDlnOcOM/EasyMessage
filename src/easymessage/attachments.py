"""Shared attachment limits, format detection and safe handling of local selections."""

import os
import stat
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath

from easymessage.models import MAX_FILE_SIZE, safe_filename

MAX_BATCH = 20
IMAGE_FORMATS = {
    ".jpg": b"jpeg",
    ".jpeg": b"jpeg",
    ".jfif": b"jpeg",
    ".png": b"png",
    ".bmp": b"bmp",
    ".webp": b"webp",
    ".gif": b"gif",
    ".tiff": b"tiff",
    ".tif": b"tiff",
}
VIDEO = {".mp4", ".m4v", ".mov", ".webm", ".mkv", ".avi", ".ogv", ".wmv", ".mpeg", ".mpg"}
AUDIO = {".mp3", ".wav", ".m4a", ".aac", ".flac", ".opus", ".ogg", ".oga", ".wma", ".aif", ".aiff"}


def preview_kind(filename: str) -> str:
    """Choose a viewer from the extension, independent of the legacy wire kind."""
    suffix = Path(filename).suffix.casefold()
    if suffix in IMAGE_FORMATS:
        return "gif" if suffix == ".gif" else "image"
    if suffix in VIDEO:
        return "video"
    if suffix in AUDIO:
        return "audio"
    if suffix in {".md", ".markdown", ".mdown", ".mkd"}:
        return "markdown"
    return "pdf" if suffix == ".pdf" else "file"


def media_header(data: bytes) -> bool:
    """Allow common binary containers only. Exclude playlists and URL-based sources."""
    if len(data) < 12:
        return False
    if data.startswith(b"RIFF"):
        return data[8:12] in {b"WAVE", b"AVI "}
    if data.startswith(b"FORM"):
        return data[8:12] in {b"AIFF", b"AIFC"}
    return (
        data.startswith(
            (
                b"OggS",
                b"fLaC",
                b"ID3",
                b"\x1a\x45\xdf\xa3",
                b"\x30\x26\xb2\x75\x8e\x66\xcf\x11",
                b"\x00\x00\x01\xba",
                b"\x00\x00\x01\xb3",
            )
        )
        or data[4:8] in {b"ftyp", b"moov", b"mdat", b"wide"}
        or (data[0] == 0xFF and data[1] & 0xE0 == 0xE0)
    )


def display_size(size: int) -> str:
    """Format a binary byte count for attachment rows."""
    if size < 1024:
        return f"{size} Б"
    if size < 1024**2:
        return f"{size / 1024:.1f} КБ"
    return f"{size / 1024**2:.1f} МБ"


def local_drop_path(path: Path) -> bool:
    """Reject non-local URLs, device names and alternate streams before any file access."""
    windows = PureWindowsPath(path)
    if (
        not path.is_absolute()
        or windows.drive.startswith("\\\\")
        or ".." in path.parts
        or ":" in str(windows)[len(windows.drive) :]
        or "\x00" in str(path)
    ):
        return False
    if os.name == "nt":
        import ctypes

        if not windows.drive or ctypes.windll.kernel32.GetDriveTypeW(windows.anchor) not in (2, 3):
            return False
    return True


@dataclass(frozen=True)
class Selection:
    """A reviewed file version. Its path never leaves the sender's device."""

    path: Path
    size: int
    modified: int
    file_id: int

    @classmethod
    def inspect(cls, path: Path) -> "Selection":
        """Reject directories, shortcuts, links, changed paths and oversized files."""
        if not local_drop_path(path) or path.suffix.lower() in {".lnk", ".url", ".website"}:
            raise ValueError("Выберите обычный файл с локального диска.")
        if os.name == "nt":
            for parent in reversed(path.parents):
                if parent.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                    raise ValueError("Выберите исходный файл без перенаправлений.")
        info = path.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise ValueError("Папки и ссылки прикрепить нельзя.")
        if info.st_size > MAX_FILE_SIZE:
            raise ValueError("Размер файла превышает 8 МБ.")
        if len(path.name) > 240 or safe_filename(path.name) != path.name:
            raise ValueError("Переименуйте файл перед отправкой.")
        return cls(path, info.st_size, info.st_mtime_ns, info.st_ino)

    def read(self) -> bytes:
        """Read only the selected file and verify the open handle before and after reading."""
        if self != Selection.inspect(self.path):
            raise ValueError("Файл изменился. Прикрепите его заново.")
        with self.path.open("rb") as stream:

            def check() -> None:
                info = os.fstat(stream.fileno())
                if (info.st_ino, info.st_size, info.st_mtime_ns) != (
                    self.file_id,
                    self.size,
                    self.modified,
                ) or not stat.S_ISREG(info.st_mode):
                    raise ValueError("Файл изменился. Прикрепите его заново.")

            check()
            data = stream.read(MAX_FILE_SIZE + 1)
            check()
        if len(data) != self.size or len(data) > MAX_FILE_SIZE:
            raise ValueError("Не удалось прочитать файл целиком.")
        return data
