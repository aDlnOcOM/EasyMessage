"""Filesystem boundary for an untrusted, user-selected local or SMB mailbox."""

import contextlib
import ctypes
import os
import re
import secrets
import stat
from pathlib import Path, PureWindowsPath
from threading import Event

from easymessage.lan import same_lan
from easymessage.transport import MAX_FRAME
from easymessage.windows_lan import check_share

ROOT = "EasyMessage-LAN-v1"
NAME = re.compile(r"[0-9a-f]{32}-[0-9a-f]{32}\.em1")
MAX_PACKETS = 2048
MAX_BYTES = 256 * 1024 * 1024


def validate_windows_path(value: str, address: str, prefix: int) -> None:
    """Reject device namespaces, WebDAV, DNS names, alternate streams and routed SMB."""
    path = PureWindowsPath(value)
    if not path.is_absolute() or ".." in path.parts or "\x00" in value:
        raise ValueError("Укажите полную папку на диске или адрес общей папки.")
    if path.drive.startswith("\\\\"):
        parts = path.drive[2:].split("\\")
        if len(parts) != 2 or not same_lan(address, prefix, parts[0]):
            raise ValueError(r"Нужен IP из выбранной сети, например \\192.168.1.10\Chat.")
        if (
            parts[1].lower() in {"ipc$", "pipe", "print$"}
            or ":" in parts[1]
            or parts[1].endswith((" ", "."))
        ):
            raise ValueError("Выберите обычную общую папку.")
    elif not re.fullmatch("[A-Za-z]:", path.drive):
        raise ValueError("Выберите локальный диск.")
    if any(":" in part or part.endswith((" ", ".")) for part in path.parts[1:]):
        raise ValueError("Проверьте имя папки.")


def _regular(path: Path, *, directory: bool = False) -> os.stat_result:
    info = path.lstat()
    if (
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        or not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
        or (not directory and info.st_nlink > 1)
    ):
        raise ValueError("Ссылки и перенаправления в хранилище запрещены.")
    return info


def _root(folder: str, address: str, prefix: int, *, create: bool) -> Path:
    if not folder or Path(folder).name.casefold() == ROOT.casefold():
        raise ValueError("Выберите папку уровнем выше EasyMessage-LAN-v1.")
    parent = Path(folder)
    if not parent.is_absolute() or ".." in parent.parts:
        raise ValueError("Выберите существующую папку.")
    if os.name == "nt":
        validate_windows_path(folder, address, prefix)
        if not parent.drive.startswith("\\\\"):
            drive_type = ctypes.windll.kernel32.GetDriveTypeW(parent.anchor)
            if drive_type not in (2, 3):
                raise ValueError(r"Для сетевой папки укажите путь вида \\192.168.1.10\Chat.")
    for directory in [*reversed(parent.parents), parent]:
        _regular(directory, directory=True)
    root = parent / ROOT
    if create:
        root.mkdir(exist_ok=True)
    _regular(root, directory=True)
    return root


def _read(path: Path, limit: int) -> bytes:
    size = _regular(path).st_size
    if not 0 < size <= limit:
        raise ValueError("Неверный размер пакета.")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) != size:
        raise ValueError("Пакет изменился во время чтения.")
    return data


def _publish(path: Path, data: bytes, stop: Event, *, exclusive: bool = False) -> None:
    temp = path.with_name(secrets.token_hex(16) + ".part")
    with temp.open("xb") as stream:
        try:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        except BaseException:
            stream.close()
            temp.unlink(missing_ok=True)
            raise
    try:
        if stop.is_set():
            raise InterruptedError
        if not exclusive:
            with contextlib.suppress(FileNotFoundError):
                _regular(path)
            if stop.is_set():
                raise InterruptedError
            os.replace(temp, path)
        elif os.name == "nt":
            os.rename(temp, path)
        else:
            os.link(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def probe(folder: str, address: str, prefix: int, adapter_id: str = "") -> str:
    """Prove create, flush, rename, read and delete permissions and pin a random folder ID."""
    check_share(folder, address, prefix, adapter_id)
    root = _root(folder, address, prefix, create=True)
    marker = root / "box.id"
    if not marker.exists():
        with contextlib.suppress(FileExistsError):
            _publish(marker, secrets.token_bytes(16), Event(), exclusive=True)
    box_id = _read(marker, 16)
    if len(box_id) != 16:
        raise ValueError("Метка папки повреждена. Выберите другую папку.")
    name, token = root / (secrets.token_hex(16) + ".probe"), secrets.token_bytes(32)
    _publish(name, token, Event(), exclusive=True)
    try:
        if _read(name, 32) != token:
            raise ValueError("Проверка чтения не прошла.")
    finally:
        name.unlink(missing_ok=True)
    return box_id.hex()


class Folder:
    """Access only fixed-format packet names inside the previously checked directory."""

    def __init__(
        self, folder: str, address: str, prefix: int, box_id: str, adapter_id: str = ""
    ) -> None:
        self.route = (folder, address, prefix, adapter_id)
        check_share(*self.route)
        self.root = _root(folder, address, prefix, create=False)
        self.marker = bytes.fromhex(box_id)
        self.stop = Event()
        self._check()

    def _check(self) -> None:
        if self.stop.is_set():
            raise InterruptedError
        check_share(*self.route)
        _regular(self.root, directory=True)
        if _read(self.root / "box.id", 16) != self.marker:
            raise ValueError("Папка хранилища изменилась. Проверьте её заново.")

    def _packet(self, name: str) -> Path:
        if not NAME.fullmatch(name):
            raise ValueError("Неверное имя пакета.")
        self._check()
        return self.root / name

    def scan(self) -> dict[str, tuple[int, int]]:
        """Limit enumeration even if a different writer floods this directory."""
        self._check()
        packets = {}
        with os.scandir(self.root) as entries:
            for index, entry in enumerate(entries):
                if index >= MAX_PACKETS * 2:
                    raise ValueError("Слишком много файлов в хранилище.")
                if not NAME.fullmatch(entry.name):
                    continue
                try:
                    info = _regular(Path(entry.path))
                except (ValueError, FileNotFoundError):
                    continue
                packets[entry.name] = (info.st_size, info.st_mtime_ns)
        return packets

    def stamp(self, name: str) -> tuple[int, int]:
        """Detect changes to an outgoing copy between polls."""
        info = _regular(self._packet(name))
        return info.st_size, info.st_mtime_ns

    def read(self, name: str) -> bytes:
        """Read one complete, bounded file."""
        return _read(self._packet(name), MAX_FRAME)

    def write(self, name: str, packet: bytes) -> None:
        """Publish a ciphertext, ignoring incomplete files left by interrupted clients."""
        if not 0 < len(packet) <= MAX_FRAME:
            raise ValueError("Слишком большой пакет.")
        path = self._packet(name)
        _publish(path, packet, self.stop)

    def remove(self, name: str) -> None:
        """Remove only an exact packet name after authentication."""
        path = self._packet(name)
        try:
            _regular(path)
            if not self.stop.is_set():
                path.unlink()
        except FileNotFoundError:
            pass
