"""Owned Tor process, authenticated control channel and encrypted onion identity."""

import asyncio
import contextlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from easymessage.models import Endpoint, decode_object
from easymessage.storage import Store

SERVER_HASH = b"Tor safe cookie authentication server-to-controller hash"
CLIENT_HASH = b"Tor safe cookie authentication controller-to-server hash"


def _onion_target(host: str, port: int) -> str:
    address = ipaddress.ip_address(host)
    if not 1 <= port <= 65535:
        raise ValueError("Некорректный локальный порт Tor")
    if address.is_unspecified:
        address = ipaddress.ip_address("127.0.0.1" if address.version == 4 else "::1")
    return f"[{address}]:{port}" if address.version == 6 else f"{address}:{port}"


def tor_bundle() -> Path:
    """Locate the pinned bundled runtime without searching arbitrary PATH entries."""
    if getattr(sys, "frozen", False):
        return Path(vars(sys)["_MEIPASS"]) / "tor-runtime"
    return Path(__file__).resolve().parents[2] / ".cache" / "tor-runtime"


class TorControl:
    """Bounded sequential Tor control protocol with SAFECOOKIE server authentication."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.reader, self.writer = reader, writer
        self.lock = asyncio.Lock()

    async def command(self, command: str) -> list[str]:
        """Run one command without logging secrets or accepting command injection."""
        if "\r" in command or "\n" in command or len(command) > 16384:
            raise ValueError("Некорректная команда Tor")
        async with self.lock, asyncio.timeout(10):
            self.writer.write(command.encode("utf-8") + b"\r\n")
            await self.writer.drain()
            result: list[str] = []
            size = 0
            for _ in range(256):
                line = await self.reader.readline()
                size += len(line)
                if not line or len(line) < 4 or size > 65536:
                    raise OSError("Tor закрыл управляющее соединение")
                if line[:3] != b"250" or line[3:4] not in {b" ", b"-"}:
                    raise OSError("Tor отклонил настройку подключения")
                result.append(line[4:].decode("ascii").rstrip("\r\n"))
                if line[3:4] == b" ":
                    return result
            raise OSError("Слишком длинный ответ Tor")

    async def authenticate(self, cookie: bytes) -> None:
        """Verify Tor's proof before sending a controller authentication proof."""
        if len(cookie) != 32:
            raise ValueError("Повреждён управляющий ключ Tor")
        nonce = secrets.token_bytes(32)
        lines = await self.command("AUTHCHALLENGE SAFECOOKIE " + nonce.hex())
        match = re.fullmatch(
            r"AUTHCHALLENGE SERVERHASH=([0-9A-Fa-f]{64}) SERVERNONCE=([0-9A-Fa-f]{64})", lines[0]
        )
        if match is None:
            raise ValueError("Некорректное подтверждение Tor")
        server_hash, server_nonce = bytes.fromhex(match[1]), bytes.fromhex(match[2])
        message = cookie + nonce + server_nonce
        if not hmac.compare_digest(hmac.digest(SERVER_HASH, message, "sha256"), server_hash):
            raise ValueError("Не удалось подтвердить подлинность локального Tor")
        await self.command("AUTHENTICATE " + hmac.digest(CLIENT_HASH, message, "sha256").hex())

    def close(self) -> None:
        """Revoke the owned Tor process by closing its control connection."""
        self.writer.transport.abort()


@dataclass
class TorEndpoint:
    """Local SOCKS endpoint and persistent public onion address."""

    socks_port: int
    onion_host: str


class ManagedTor:
    """Run a private client per unlocked profile; no hidden-service key is written plaintext."""

    def __init__(self, store: Store, emit: Callable[[str, Any], None]) -> None:
        self.store, self.emit = store, emit
        self.ready = False
        self.progress = 0
        self.process: asyncio.subprocess.Process | None = None
        self.control: TorControl | None = None
        self.monitor: asyncio.Task[None] | None = None
        self._output: asyncio.Task[None] | None = None
        self._session: tempfile.TemporaryDirectory[str] | None = None
        self._bundle = tor_bundle()
        self._mode = "direct"

    async def start(
        self,
        local_port: int,
        onion_port: int,
        bridge_mode: str,
        *,
        local_host: str = "127.0.0.1",
    ) -> TorEndpoint:
        """Start the verified runtime and create the onion service before network bootstrap."""
        target = _onion_target(local_host, local_port)
        executable = self._bundle / "tor" / "tor.exe"
        if not executable.is_file():
            raise OSError("Встроенный Tor не найден. Распакуйте Windows-архив целиком.")
        self._session = tempfile.TemporaryDirectory(prefix="tor-control-", dir=self.store.folder)
        session = Path(self._session.name)
        control_file, cookie_file = session / "control", session / "cookie"
        torrc = session / "torrc"
        torrc.write_text("", encoding="ascii")
        data_dir = self.store.folder / "tor-cache"
        data_dir.mkdir(exist_ok=True)
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            socks_port = int(reservation.getsockname()[1])
        arguments = [
            str(executable),
            "-f",
            str(torrc),
            "--DataDirectory",
            str(data_dir),
            "--SocksPort",
            f"127.0.0.1:{socks_port}",
            "--ControlPort",
            "127.0.0.1:auto",
            "--ControlPortWriteToFile",
            str(control_file),
            "--CookieAuthentication",
            "1",
            "--CookieAuthFile",
            str(cookie_file),
            "--ClientOnly",
            "1",
            "--DisableNetwork",
            "1",
            "--AvoidDiskWrites",
            "1",
            "--Log",
            "notice stdout",
            "--__OwningControllerProcess",
            str(os.getpid()),
            "--GeoIPFile",
            str(self._bundle / "data" / "geoip"),
            "--GeoIPv6File",
            str(self._bundle / "data" / "geoip6"),
        ]
        self.emit("tor", {"state": "starting", "progress": 0, "mode": bridge_mode})
        self.process = await asyncio.create_subprocess_exec(
            *arguments,
            cwd=self._bundle / "tor",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        self._output = asyncio.create_task(self._drain_output())
        async with asyncio.timeout(20):
            while not control_file.exists() or not cookie_file.exists():
                if self.process.returncode is not None:
                    raise OSError(
                        "Tor не запустился. Проверьте распаковку и разрешения антивируса."
                    )
                await asyncio.sleep(0.1)
            text = control_file.read_text(encoding="ascii").strip()
            match = re.fullmatch(r"PORT=127\.0\.0\.1:(\d{1,5})", text)
            if match is None:
                raise ValueError("Некорректный управляющий адрес Tor")
            reader, writer = await asyncio.open_connection("127.0.0.1", int(match[1]))
            self.control = TorControl(reader, writer)
            await self.control.authenticate(cookie_file.read_bytes())
            await self.control.command("TAKEOWNERSHIP")
            await self.control.command("RESETCONF __OwningControllerProcess")
            self._mode = "direct" if bridge_mode == "auto" else bridge_mode
            await self._set_bridge_mode(self._mode)
            secret = await asyncio.to_thread(self.store.tor_service_key)
            if secret:
                # Revalidate before placing a stored value into the control protocol.
                await asyncio.to_thread(self.store.save_tor_service_key, secret)
            service = await self.control.command(
                f"ADD_ONION {secret or 'NEW:ED25519-V3'} Port={onion_port},{target}"
            )
            values = dict(line.split("=", 1) for line in service if "=" in line)
            hostname = values.get("ServiceID", "") + ".onion"
            if not Endpoint(hostname, onion_port).onion:
                raise ValueError("Tor вернул некорректный onion-адрес")
            if not secret:
                await asyncio.to_thread(self.store.save_tor_service_key, values["PrivateKey"])
            await self.control.command("SETCONF DisableNetwork=0")
            lines = await self.control.command("GETINFO net/listeners/socks")
            address = re.search(r"127\.0\.0\.1:(\d{1,5})", lines[0])
            if address is None or int(address[1]) != socks_port:
                raise OSError("Tor не открыл SOCKS5")
        self.monitor = asyncio.create_task(self._monitor(bridge_mode))
        return TorEndpoint(socks_port, hostname)

    async def _set_bridge_mode(self, mode: str) -> None:
        if self.control is None:
            raise OSError("Tor ещё не запущен")
        if mode == "direct":
            await self.control.command("SETCONF UseBridges=0")
            return
        config = decode_object(
            (self._bundle / "tor" / "pluggable_transports" / "pt_config.json").read_bytes()
        )
        bridges = config.get("bridges", {}).get(mode, [])
        if mode not in {"obfs4", "snowflake"} or not bridges:
            raise ValueError("В сборке нет выбранных мостов Tor")
        executable = self._bundle / "tor" / "pluggable_transports" / "lyrebird.exe"
        if not executable.is_file():
            raise OSError("Не найден транспорт мостов. Распакуйте архив целиком.")
        transport = "snowflake" if mode == "snowflake" else "obfs4"
        # Tor's transport parser does not remove nested quotes from an executable
        # token. A fixed relative path also works when the bundle directory has spaces.
        plugin = f"{transport} exec pluggable_transports/lyrebird.exe"
        arguments = [
            "SETCONF UseBridges=1",
            "ClientTransportPlugin=" + json.dumps(plugin, ensure_ascii=False),
        ]
        for bridge in bridges:
            if (
                not isinstance(bridge, str)
                or len(bridge) > 2048
                or any(c in bridge for c in "\r\n")
            ):
                raise ValueError("Повреждена конфигурация мостов Tor")
            arguments.append("Bridge=" + json.dumps(bridge))
        await self.control.command(" ".join(arguments))

    async def _drain_output(self) -> None:
        if self.process and self.process.stdout:
            while await self.process.stdout.readline():
                pass  # Tor output can contain addresses; do not persist it in messenger logs.

    async def _monitor(self, bridge_mode: str) -> None:
        if self.control is None:
            return
        changed = time.monotonic()
        modes = ["direct", "obfs4", "snowflake"]
        while True:
            lines = await self.control.command(
                "GETINFO status/bootstrap-phase status/circuit-established"
            )
            match = re.search(r"PROGRESS=(\d+)\b", lines[0])
            progress = min(100, int(match[1])) if match else 0
            if progress != self.progress:
                changed = time.monotonic()
            self.progress = progress
            self.ready = progress == 100 and "status/circuit-established=1" in lines
            self.emit(
                "tor",
                {
                    "state": "ready" if self.ready else "starting",
                    "progress": progress,
                    "mode": self._mode,
                },
            )
            if bridge_mode == "auto" and not self.ready and time.monotonic() - changed > 45:
                index = modes.index(self._mode)
                if index < len(modes) - 1:
                    self._mode = modes[index + 1]
                    await self.control.command("SETCONF DisableNetwork=1")
                    await self._set_bridge_mode(self._mode)
                    await self.control.command("SETCONF DisableNetwork=0")
                    changed = time.monotonic()
            await asyncio.sleep(2)

    async def stop(self) -> None:
        """Stop only this profile's process and remove its temporary control credentials."""
        self.ready = False
        if self.monitor:
            self.monitor.cancel()
            await asyncio.gather(self.monitor, return_exceptions=True)
            self.monitor = None
        if self.control:
            self.control.close()
            self.control = None
        if self.process:
            try:
                await asyncio.wait_for(self.process.wait(), 3)
            except TimeoutError:
                with contextlib.suppress(ProcessLookupError):
                    self.process.terminate()
                try:
                    await asyncio.wait_for(self.process.wait(), 2)
                except TimeoutError:
                    self.process.kill()
                    await self.process.wait()
            self.process = None
        if self._output:
            self._output.cancel()
            await asyncio.gather(self._output, return_exceptions=True)
            self._output = None
        if self._session:
            if Path(self._session.name).resolve().parent != self.store.folder.resolve():
                raise ValueError("Некорректный каталог временного Tor")
            self._session.cleanup()
            self._session = None
