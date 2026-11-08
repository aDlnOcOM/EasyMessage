"""Bounded TCP framing and Tor SOCKS5 transport, independent of the UI."""

import asyncio
import contextlib
import struct

from easymessage.models import Endpoint, NetworkSettings

MAX_FRAME = 12 * 1024 * 1024
HANDSHAKE_LIMIT = 4096
Stream = tuple[asyncio.StreamReader, asyncio.StreamWriter]


async def read_frame(reader: asyncio.StreamReader, limit: int = MAX_FRAME) -> bytes:
    """Read one bounded binary frame without trusting the remote length prefix."""
    size = struct.unpack("!I", await reader.readexactly(4))[0]
    if not 1 <= size <= limit:
        raise ValueError("Недопустимый размер сетевого пакета")
    return await reader.readexactly(size)


async def write_frame(writer: asyncio.StreamWriter, data: bytes) -> None:
    """Write a bounded frame and honor TCP backpressure."""
    if not 1 <= len(data) <= MAX_FRAME:
        raise ValueError("Слишком большой сетевой пакет")
    writer.write(struct.pack("!I", len(data)) + data)
    await writer.drain()


async def close_stream(writer: asyncio.StreamWriter) -> None:
    """Close a connection even if the peer disappears during shutdown."""
    writer.close()
    with contextlib.suppress(OSError, TimeoutError):
        await asyncio.wait_for(writer.wait_closed(), 2)


async def open_direct(endpoint: Endpoint) -> Stream:
    """Connect directly; never resolve an onion name through the local DNS."""
    if endpoint.host.endswith(".onion"):
        raise ValueError("Onion-адрес доступен только через Tor")
    return await asyncio.wait_for(asyncio.open_connection(endpoint.host, endpoint.port), 5)


async def open_tor(endpoint: Endpoint, settings: NetworkSettings) -> Stream:
    """Connect to an onion service through a configured local SOCKS5 proxy."""
    if not endpoint.onion or not settings.tor_enabled:
        raise ValueError("Tor не настроен")
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(settings.socks_host, settings.socks_port), 5
    )
    try:
        async with asyncio.timeout(35):
            writer.write(b"\x05\x01\x00")
            await writer.drain()
            if await reader.readexactly(2) != b"\x05\x00":
                raise OSError("Tor SOCKS5 не принимает подключения без авторизации")
            host = endpoint.host.encode("ascii")
            writer.write(
                b"\x05\x01\x00\x03" + bytes([len(host)]) + host + struct.pack("!H", endpoint.port)
            )
            await writer.drain()
            version, status, reserved, atyp = await reader.readexactly(4)
            if version != 5 or status != 0 or reserved != 0:
                raise OSError("Tor не смог подключиться к собеседнику")
            if atyp == 1:
                await reader.readexactly(4)
            elif atyp == 4:
                await reader.readexactly(16)
            elif atyp == 3:
                length = (await reader.readexactly(1))[0]
                await reader.readexactly(length)
            else:
                raise OSError("Некорректный ответ SOCKS5")
            await reader.readexactly(2)
        return reader, writer
    except BaseException:
        await close_stream(writer)
        raise
