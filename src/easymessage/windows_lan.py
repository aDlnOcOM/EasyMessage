"""Read-only Windows route checks and per-socket IPv4 interface selection."""

import asyncio
import ctypes as ct
import os
import socket
import struct
import uuid
from ipaddress import IPv4Address
from pathlib import PureWindowsPath
from typing import Protocol

from PySide6.QtNetwork import QNetworkInterface

from easymessage.lan import same_lan

# Winsock ws2ipdef.h. The DWORD is in network byte order, unlike most socket options.
IP_UNICAST_IF = getattr(socket, "IP_UNICAST_IF", 31)
NO_INTERFACE = "Выберите физический Wi-Fi или Ethernet. Виртуальные адаптеры не подходят."
NO_ROUTE = "Нет прямого пути. Разрешите доступ к локальной сети в настройках VPN."


class _InterfaceRow(ct.Structure):
    """MIB_IF_ROW2 from netioapi.h, with the unused counters grouped together."""

    _fields_ = [
        ("luid", ct.c_uint64),
        ("index", ct.c_uint32),
        ("guid", ct.c_ubyte * 16),
        ("alias", ct.c_uint16 * 257),
        ("description", ct.c_uint16 * 257),
        ("address_length", ct.c_uint32),
        ("addresses", ct.c_ubyte * 64),
        ("mtu", ct.c_uint32),
        ("kind", ct.c_uint32),
        ("tunnel", ct.c_uint32),
        ("media", ct.c_uint32),
        ("physical", ct.c_uint32),
        ("access", ct.c_uint32),
        ("direction", ct.c_uint32),
        ("flags", ct.c_ubyte),
        ("status", ct.c_uint32),
        ("admin", ct.c_uint32),
        ("connection", ct.c_uint32),
        ("network", ct.c_ubyte * 16),
        ("connection_type", ct.c_uint32),
        ("counters", ct.c_uint64 * 20),
    ]


class _Address(ct.Structure):
    """SOCKADDR_INET with space for IPv6. Only the IPv4 variant is used here."""

    _fields_ = [
        ("family", ct.c_ushort),
        ("port", ct.c_ushort),
        ("ipv4", ct.c_uint32),
        ("rest", ct.c_uint32 * 5),
    ]

    @classmethod
    def from_ip(cls, host: str) -> "_Address":
        """Populate sin_addr in network byte order."""
        return cls(family=socket.AF_INET, ipv4=socket.htonl(int(IPv4Address(host))))


class _Route(ct.Structure):
    """MIB_IPFORWARD_ROW2. DestinationPrefix consists of a union and a prefix length."""

    _fields_ = [
        ("luid", ct.c_uint64),
        ("index", ct.c_uint32),
        ("network", _Address),
        ("prefix", ct.c_ubyte),
        ("gateway", _Address),
        ("site_prefix", ct.c_ubyte),
        ("lifetime", ct.c_uint32),
        ("preferred", ct.c_uint32),
        ("metric", ct.c_uint32),
        ("protocol", ct.c_uint32),
        ("flags", ct.c_ubyte * 4),
        ("age", ct.c_uint32),
        ("origin", ct.c_uint32),
    ]


def _hardware_id(index: int) -> str:
    if os.name != "nt" or not 0 < index < 2**24:
        raise OSError(NO_INTERFACE)
    row = _InterfaceRow(index=index)
    api = ct.windll.iphlpapi.GetIfEntry2
    api.argtypes = [ct.POINTER(_InterfaceRow)]
    api.restype = ct.c_uint32
    if (
        api(ct.byref(row))
        or not (row.flags & 1)
        or row.flags & 2
        or row.status != 1
        or row.kind not in (6, 71)
        or row.tunnel != 0
    ):
        raise OSError(NO_INTERFACE)
    return uuid.UUID(bytes_le=bytes(row.guid)).hex


def adapter(address: str, prefix: int, expected: str = "") -> tuple[int, str]:
    """Resolve the current index of a physical adapter and verify its persisted GUID."""
    matches = []
    for iface in QNetworkInterface.allInterfaces():
        if any(
            e.ip().toString() == address and e.prefixLength() == prefix
            for e in iface.addressEntries()
        ):
            try:
                guid = _hardware_id(iface.index())
            except OSError:
                continue
            if not expected or guid == expected:
                matches.append((iface.index(), guid))
    if len(matches) != 1:
        raise OSError(NO_INTERFACE)
    return matches[0]


def _route_index(address: str, prefix: int, guid: str, host: str, *, smb: bool = False) -> int:
    if not guid or not same_lan(address, prefix, host):
        raise OSError(NO_ROUTE)
    index, _ = adapter(address, prefix, guid)
    source, destination = _Address.from_ip(address), _Address.from_ip(host)
    api = ct.windll.iphlpapi
    if smb:
        selected = ct.c_uint32()
        best = api.GetBestInterface
        best.argtypes = [ct.c_uint32, ct.POINTER(ct.c_uint32)]
        best.restype = ct.c_uint32
        if best(destination.ipv4, ct.byref(selected)) or selected.value != index:
            raise OSError(NO_ROUTE)
    route, chosen = _Route(), _Address()
    query = api.GetBestRoute2
    query.argtypes = [
        ct.c_void_p,
        ct.c_uint32,
        ct.POINTER(_Address),
        ct.POINTER(_Address),
        ct.c_uint32,
        ct.POINTER(_Route),
        ct.POINTER(_Address),
    ]
    query.restype = ct.c_uint32
    if (
        query(
            None,
            index,
            ct.byref(source),
            ct.byref(destination),
            0,
            ct.byref(route),
            ct.byref(chosen),
        )
        or route.index != index
        or route.gateway.ipv4 != 0
        or chosen.ipv4 != source.ipv4
        or route.network.family != socket.AF_INET
        or route.prefix < prefix
    ):
        raise OSError(NO_ROUTE)
    return index


def check_share(folder: str, address: str, prefix: int, guid: str) -> None:
    """SMB belongs to Windows. Refuse an off-interface route before opening the share."""
    drive = PureWindowsPath(folder).drive
    if guid and drive.startswith("\\\\"):
        try:
            _route_index(address, prefix, guid, drive[2:].split("\\")[0], smb=True)
        except OSError as exc:
            raise ValueError("Папка недоступна напрямую. Разрешите локальную сеть в VPN.") from exc


class _SocketOptions(Protocol):
    def setsockopt(self, level: int, option: int, value: bytes, /) -> None: ...
    def getsockopt(self, level: int, option: int, /) -> int: ...


def pin(sock: _SocketOptions, address: str, prefix: int, guid: str, host: str) -> None:
    """Pin one outgoing or accepted IPv4 socket without changing Windows routes."""
    index = _route_index(address, prefix, guid, host)
    option = struct.pack("!I", index)
    sock.setsockopt(socket.IPPROTO_IP, IP_UNICAST_IF, option)
    # Getsockopt returns the interface index in host order on Windows.
    if sock.getsockopt(socket.IPPROTO_IP, IP_UNICAST_IF) != index:
        raise OSError(NO_ROUTE)


async def connect(
    address: str, prefix: int, guid: str, host: str, port: int
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Connect using the selected physical interface, with no fallback to a tunnel."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setblocking(False)
        pin(sock, address, prefix, guid, host)
        sock.bind((address, 0))
        async with asyncio.timeout(5):
            await asyncio.get_running_loop().sock_connect(sock, (host, port))
            if sock.getsockname()[0] != address:
                raise OSError(NO_ROUTE)
            return await asyncio.open_connection(sock=sock)
    except BaseException:
        sock.close()
        raise
