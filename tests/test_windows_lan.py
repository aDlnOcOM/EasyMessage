"""No machine-wide VPN or proxy settings are changed by these tests."""

import os
import socket
import struct
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import pytest
from nacl.signing import SigningKey

from easymessage import windows_lan
from easymessage.crypto import Identity
from easymessage.engine import Messenger
from easymessage.mailbox_files import probe
from easymessage.models import Endpoint, NetworkSettings
from easymessage.storage import Store

IP = "192.168.5.4"
GUID = "ab" * 16


def test_socket_uses_network_byte_order_and_checks_readback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(windows_lan, "_route_index", lambda *_: 17)
    sock = Mock()
    sock.getsockopt.return_value = 17
    windows_lan.pin(sock, IP, 24, GUID, "192.168.5.8")
    sock.setsockopt.assert_called_once_with(socket.IPPROTO_IP, 31, struct.pack("!I", 17))
    sock.getsockopt.return_value = 0
    with pytest.raises(OSError):
        windows_lan.pin(sock, IP, 24, GUID, "192.168.5.8")


def test_share_never_opens_if_windows_prefers_tunnel(monkeypatch: pytest.MonkeyPatch) -> None:
    root = Mock()
    monkeypatch.setattr("easymessage.mailbox_files._root", root)
    blocked = Mock(side_effect=OSError)
    monkeypatch.setattr(windows_lan, "_route_index", blocked)
    with pytest.raises(ValueError, match="VPN"):
        probe(r"\\192.168.5.1\Chat", IP, 24, GUID)
    blocked.assert_called_once_with(IP, 24, GUID, "192.168.5.1", smb=True)
    root.assert_not_called()


async def test_no_proxy_or_default_route_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    identity = Identity(SigningKey.generate(), os.urandom(32))
    store = Store(tmp_path, identity.storage_key)
    cfg = NetworkSettings(lan_address=IP, lan_prefix=24, lan_adapter=GUID, managed_tor=True)
    store.save_settings(cfg)
    service = Messenger(identity, store, lambda *_: None)
    connect = AsyncMock(side_effect=OSError("blocked"))
    default, tor = AsyncMock(), AsyncMock()
    monkeypatch.setattr(windows_lan, "connect", connect)
    monkeypatch.setattr("easymessage.engine.open_direct", default)
    monkeypatch.setattr("easymessage.engine.open_tor", tor)
    monkeypatch.setattr("easymessage.engine.available", lambda *_: True)
    monkeypatch.setenv("ALL_PROXY", "socks5://127.0.0.1:9050")
    try:
        with pytest.raises(OSError):
            await service._direct_stream(Endpoint("192.168.5.7", 45820))
        with pytest.raises(OSError):
            await service._direct_stream(Endpoint("8.8.8.8", 45820))
        connect.assert_awaited_once_with(IP, 24, GUID, "192.168.5.7", 45820)
        default.assert_not_called()
        tor.assert_not_called()
        assert not service.settings.tor_enabled
        assert store.settings().lan_adapter == GUID
    finally:
        await service.stop()
        store.close()


def test_adapter_renumbering_and_substitution(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = Mock()
    entry = Mock()
    fake.addressEntries.return_value = [entry]
    entry.ip.return_value.toString.return_value = IP
    entry.prefixLength.return_value = 24
    fake.index.return_value = 14
    qt = Mock()
    qt.allInterfaces.return_value = [fake]
    monkeypatch.setattr(windows_lan, "QNetworkInterface", qt)
    monkeypatch.setattr(windows_lan, "_hardware_id", lambda _: GUID)
    assert windows_lan.adapter(IP, 24, GUID) == (14, GUID)
    fake.index.return_value = 19
    assert windows_lan.adapter(IP, 24, GUID) == (19, GUID)
    with pytest.raises(OSError):
        windows_lan.adapter(IP, 24, "cd" * 16)
    with pytest.raises(OSError):
        windows_lan.adapter(IP, 16, GUID)


def test_invalid_configuration_has_no_global_effect() -> None:
    with pytest.raises(ValueError):
        NetworkSettings(lan_adapter=GUID).validate()
    with pytest.raises(ValueError):
        NetworkSettings(lan_address=IP, lan_prefix=24, lan_adapter=GUID, tor_only=True).validate()
    with pytest.raises(OSError):
        windows_lan._route_index(IP, 24, GUID, "192.168.6.4")
