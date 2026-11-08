"""Control-server authentication, private onion storage and automatic-route migration."""

import asyncio
import base64
import hmac
import os
from dataclasses import replace
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import pytest

from easymessage.models import NetworkSettings, canonical
from easymessage.storage import Store
from easymessage.tor import CLIENT_HASH, SERVER_HASH, ManagedTor, TorControl, _onion_target


async def test_safecookie_verifies_the_server_without_sending_the_cookie(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cookie, nonce, server_nonce = os.urandom(32), os.urandom(32), os.urandom(32)
    monkeypatch.setattr("easymessage.tor.secrets.token_bytes", lambda _: nonce)
    digest = hmac.digest(SERVER_HASH, cookie + nonce + server_nonce, "sha256").hex()
    reader, writer = asyncio.StreamReader(), Mock(spec=asyncio.StreamWriter)
    reader.feed_data(
        (
            f"250 AUTHCHALLENGE SERVERHASH={digest} SERVERNONCE={server_nonce.hex()}\r\n250 OK\r\n"
        ).encode()
    )
    control = TorControl(reader, writer)
    await control.authenticate(cookie)
    commands = b"".join(call.args[0] for call in writer.write.call_args_list)
    assert cookie.hex().encode() not in commands
    assert nonce.hex().encode() in commands
    assert (
        hmac.digest(CLIENT_HASH, cookie + nonce + server_nonce, "sha256").hex().encode() in commands
    )


async def test_wrong_safecookie_server_proof_is_rejected() -> None:
    reader, writer = asyncio.StreamReader(), Mock(spec=asyncio.StreamWriter)
    reader.feed_data(
        f"250 AUTHCHALLENGE SERVERHASH={'00' * 32} SERVERNONCE={'11' * 32}\r\n".encode()
    )
    with pytest.raises(ValueError, match="подлинность"):
        await TorControl(reader, writer).authenticate(os.urandom(32))
    assert writer.write.call_count == 1


async def test_control_protocol_rejects_injection_and_oversized_responses() -> None:
    reader, writer = asyncio.StreamReader(), Mock(spec=asyncio.StreamWriter)
    control = TorControl(reader, writer)
    with pytest.raises(ValueError):
        await control.command("GETINFO version\r\nSIGNAL HALT")
    writer.write.assert_not_called()
    reader.feed_data(b"250-" + b"a" * 65530 + b"\r\n250 OK\r\n")
    with pytest.raises(OSError):
        await control.command("GETINFO version")


def test_managed_tor_migration_preserves_explicit_manual_configuration(tmp_path: Path) -> None:
    store = Store(tmp_path, os.urandom(32))
    try:
        store.configure_automatic_tor()
        assert store.settings().managed_tor
        store.save_settings(replace(store.settings(), managed_tor=False))
        store.configure_automatic_tor()
        assert not store.settings().managed_tor
    finally:
        store.close()


def test_onion_service_key_is_encrypted_and_invalid_control_values_are_rejected(
    tmp_path: Path,
) -> None:
    key = os.urandom(32)
    secret = "ED25519-V3:" + base64.b64encode(os.urandom(64)).decode()
    store = Store(tmp_path, key)
    store.save_tor_service_key(secret)
    assert store.tor_service_key() == secret
    with pytest.raises(ValueError):
        store.save_tor_service_key(secret + "\r\nSIGNAL HALT")
    store.close()
    assert secret.encode() not in (tmp_path / "history.sqlite3").read_bytes()
    store = Store(tmp_path, key)
    assert store.tor_service_key() == secret
    store.close()


async def test_bridge_executable_uses_a_fixed_relative_path(tmp_path: Path) -> None:
    store = Store(tmp_path / "profile", os.urandom(32))
    tor = ManagedTor(store, lambda *_: None)
    tor._bundle = tmp_path / "bundle with spaces"
    folder = tor._bundle / "tor/pluggable_transports"
    folder.mkdir(parents=True)
    (folder / "lyrebird.exe").write_bytes(b"test fixture")
    (folder / "pt_config.json").write_bytes(
        canonical({"bridges": {"snowflake": ["snowflake 192.0.2.1:80"]}})
    )
    tor.control = Mock(spec=TorControl)
    tor.control.command = AsyncMock()
    try:
        await tor._set_bridge_mode("snowflake")
        command = tor.control.command.call_args.args[0]
        assert "exec pluggable_transports/lyrebird.exe" in command
        assert "bundle with spaces" not in command
    finally:
        store.close()


def test_managed_mode_and_bridge_choices_are_validated() -> None:
    for mode in ("auto", "direct", "obfs4", "snowflake"):
        NetworkSettings(managed_tor=True, tor_bridge_mode=mode).validate()
    with pytest.raises(ValueError):
        NetworkSettings(tor_bridge_mode="direct\nSocksPort 0").validate()


def test_onion_forwarding_uses_the_bound_interface_and_formats_ipv6() -> None:
    assert _onion_target("0.0.0.0", 45820) == "127.0.0.1:45820"
    assert _onion_target("::", 45820) == "[::1]:45820"
    assert _onion_target("::1", 45820) == "[::1]:45820"
    assert _onion_target("192.168.1.20", 45820) == "192.168.1.20:45820"
    with pytest.raises(ValueError):
        _onion_target("localhost\r\nSIGNAL HALT", 45820)


async def test_managed_tor_receives_the_actual_ipv6_listener_address(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from nacl.signing import SigningKey

    from easymessage.crypto import Identity
    from easymessage.engine import Messenger
    from easymessage.tor import TorEndpoint

    listener = await asyncio.start_server(lambda r, w: w.close(), "::1", 0)
    port = listener.sockets[0].getsockname()[1]
    listener.close()
    await listener.wait_closed()
    identity = Identity(SigningKey.generate(), os.urandom(32))
    store = Store(tmp_path, identity.storage_key)
    store.save_settings(
        NetworkSettings(bind_host="::1", port=port, managed_tor=True, tor_only=True)
    )
    started = asyncio.Event()
    targets: list[str] = []

    async def start(
        tor: ManagedTor, local_port: int, onion_port: int, mode: str, *, local_host: str
    ) -> TorEndpoint:
        targets.append(_onion_target(local_host, local_port))
        tor.monitor = asyncio.create_task(asyncio.sleep(60))
        started.set()
        return TorEndpoint(9051, "a" * 56 + ".onion")

    monkeypatch.setattr(ManagedTor, "start", start)
    service = Messenger(identity, store, lambda *_: None)
    try:
        await service.start()
        await asyncio.wait_for(started.wait(), 3)
        assert targets == [f"[::1]:{port}"]
    finally:
        await service.stop()
        store.close()


async def test_no_onion_service_is_started_when_the_local_port_is_already_owned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from nacl.signing import SigningKey

    from easymessage.crypto import Identity
    from easymessage.engine import Messenger

    listener = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
    port = listener.sockets[0].getsockname()[1]
    identity = Identity(SigningKey.generate(), os.urandom(32))
    store = Store(tmp_path, identity.storage_key)
    store.save_settings(NetworkSettings(bind_host="127.0.0.1", port=port, managed_tor=True))
    start = AsyncMock(
        side_effect=AssertionError("Do not expose another process as an onion service")
    )
    monkeypatch.setattr(ManagedTor, "start", start)
    service = Messenger(identity, store, lambda *_: None)
    try:
        await service.start()
        await asyncio.sleep(0)
        start.assert_not_called()
        assert service._server is None
    finally:
        await service.stop()
        listener.close()
        await listener.wait_closed()
        store.close()
