"""Real local TCP peers and SOCKS5 fallback exercise the complete E2EE delivery path."""

import asyncio
import os
import socket
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

import pytest
from nacl.signing import SigningKey

from easymessage.crypto import Identity
from easymessage.engine import Messenger
from easymessage.models import (
    Appearance,
    Contact,
    Endpoint,
    LocalProfile,
    NetworkSettings,
    PublicProfile,
)
from easymessage.storage import Store
from easymessage.transport import close_stream, read_frame


def free_port() -> int:
    """Reserve a currently unused loopback port for a test listener."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


async def until(predicate: Callable[[], bool], timeout: float = 15) -> None:
    """Wait on actual state transitions instead of fixed timing assumptions."""
    async with asyncio.timeout(timeout):
        while not predicate():
            await asyncio.sleep(0.05)


def make_peer(folder: Path, port: int) -> tuple[Identity, Store, Messenger]:
    """Construct an isolated local identity, encrypted store and async service."""
    identity = Identity(SigningKey.generate(), os.urandom(32))
    store = Store(folder, identity.storage_key)
    store.save_settings(NetworkSettings(bind_host="127.0.0.1", port=port))
    return identity, store, Messenger(identity, store, lambda *_: None)


@pytest.fixture
async def peers(tmp_path: Path) -> AsyncIterator[tuple[Any, Any]]:
    alice = make_peer(tmp_path / "alice", free_port())
    bob = make_peer(tmp_path / "bob", free_port())
    alice[1].save_contact(
        Contact(bob[0].public_key, "Боб", Endpoint("127.0.0.1", bob[2].settings.port))
    )
    bob[1].save_contact(
        Contact(alice[0].public_key, "Алиса", Endpoint("127.0.0.1", alice[2].settings.port))
    )
    try:
        yield alice, bob
    finally:
        await alice[2].stop()
        await bob[2].stop()
        alice[1].close()
        bob[1].close()


async def test_text_files_images_and_reconnect(peers: tuple[Any, Any], tmp_path: Path) -> None:
    (ai, astore, alice), (bi, bstore, bob) = peers
    await alice.queue_text(bi.public_key, "message queued before connection")
    await alice.start()
    await bob.start()
    await until(lambda: len(bstore.messages()) == 1 and not astore.pending(bi.public_key))
    assert bstore.messages()[0].text == "message queued before connection"
    assert not bstore.messages()[0].outgoing
    await bob.queue_text(ai.public_key, "ответ")
    await until(lambda: len(astore.messages()) == 2 and not bstore.pending(ai.public_key))
    for name, data in [
        ("document.bin", os.urandom(128_000)),
        ("image.png", b"\x89PNG\r\n\x1a\n" + os.urandom(100)),
    ]:
        file = tmp_path / name
        file.write_bytes(data)
        await alice.queue_file(bi.public_key, file)
        await until(
            lambda file=file: (
                any(m.filename == file.name for m in bstore.messages())
                and not astore.pending(bi.public_key)
            )
        )
        received = next(m for m in bstore.messages() if m.filename == name)
        assert bstore.read_blob(received.blob_id) == data
        assert received.kind == ("image" if name.endswith(".png") else "file")
    # Closing the actual stream forces a fresh ephemeral handshake and reconnect.
    old_link = alice.links[bi.public_key]
    await close_stream(old_link.writer)
    await alice.queue_text(bi.public_key, "after disconnect")
    await until(
        lambda: (
            any(m.text == "after disconnect" for m in bstore.messages())
            and not astore.pending(bi.public_key)
        )
    )
    assert alice.links[bi.public_key].cipher is not old_link.cipher
    assert sum(m.text == "after disconnect" for m in bstore.messages()) == 1


async def test_queue_survives_process_restart_and_missing_ack(peers: tuple[Any, Any]) -> None:
    (ai, astore, alice), (bi, bstore, bob) = peers
    # Drop delivery acknowledgements while still durably committing the receiver history.
    acknowledge = astore.acknowledge
    astore.acknowledge = lambda *_: False
    await alice.start()
    await bob.start()
    await alice.queue_text(bi.public_key, "only once despite lost ack")
    await until(lambda: len(bstore.messages()) == 1)
    await alice.stop()
    assert astore.pending(bi.public_key)
    astore.acknowledge = acknowledge
    replacement = Messenger(ai, astore, lambda *_: None)
    try:
        await replacement.start()
        await until(lambda: not astore.pending(bi.public_key))
        assert len(bstore.messages()) == 1
    finally:
        await replacement.stop()


async def test_wrong_pinned_key_never_delivers(peers: tuple[Any, Any]) -> None:
    (_, astore, alice), (_, bstore, bob) = peers
    wrong = SigningKey.generate().verify_key.encode().hex()
    # An attacker at the advertised address cannot impersonate the pinned identity.
    astore.save_contact(Contact(wrong, "Impostor", Endpoint("127.0.0.1", bob.settings.port)))
    await alice.queue_text(wrong, "must never reach wrong identity")
    await bob.start()
    await alice.start()
    await asyncio.sleep(1)
    assert not any(m.text == "must never reach wrong identity" for m in bstore.messages())
    assert astore.pending(wrong)
    assert wrong not in alice.links


async def test_tor_fallback_through_socks_without_local_onion_dns(
    tmp_path: Path, avatar_data: str
) -> None:
    ai, astore, alice = make_peer(tmp_path / "a", free_port())
    astore.save_profile(
        LocalProfile(
            public=PublicProfile(
                name="Alice",
                about="hidden-profile-at-proxy",
                avatar=avatar_data,
            )
        )
    )
    bi, bstore, bob = make_peer(tmp_path / "b", free_port())
    captured = bytearray()
    requested: list[str] = []
    handlers: set[asyncio.Task[Any]] = set()

    async def proxy(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        remote: asyncio.StreamWriter | None = None
        try:
            assert await reader.readexactly(3) == b"\x05\x01\x00"
            writer.write(b"\x05\x00")
            await writer.drain()
            assert await reader.readexactly(4) == b"\x05\x01\x00\x03"
            length = (await reader.readexactly(1))[0]
            requested.append((await reader.readexactly(length)).decode())
            await reader.readexactly(2)
            remote_reader, remote = await asyncio.open_connection("127.0.0.1", bob.settings.port)
            writer.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            await writer.drain()

            async def copy(source: asyncio.StreamReader, target: asyncio.StreamWriter) -> None:
                while data := await source.read(65536):
                    captured.extend(data)
                    target.write(data)
                    await target.drain()
                target.close()

            await asyncio.gather(copy(reader, remote), copy(remote_reader, writer))
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            await close_stream(writer)
            if remote:
                await close_stream(remote)

    def accepted(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.create_task(proxy(reader, writer))
        handlers.add(task)
        task.add_done_callback(handlers.discard)

    server = await asyncio.start_server(accepted, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    alice.settings.socks_port = port
    astore.save_settings(alice.settings)
    onion = "a" * 56 + ".onion"
    astore.save_contact(
        Contact(bi.public_key, "Боб", Endpoint("127.0.0.1", free_port()), Endpoint(onion, 45820))
    )
    bstore.save_contact(Contact(ai.public_key, "Алиса"))
    try:
        await bob.start()
        await alice.start()
        await alice.queue_text(bi.public_key, "secret-not-visible-at-proxy")
        await until(lambda: len(bstore.messages()) == 1 and not astore.pending(bi.public_key))
        assert requested == [onion]
        assert alice.links[bi.public_key].route == "Tor"
        assert b"secret-not-visible-at-proxy" not in captured
        assert b"hidden-profile-at-proxy" not in captured
        assert avatar_data.encode() not in captured
        assert bstore.contacts()[0].profile is not None
        assert bstore.contacts()[0].profile.about == "hidden-profile-at-proxy"
    finally:
        await alice.stop()
        await bob.stop()
        server.close()
        await server.wait_closed()
        for task in list(handlers):
            task.cancel()
        await asyncio.gather(*handlers, return_exceptions=True)
        astore.close()
        bstore.close()


async def test_frame_length_limit() -> None:
    reader = asyncio.StreamReader()
    reader.feed_data(b"\xff\xff\xff\xff")
    with pytest.raises(ValueError, match="размер"):
        await read_frame(reader)


async def test_profile_updates_over_existing_e2ee_session(
    peers: tuple[Any, Any], avatar_data: str
) -> None:
    (ai, astore, alice), (bi, bstore, bob) = peers
    contact = bstore.contacts()[0]
    contact.verified = True
    bstore.save_contact(contact)
    profile = LocalProfile(
        public=PublicProfile(
            name="Alice",
            about="encrypted biography",
            avatar=avatar_data,
            color="#8dbef3",
            cover="grid",
        ),
        appearance=Appearance(theme="midnight", font_size=18),
    )
    astore.save_profile(profile)
    await alice.start()
    await bob.start()
    await until(lambda: bstore.contacts()[0].profile == profile.public)
    original = alice.links[bi.public_key]
    assert bstore.contacts()[0].verified
    assert bstore.contacts()[0].direct == contact.direct
    assert bstore.profile().appearance == Appearance()  # Device-local preferences never sync.
    profile.public.about = "updated in the same connection"
    profile.public.avatar = ""
    astore.save_profile(profile)
    await until(lambda: bstore.contacts()[0].profile == profile.public)
    assert alice.links[bi.public_key] is original
    profile.share_details = False
    astore.save_profile(profile)
    await until(lambda: bstore.contacts()[0].profile == PublicProfile(name="Alice"))
    assert bstore.contacts()[0].verified
    await alice.queue_text(bi.public_key, "messages still work after profile change")
    await until(lambda: len(bstore.messages()) == 1 and not astore.pending(bi.public_key))


async def test_legacy_peer_without_profile_capability(
    peers: tuple[Any, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    from easymessage import engine

    (_, astore, alice), (bi, bstore, bob) = peers
    sign = engine.sign_handshake

    def legacy_sign(identity: Identity, payload: dict[str, Any]) -> dict[str, Any]:
        return sign(
            identity, {key: value for key, value in payload.items() if key != "capabilities"}
        )

    monkeypatch.setattr(engine, "sign_handshake", legacy_sign)
    astore.save_profile(LocalProfile(public=PublicProfile(name="New profile name")))
    await alice.start()
    await bob.start()
    await alice.queue_text(bi.public_key, "legacy-compatible text")
    await until(lambda: len(bstore.messages()) == 1 and not astore.pending(bi.public_key))
    assert not alice.links[bi.public_key].supports_profile
    assert bstore.contacts()[0].profile is None
