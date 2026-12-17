"""Real local TCP peers and SOCKS5 fallback exercise the complete E2EE delivery path."""

import asyncio
import os
import socket
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

import pytest
from nacl.signing import SigningKey

from easymessage.attachments import Selection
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


async def test_reviewed_batch_queues_and_delivers_only_unchanged_files(
    peers: tuple[Any, Any], tmp_path: Path
) -> None:
    (_, astore, alice), (bi, bstore, bob) = peers
    events = []
    alice.emit = lambda kind, value: events.append((kind, value))
    paths = [tmp_path / name for name in ("one.md", "changed.bin", "two.gif", "three.pdf")]
    for path in paths:
        path.write_bytes(os.urandom(1536))
    files = tuple(Selection.inspect(path) for path in paths)
    paths[1].write_bytes(b"replaced after confirmation")
    await alice.queue_files(bi.public_key, files)
    kind, result = events[-1]
    assert kind == "files_saved" and [f for f, _ in result["failed"]] == [files[1]]
    assert [m.filename for m in astore.pending(bi.public_key)] == ["one.md", "two.gif", "three.pdf"]
    await alice.start()
    await bob.start()
    await until(lambda: len(bstore.messages()) == 3 and not astore.pending(bi.public_key))
    for message in bstore.messages():
        data = (tmp_path / message.filename).read_bytes()
        assert bstore.read_blob(message.blob_id, message.content_hash) == data
        assert data not in (bstore.blobs / message.blob_id).read_bytes()


async def test_batched_files_leave_room_for_text(peers: tuple[Any, Any], tmp_path: Path) -> None:
    (_, astore, alice), (bi, bstore, bob) = peers
    items = []
    for index in range(10):
        file = tmp_path / f"{index}.txt"
        file.write_bytes(b"test")
        items.append(Selection.inspect(file))
    await alice.queue_files(bi.public_key, tuple(items))
    await alice.queue_text(bi.public_key, "after the batch")
    await alice.start()
    await bob.start()
    await until(lambda: len(bstore.messages()) >= 9 and len(astore.pending(bi.public_key)) == 2)
    assert any(m.text == "after the batch" for m in bstore.messages())
    link = alice.links[bi.public_key]
    # Advance the rolling attachment windows on both sides without sleeping for a minute.
    alice._outgoing_files[bi.public_key].sent.clear()
    bob._budgets[alice.identity.public_key].events.clear()
    await until(lambda: len(bstore.messages()) == 11 and not astore.pending(bi.public_key))
    assert alice.links[bi.public_key] is link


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


async def test_damaged_attachment_does_not_block_text(
    peers: tuple[Any, Any], tmp_path: Path
) -> None:
    (_, astore, alice), (bi, bstore, bob) = peers
    path = tmp_path / "file.txt"
    path.write_bytes(b"attachment")
    await alice.queue_file(bi.public_key, path)
    attachment = astore.messages()[0]
    (astore.blobs / attachment.blob_id).write_bytes(b"damaged ciphertext")
    await alice.queue_text(bi.public_key, "text after damaged file")
    await alice.start()
    await bob.start()
    await until(lambda: len(bstore.messages()) == 1 and not astore.pending(bi.public_key))
    assert bstore.messages()[0].text == "text after damaged file"
    stored = astore.message(attachment.id)
    assert stored and stored.status == "failed"
    assert bi.public_key in alice.links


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
        await alice.voice.invite(bi.public_key)
        await until(lambda: bob.voice.current is not None)
        await bob.voice.accept()
        await until(
            lambda: (
                alice.voice.current is not None
                and bob.voice.current is not None
                and alice.voice.current.state == bob.voice.current.state == "active"
            )
        )
        assert requested == [onion, onion]  # The voice stream also goes through SOCKS5.
        assert alice.voice.current.secret.hex().encode() not in captured
        await alice.voice.hangup()
        await until(lambda: bob.voice.current is None)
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
    with pytest.raises(ValueError, match="обновите"):
        await alice.voice.invite(bi.public_key)


async def test_consented_e2ee_voice_and_chat_run_independently(peers: tuple[Any, Any]) -> None:
    import numpy as np

    from easymessage.audio import RATE, SAMPLES, OpusCodec

    (_, astore, alice), (bi, bstore, bob) = peers
    aevents: list[tuple[str, Any]] = []
    bevents: list[tuple[str, Any]] = []
    alice.voice.emit = lambda kind, value: aevents.append((kind, value))
    bob.voice.emit = lambda kind, value: bevents.append((kind, value))
    await alice.start()
    await bob.start()
    await until(lambda: bi.public_key in alice.links)
    chat_link = alice.links[bi.public_key]
    await alice.voice.invite(bi.public_key)
    await until(lambda: bob.voice.current is not None)
    assert bob.voice.current.state == "incoming"
    assert bob.voice.current.writer is None
    alice.voice.queue_packet(b"must not send before consent")
    assert not any(kind == "voice_packet" for kind, _ in bevents)
    await bob.voice.accept()
    await until(
        lambda: (
            alice.voice.current is not None
            and bob.voice.current is not None
            and alice.voice.current.state == bob.voice.current.state == "active"
        )
    )
    codec = OpusCodec()
    pcm = (
        (0.15 * np.sin(2 * np.pi * 440 * np.arange(SAMPLES) / RATE) * 32767).astype("<i2").tobytes()
    )
    packet = codec.encode(pcm)[0]
    alice.voice.queue_packet(packet)
    bob.voice.queue_packet(packet)
    await until(
        lambda: (
            any(kind == "voice_packet" for kind, _ in aevents)
            and any(kind == "voice_packet" for kind, _ in bevents)
        )
    )
    received = next(value for kind, value in bevents if kind == "voice_packet")
    assert len(OpusCodec().decode(received)) == len(pcm)
    assert alice.links[bi.public_key] is chat_link
    await alice.queue_text(bi.public_key, "chat remains available during voice")
    await until(lambda: len(bstore.messages()) == 1 and not astore.pending(bi.public_key))
    await alice.voice.set_muted(True)
    await until(lambda: bob.voice.current.remote_muted)
    call_id = alice.voice.current.id
    await alice.voice.receive_signal("different-peer", {"type": "call_end", "id": call_id})
    assert alice.voice.current is not None
    await alice.voice.hangup()
    await until(lambda: bob.voice.current is None)
    assert alice.voice.current is None
    assert len(bstore.messages()) == 1  # Voice is never recorded into history.


async def test_reject_and_disconnect_release_voice(peers: tuple[Any, Any]) -> None:
    (_, _, alice), (bi, _, bob) = peers
    await alice.start()
    await bob.start()
    await until(lambda: bi.public_key in alice.links)
    await alice.voice.invite(bi.public_key)
    await until(lambda: bob.voice.current is not None)
    await bob.voice.hangup("declined")
    await until(lambda: alice.voice.current is None)
    await alice.voice.invite(bi.public_key)
    await until(lambda: bob.voice.current is not None)
    await bob.voice.accept()
    await until(lambda: alice.voice.current is not None and alice.voice.current.state == "active")
    await close_stream(alice.links[bi.public_key].writer)
    await until(lambda: alice.voice.current is None and bob.voice.current is None)


async def test_voice_reuses_reachable_direction_with_only_one_public_listener(
    peers: tuple[Any, Any],
) -> None:
    (ai, astore, alice), (bi, bstore, bob) = peers
    await alice.start()
    await bob.start()
    await until(lambda: bi.public_key in alice.links and ai.public_key in bob.links)
    await asyncio.sleep(0.1)
    if alice.links[bi.public_key].initiator:
        caller, caller_store, target, target_key = bob, bstore, alice, ai.public_key
    else:
        caller, caller_store, target, target_key = alice, astore, bob, bi.public_key
    contact = caller_store.contacts()[0]
    contact.direct = contact.tor = None  # This side cannot dial the other side at all.
    caller_store.save_contact(contact)
    await caller.voice.invite(target_key)
    await until(lambda: target.voice.current is not None)
    await target.voice.accept()
    await until(
        lambda: (
            caller.voice.current is not None
            and target.voice.current is not None
            and caller.voice.current.state == target.voice.current.state == "active"
        )
    )
    assert not caller.voice.current.media_dialer
    assert target.voice.current.media_dialer
    await caller.voice.hangup()
    await until(lambda: target.voice.current is None)
