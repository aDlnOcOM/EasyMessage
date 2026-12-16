"""Offline exchange, malicious storage and resource controls."""

import asyncio
import os
import time
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from threading import Event

import pytest
from nacl.exceptions import CryptoError
from nacl.signing import SigningKey

from easymessage.crypto import Identity
from easymessage.engine import Messenger
from easymessage.envelope import LIFETIME, Envelope
from easymessage.mailbox import Mailbox
from easymessage.mailbox_files import ROOT, Folder, probe, validate_windows_path
from easymessage.models import Message, NetworkSettings
from easymessage.storage import Store

IP = "192.168.1.4"


@pytest.fixture
def clients(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[tuple[Mailbox, Mailbox]]:
    """Give both peers the same folder, without a common database or any live link."""
    monkeypatch.setattr("easymessage.mailbox.available", lambda *args: True)
    folder = tmp_path / "share"
    folder.mkdir()
    cfg = NetworkSettings(
        lan_address=IP, lan_prefix=24, lan_folder=str(folder), lan_box_id=probe(str(folder), IP, 24)
    )
    users = []
    for name in ("A", "B"):
        identity = Identity(SigningKey.generate(), os.urandom(32))
        store = Store(tmp_path / name, identity.storage_key)
        store.save_settings(cfg)
        users.append(Mailbox(identity, store, cfg.active(), lambda *_: None, {}, lambda _: False))
    alice, bob = users
    for client, other in ((alice, bob), (bob, alice)):
        card = cfg.invitation(other.identity.public_key)
        client.store.save_contact(replace(card, verified=True))
    try:
        yield alice, bob
    finally:
        for client in users:
            client.store.close()


def packets(client: Mailbox) -> list[Path]:
    """List published packets, excluding the nonsecret folder ID."""
    return list((Path(client.settings.lan_folder) / ROOT).glob("*.em1"))


async def send(alice: Mailbox, bob: Mailbox, text: str = "секрет проекта") -> Message:
    """Stage one message through the real queue without starting TCP."""
    engine = Messenger(alice.identity, alice.store, alice.emit)
    await engine.queue_text(bob.identity.public_key, text)
    await alice.sync()
    return alice.store.messages()[-1]


async def test_offline_exchange_and_receipt(
    clients: tuple[Mailbox, Mailbox], tmp_path: Path
) -> None:
    alice, bob = clients
    peer = bob.identity.public_key
    first = await send(alice, bob)
    assert first.status == "stored" and alice.store.pending(peer)
    file = tmp_path / "private-file.png"
    file.write_bytes(b"secret image bytes" * 300)
    engine = Messenger(alice.identity, alice.store, alice.emit)
    await engine.queue_file(peer, file)
    await alice.sync()
    assert len(packets(alice)) == 2
    for path in packets(alice):
        for token in (first.text, first.id, peer, file.name, "secret image bytes"):
            assert token.encode() not in path.read_bytes()
            assert token not in path.name
    await bob.sync()
    assert len(bob.store.messages()) == 2
    image = next(m for m in bob.store.messages() if m.kind == "image")
    assert bob.store.read_blob(image.blob_id, image.content_hash) == file.read_bytes()
    assert len(alice.store.pending(peer)) == 2
    await alice.sync()
    assert not packets(bob)
    assert all(m.status == "delivered" for m in alice.store.messages())
    assert not alice.store.pending(peer)


async def test_tamper_replay_and_false_ack(clients: tuple[Mailbox, Mailbox]) -> None:
    a, b = clients
    message = await send(a, b)
    (path,) = packets(a)
    original = path.read_bytes()
    path.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
    assert "повреждённый" in await b.sync()
    assert not b.store.messages()
    path.write_bytes(original)
    await b.sync()
    (ack,) = packets(a)
    ack.write_bytes(original)
    await a.sync()
    assert a.store.message(message.id).status != "delivered"
    path.write_bytes(original)
    await b.sync()
    assert len(b.store.messages()) == 1
    await a.sync()
    assert a.store.message(message.id).status == "delivered"


async def test_only_verified_and_explicit_lan_contacts(clients: tuple[Mailbox, Mailbox]) -> None:
    a, b = clients
    ca, cb = a.store.contacts()[0], b.store.contacts()[0]
    a.store.save_contact(replace(ca, verified=False))
    assert (await send(a, b)).status == "queued"
    assert not packets(a)
    a.store.save_contact(replace(ca, lan=None))
    await a.sync()
    assert not packets(a)
    a.store.save_contact(ca)
    await a.sync()
    b.store.save_contact(replace(cb, verified=False))
    await b.sync()
    assert not b.store.messages()
    b.store.save_contact(cb)
    await b.sync()
    assert b.store.messages()


async def test_limits_no_ack_until_commit(clients: tuple[Mailbox, Mailbox]) -> None:
    a, b = clients
    b.store.save_settings(replace(b.settings, inbox_peer_messages=1))
    await send(a, b, "one")
    await b.sync()
    await a.sync()
    second = await send(a, b, "two")
    (path,) = packets(a)
    raw = path.read_bytes()
    await b.sync()
    assert len(b.store.messages()) == 1 and path.read_bytes() == raw
    await a.sync()
    assert a.store.pending(b.identity.public_key)[0].id == second.id
    b.store.save_settings(b.settings)
    await b.sync()
    await a.sync()
    assert not a.store.pending(b.identity.public_key)


async def test_expired_and_deleted_copies(clients: tuple[Mailbox, Mailbox]) -> None:
    a, b = clients
    message = await send(a, b)
    (path,) = packets(a)
    path.unlink()
    await a.sync()
    assert path.exists()
    expired = replace(message, created=time.time() - LIFETIME - 5)
    a.store.save_message(expired)
    await a.sync()
    assert not packets(a)
    assert a.store.message(message.id).status == "queued"


async def test_mailbox_substitution_and_network_loss(
    clients: tuple[Mailbox, Mailbox], monkeypatch: pytest.MonkeyPatch
) -> None:
    a, b = clients
    await send(a, b)
    folder = Path(a.settings.lan_folder) / ROOT
    (folder / "box.id").write_bytes(os.urandom(16))
    with pytest.raises(ValueError, match="изменилась"):
        await b.sync()
    monkeypatch.setattr("easymessage.mailbox.available", lambda *_: False)
    with pytest.raises(ValueError, match="недоступна"):
        await a.sync()
    assert not b.store.messages()
    assert a.store.pending(b.identity.public_key)


async def test_no_old_history_or_online_copies(clients: tuple[Mailbox, Mailbox]) -> None:
    a, b = clients
    a.store.save_message(Message(b.identity.public_key, text="old"))
    await a.sync()
    assert not packets(a)
    a.online = lambda _: True
    await send(a, b)
    assert not packets(a)


async def test_restart_and_rotated_contact(clients: tuple[Mailbox, Mailbox]) -> None:
    a, b = clients
    message = await send(a, b)
    key, folder = a.identity.storage_key, a.store.folder
    a.store.close()
    a.store = Store(folder, key)
    assert a.store.pending(b.identity.public_key)[0].status == "stored"
    await b.sync()
    await a.sync()
    assert a.store.message(message.id).status == "delivered"
    await send(a, b, "old route")
    old = a.identity.public_key
    new = SigningKey.generate().verify_key.encode().hex()
    b.store.replace_contact_key(old, b.settings.invitation(new), verified_new_key=True)
    await b.sync()
    assert len(b.store.messages()) == 1
    assert a.store.pending(b.identity.public_key)


async def test_aborted_publish_leaves_only_ciphertext(
    clients: tuple[Mailbox, Mailbox], monkeypatch: pytest.MonkeyPatch
) -> None:
    a, b = clients

    def fail(*args: object) -> None:
        raise OSError("unavailable")

    monkeypatch.setattr("easymessage.mailbox_files.os.replace", fail)
    with pytest.raises(OSError):
        await send(a, b)
    assert a.store.pending(b.identity.public_key)[0].status == "queued"
    assert [p.name for p in (Path(a.settings.lan_folder) / ROOT).iterdir()] == ["box.id"]


def test_packet_bound_to_receiver_key_filename_and_folder(clients: tuple[Mailbox, Mailbox]) -> None:
    a, b = clients
    aid, bid = a.identity.public_key, b.identity.public_key
    box_id = a.settings.lan_box_id
    message = Message(bid, text="s")
    sender = Envelope(a.identity, bid, box_id, outgoing=True)
    receiver = Envelope(b.identity, aid, box_id, outgoing=False)
    name, raw = sender.pack({"type": "message", "id": message.id}, time.time() - LIFETIME - 10)
    assert receiver.unpack(name, raw)[1]
    with pytest.raises(ValueError):
        receiver.unpack(sender.name("ack", message.id), raw)
    for identity, box in [
        (b.identity, "00" * 16),
        (Identity(SigningKey.generate(), os.urandom(32)), box_id),
    ]:
        with pytest.raises(CryptoError):
            Envelope(identity, aid, box, outgoing=False).unpack(name, raw)


@pytest.mark.parametrize(
    "path",
    [
        r"\\hostname\Share",
        r"\\192.168.2.1\chat",
        r"\\?\C:\data",
        r"\\.\pipe\x",
        r"\\192.168.1.1@SSL\share",
        r"C:\data\..\other",
        r"C:\data:x",
        r"\\192.168.1.1\IPC$",
        r"\\1.1.1.1\share",
        r"relative",
    ],
)
def test_paths_block_remote_or_ambiguous_access(path: str) -> None:
    with pytest.raises(ValueError):
        validate_windows_path(path, IP, 24)
    validate_windows_path(r"\\192.168.1.1\Chat", IP, 24)
    validate_windows_path(r"C:\Chat", IP, 24)


async def test_delayed_write_cancelled_on_exit(
    clients: tuple[Mailbox, Mailbox], monkeypatch: pytest.MonkeyPatch
) -> None:
    a, b = clients
    entered, release, left = Event(), Event(), Event()
    original = Folder.write

    def delay(folder: Folder, name: str, packet: bytes) -> None:
        entered.set()
        try:
            release.wait(6)
            original(folder, name, packet)
        finally:
            left.set()

    monkeypatch.setattr(Folder, "write", delay)
    engine = Messenger(a.identity, a.store, a.emit)
    await engine.queue_text(b.identity.public_key, "cancel")
    task = asyncio.create_task(a.run())
    try:
        assert await asyncio.to_thread(entered.wait, 4)
        a.stop()
        task.cancel()
        await asyncio.wait_for(asyncio.gather(task, return_exceptions=True), 1)
    finally:
        release.set()
        await asyncio.to_thread(left.wait, 3)
    assert not packets(a)
    assert a.store.pending(b.identity.public_key)[0].status == "queued"


async def test_full_folder_recovers(
    clients: tuple[Mailbox, Mailbox], monkeypatch: pytest.MonkeyPatch
) -> None:
    a, b = clients
    with monkeypatch.context() as patch:
        patch.setattr("easymessage.mailbox.MAX_BYTES", 1)
        msg = await send(a, b)
        assert msg.status == "queued" and not packets(a)
    await a.sync()
    assert a.store.message(msg.id).status == "stored"
    await b.sync()
    await a.sync()
    assert not a.store.pending(b.identity.public_key)


def test_probe_is_repeatable_and_names_are_bounded(tmp_path: Path) -> None:
    box = probe(str(tmp_path), IP, 24)
    assert probe(str(tmp_path), IP, 24) == box
    folder = Folder(str(tmp_path), IP, 24, box)
    assert [p.name for p in folder.root.iterdir()] == ["box.id"]
    with pytest.raises(ValueError):
        folder.write("../outside", b"bad")
    assert not folder.scan()
