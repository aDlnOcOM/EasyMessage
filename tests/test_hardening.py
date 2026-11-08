"""Regressions for attachment substitution, malformed packets and failed persistence."""

import hashlib
import os
import sqlite3
import uuid
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest
from nacl.secret import SecretBox

from easymessage.crypto import Identity, SessionCipher
from easymessage.engine import Messenger
from easymessage.models import Message, canonical, decode_object, safe_filename
from easymessage.storage import BLOB_DOMAIN, Store
from easymessage.voice import Call, VoiceService


@pytest.mark.parametrize(
    "raw",
    [
        b"[]",
        b'{"a":1,"a":2}',
        b'{"a":{"b":1,"b":2}}',
        b'{"a":NaN}',
        b'{"a":Infinity}',
        b'{"a":1e999}',
        b"\xff",
        b"{" * 2000,
    ],
)
def test_ambiguous_or_malformed_json_is_rejected(raw: bytes) -> None:
    with pytest.raises(ValueError):
        decode_object(raw)


@pytest.mark.parametrize("sequence", [False, 0.0, "0", None, -1])
def test_encrypted_sequence_requires_an_integer(sequence: Any) -> None:
    key = os.urandom(32)
    receiver = SessionCipher(os.urandom(32), key)
    encrypted = bytes(SecretBox(key).encrypt(canonical({"sequence": sequence, "data": {}})))
    with pytest.raises(ValueError, match="последовательность"):
        receiver.decrypt(encrypted)
    valid = bytes(SecretBox(key).encrypt(canonical({"sequence": 0, "data": {"ok": True}})))
    assert receiver.decrypt(valid) == {"ok": True}


@pytest.mark.parametrize(
    "raw",
    [
        b"{}",
        b"[]",
        b"not-json",
        b"x" * 4097,
        b'{"version":1,"salt":null,"data":42}',
        b'{"version":true}',
    ],
)
def test_damaged_vault_is_reported_without_overwriting(tmp_path: Path, raw: bytes) -> None:
    path = tmp_path / "identity.json"
    path.write_bytes(raw)
    with pytest.raises(ValueError, match="повреждённый профиль"):
        Identity.unlock(tmp_path, "password123")
    assert path.read_bytes() == raw


def test_incomplete_vault_is_never_published(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail_sync(handle: int) -> None:
        raise OSError("disk failure")

    monkeypatch.setattr("easymessage.crypto.os.fsync", fail_sync)
    with pytest.raises(OSError, match="disk failure"):
        Identity.create(tmp_path, "password123")
    assert not (tmp_path / "identity.json").exists()
    assert not list(tmp_path.glob(".identity-*"))


def test_ciphertext_blob_substitution_is_rejected(tmp_path: Path) -> None:
    store = Store(tmp_path, os.urandom(32))
    try:
        first, second = store.save_blob(b"first private file"), store.save_blob(b"another file")
        message = Message("peer", kind="file", blob_id=first, size=18)
        store.save_message(message)
        assert message.content_hash == hashlib.sha256(b"first private file").hexdigest()
        (store.blobs / first).write_bytes((store.blobs / second).read_bytes())
        with pytest.raises(ValueError, match="подмен"):
            store.read_blob(first)
        with pytest.raises(ValueError, match="подмен"):
            store.read_blob(first, message.content_hash)
    finally:
        store.close()


def test_legacy_attachment_upgrade_preserves_bytes_and_rejects_later_swap(tmp_path: Path) -> None:
    key = os.urandom(32)
    store = Store(tmp_path, key)
    try:
        # A legacy file may itself start with the modern format's prefix.
        data = BLOB_DOMAIN + b"a user file with an arbitrary header"
        blob_id = str(uuid.uuid4())
        (store.blobs / blob_id).write_bytes(SecretBox(key).encrypt(data))
        message = Message(
            "peer", blob_id=blob_id, kind="file", filename="legacy.bin", size=len(data)
        )
        record = asdict(message)
        record.pop("content_hash")
        store._put("message", message.id, record, message.peer_id)
        assert store.upgrade_attachments()
        loaded = store.messages()[0]
        assert store.read_blob(blob_id, loaded.content_hash) == data
        assert store.upgrade_attachments()
        assert store.read_blob(blob_id) == data
        # Deleting a format header cannot turn a new record into a trusted legacy blob.
        (store.blobs / blob_id).write_bytes(SecretBox(key).encrypt(b"swapped"))
        assert store.upgrade_attachments()
        with pytest.raises(ValueError, match="подмен"):
            store.read_blob(blob_id, loaded.content_hash)
    finally:
        store.close()


def test_interrupted_upgrade_can_read_only_the_bound_legacy_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = os.urandom(32)
    store = Store(tmp_path, key)
    try:
        data, blob_id = b"legacy data", str(uuid.uuid4())
        (store.blobs / blob_id).write_bytes(SecretBox(key).encrypt(data))
        digest = hashlib.sha256(data).hexdigest()
        message = Message("peer", blob_id=blob_id, kind="file")
        record = asdict(message)
        record.pop("content_hash")
        store._put("message", message.id, record, "peer")

        def fail_sync(handle: int) -> None:
            raise OSError("disk failure")

        monkeypatch.setattr("easymessage.storage.os.fsync", fail_sync)
        assert not store.upgrade_attachments()
        assert store.messages()[0].content_hash == digest
        assert store.read_blob(blob_id, digest) == data
        with pytest.raises(ValueError):
            store.read_blob(blob_id, hashlib.sha256(b"other").hexdigest())
    finally:
        store.close()


def test_missing_legacy_file_does_not_prevent_loading_history(tmp_path: Path) -> None:
    store = Store(tmp_path, os.urandom(32))
    try:
        message = Message("peer", blob_id=str(uuid.uuid4()), kind="file")
        record = asdict(message)
        record.pop("content_hash")
        store._put("message", message.id, record, "peer")
        store.save_message(Message("peer", text="readable history"))
        assert not store.upgrade_attachments()
        assert len(store.messages()) == 2
    finally:
        store.close()


def test_acknowledgement_does_not_depend_on_local_attachment(tmp_path: Path) -> None:
    store = Store(tmp_path, os.urandom(32))
    try:
        message = Message("peer", blob_id=store.save_blob(b"data"), kind="file")
        store.save_message(message)
        (store.blobs / message.blob_id).unlink()
        assert store.acknowledge("peer", message.id)
        assert not store.pending("peer")
    finally:
        store.close()


def test_oversized_local_blob_is_rejected_before_decryption(tmp_path: Path) -> None:
    from easymessage.models import MAX_FILE_SIZE

    store = Store(tmp_path, os.urandom(32))
    try:
        blob = store.save_blob(b"file")
        with (store.blobs / blob).open("wb") as stream:
            stream.truncate(MAX_FILE_SIZE + 4096)
        with pytest.raises(ValueError, match="большой файл"):
            store.read_blob(blob)
        with pytest.raises(ValueError, match="большой файл"):
            store.save_blob(b"a" * (MAX_FILE_SIZE + 1))
    finally:
        store.close()


def test_conflicting_duplicates_never_replace_history(tmp_path: Path) -> None:
    store = Store(tmp_path, os.urandom(32))
    try:
        message = Message("peer", text="original", outgoing=False, status="delivered")
        assert store.receive(message)
        assert not store.receive(replace(message, created=message.created + 1))
        for changed in (replace(message, text="changed"), replace(message, peer_id="another")):
            with pytest.raises(ValueError, match="Конфликт"):
                store.receive(changed)
        assert store.messages()[0].text == "original"
    finally:
        store.close()


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("../../NUL.txt", "_NUL.txt"),
        ("C:\\path\\CON", "_CON"),
        ("photo.jpg:payload.exe", "photo.jpgpayload.exe"),
        ("LPT¹.txt", "_LPT¹.txt"),
        ("..", "attachment"),
        ("normal.png", "normal.png"),
        ("file. ", "file"),
    ],
)
def test_windows_attachment_names(name: str, expected: str) -> None:
    assert safe_filename(name) == expected


async def test_old_call_actions_cannot_accept_hang_up_or_mute_new_call() -> None:
    send, connect = AsyncMock(), AsyncMock()
    service = VoiceService(send, connect, lambda *_: None)
    call = service.current = Call("peer", str(uuid.uuid4()), os.urandom(32), True, "incoming")
    stale_id = str(uuid.uuid4())
    await service.accept(stale_id)
    await service.set_muted(True, call_id=stale_id)
    await service.hangup(call_id=stale_id)
    assert service.current is call and call.state == "incoming" and not call.local_muted
    send.assert_not_awaited()
    connect.assert_not_awaited()
    await service.stop()
    with pytest.raises(ValueError, match="завершает"):
        await service.invite("peer")


async def test_receive_validates_duplicates_before_acknowledging(tmp_path: Path) -> None:
    from nacl.signing import SigningKey

    identity = Identity(SigningKey.generate(), os.urandom(32))
    store = Store(tmp_path, identity.storage_key)
    engine = Messenger(identity, store, lambda *_: None)
    link = AsyncMock()
    link.peer = "peer"
    payload = {"id": str(uuid.uuid4()), "kind": "text", "text": "original"}
    try:
        await engine._receive(link, payload)
        await engine._receive(link, payload)
        assert link.send.await_count == 2
        with pytest.raises(ValueError, match="Конфликт"):
            await engine._receive(link, {**payload, "text": "replacement"})
        assert link.send.await_count == 2
        assert len(store.messages()) == 1
    finally:
        await engine.stop()
        store.close()


async def test_failed_message_commit_removes_new_attachment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from nacl.signing import SigningKey

    from easymessage.models import Contact

    identity = Identity(SigningKey.generate(), os.urandom(32))
    store = Store(tmp_path / "store", identity.storage_key)
    peer = SigningKey.generate().verify_key.encode().hex()
    store.save_contact(Contact(peer, "peer"))
    engine = Messenger(identity, store, lambda *_: None)
    path = tmp_path / "file.txt"
    path.write_bytes(b"private file")

    def fail_save(message: Message) -> None:
        raise sqlite3.OperationalError("disk full")

    monkeypatch.setattr(store, "save_message", fail_save)
    try:
        with pytest.raises(sqlite3.OperationalError):
            await engine.queue_file(peer, path)
        assert not list(store.blobs.iterdir())
    finally:
        await engine.stop()
        store.close()


@pytest.mark.parametrize("size", [0, 8 * 1024 * 1024, 8 * 1024 * 1024 + 1])
async def test_attachment_size_boundaries(tmp_path: Path, size: int) -> None:
    import base64

    from nacl.signing import SigningKey

    from easymessage.models import MAX_FILE_SIZE

    identity = Identity(SigningKey.generate(), os.urandom(32))
    store = Store(tmp_path, identity.storage_key)
    engine = Messenger(identity, store, lambda *_: None)
    link = AsyncMock()
    link.peer = "peer"
    data = b"a" * size
    payload = {
        "id": str(uuid.uuid4()),
        "kind": "file",
        "size": size,
        "filename": "file.bin",
        "sha256": hashlib.sha256(data).hexdigest(),
        "data": base64.b64encode(data).decode(),
    }
    try:
        if size > MAX_FILE_SIZE:
            with pytest.raises(ValueError):
                await engine._receive(link, payload)
            assert not store.messages()
            link.send.assert_not_awaited()
        else:
            await engine._receive(link, payload)
            message = store.messages()[0]
            assert store.read_blob(message.blob_id, message.content_hash) == data
            await engine._receive(link, payload)
            assert len(store.messages()) == 1 and link.send.await_count == 2
            with pytest.raises(ValueError):
                await engine._receive(link, {**payload, "size": bool(size)})
            replacement = b"another file"
            with pytest.raises(ValueError, match="Конфликт"):
                await engine._receive(
                    link,
                    {
                        **payload,
                        "size": len(replacement),
                        "data": base64.b64encode(replacement).decode(),
                        "sha256": hashlib.sha256(replacement).hexdigest(),
                    },
                )
            assert link.send.await_count == 2
    finally:
        await engine.stop()
        store.close()
