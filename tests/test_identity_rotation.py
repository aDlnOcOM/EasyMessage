"""Password-confirmed identity changes preserve storage and never silently transfer peer trust."""

import asyncio
import os
import socket
import sqlite3
import threading
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from nacl.signing import SigningKey

from easymessage.crypto import Identity, PreparedIdentity
from easymessage.engine import Messenger
from easymessage.models import Contact, Endpoint, Message, NetworkSettings
from easymessage.storage import Store

PASSWORD = "rotation-test-password"


def contact(name: str = "peer") -> Contact:
    """Create an unrelated pinned peer identity."""
    return Contact(
        SigningKey.generate().verify_key.encode().hex(), name, Endpoint("127.0.0.1", 1234)
    )


def test_rotation_changes_only_identity_and_keeps_encrypted_history(tmp_path: Path) -> None:
    identity = Identity.create(tmp_path, PASSWORD)
    store = Store(tmp_path, identity.storage_key)
    peer = contact()
    peer.verified = True
    store.save_contact(peer)
    blob = store.save_blob(b"private attachment")
    store.save_message(Message(peer.id, kind="file", blob_id=blob, size=18))
    old_card = peer.card()
    old_vault = (tmp_path / "identity.json").read_bytes()
    prepared = identity.prepare_rotation(tmp_path, PASSWORD)
    assert (tmp_path / "identity.json").read_bytes() == old_vault
    new = prepared.commit()
    assert new.public_key != identity.public_key
    assert new.storage_key == identity.storage_key
    assert new.retired_keys == (identity.public_key,)
    assert store.contacts()[0].card() == old_card and store.contacts()[0].verified
    assert store.read_blob(blob) == b"private attachment"
    assert store.pending(peer.id)
    store.close()
    unlocked = Identity.unlock(tmp_path, PASSWORD)
    assert unlocked.public_key == new.public_key and unlocked.storage_key == identity.storage_key
    assert unlocked.retired_keys == (identity.public_key,)
    reopened = Store(tmp_path, unlocked.storage_key)
    assert (
        reopened.contacts()[0].id == peer.id and reopened.read_blob(blob) == b"private attachment"
    )
    reopened.close()


def test_wrong_password_or_stale_profile_never_replaces_the_vault(tmp_path: Path) -> None:
    identity = Identity.create(tmp_path, PASSWORD)
    original = (tmp_path / "identity.json").read_bytes()
    with pytest.raises(ValueError, match="пароль"):
        identity.prepare_rotation(tmp_path, "incorrect")
    assert (tmp_path / "identity.json").read_bytes() == original
    prepared = identity.prepare_rotation(tmp_path, PASSWORD)
    replacement = identity.prepare_rotation(tmp_path, PASSWORD).commit()
    newer = (tmp_path / "identity.json").read_bytes()
    with pytest.raises(ValueError, match="изменился"):
        prepared.commit()
    assert (tmp_path / "identity.json").read_bytes() == newer
    assert Identity.unlock(tmp_path, PASSWORD).public_key == replacement.public_key
    with pytest.raises(ValueError, match="не совпадает"):
        identity.prepare_rotation(tmp_path, PASSWORD)


def test_failed_rotation_write_keeps_the_old_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    identity = Identity.create(tmp_path, PASSWORD)
    original = (tmp_path / "identity.json").read_bytes()
    prepared = identity.prepare_rotation(tmp_path, PASSWORD)

    def fail_replace(*args: Any) -> None:
        raise OSError("disk failure")

    monkeypatch.setattr("easymessage.crypto.os.replace", fail_replace)
    with pytest.raises(OSError):
        prepared.commit()
    assert (tmp_path / "identity.json").read_bytes() == original
    assert not list(tmp_path.glob(".identity-*"))


async def test_cancellation_after_vault_commit_adopts_the_committed_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    identity = Identity.create(tmp_path, PASSWORD)
    store = Store(tmp_path, identity.storage_key)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = int(sock.getsockname()[1])
    store.save_settings(NetworkSettings(bind_host="127.0.0.1", port=port))
    service = Messenger(identity, store, lambda *_: None)
    committed, release = threading.Event(), threading.Event()
    original = PreparedIdentity.commit

    def delayed_commit(prepared: PreparedIdentity) -> Identity:
        result = original(prepared)
        committed.set()
        assert release.wait(5)
        return result

    monkeypatch.setattr(PreparedIdentity, "commit", delayed_commit)
    task = asyncio.create_task(service.rotate_identity(PASSWORD))
    try:
        async with asyncio.timeout(5):
            while not committed.is_set():
                await asyncio.sleep(0.01)
        task.cancel()
        await asyncio.sleep(0.02)
        assert not task.done() and service._identity_changing
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert service.identity.public_key == Identity.unlock(tmp_path, PASSWORD).public_key
        assert service.identity.public_key != identity.public_key
        assert not service._identity_changing
    finally:
        release.set()
        await service.stop()
        await asyncio.gather(task, return_exceptions=True)
        store.close()


def test_contact_key_change_preserves_history_and_requires_fresh_trust(tmp_path: Path) -> None:
    store = Store(tmp_path, os.urandom(32))
    old, new = contact("old"), contact("new")
    old.verified = True
    store.save_contact(old)
    for index in range(150):
        store.save_message(Message(old.id, text=f"message {index}", outgoing=index % 2 == 0))
    original_id = store.messages(old.id)[0].id
    replacement = store.replace_contact_key(old.id, replace(new, verified=True))
    assert not replacement.verified  # Claimed verification in an imported card is not approval.
    assert replacement.retired_keys == [old.id]
    assert len(store.contacts()) == 1 and store.contacts()[0].id == new.id
    assert not store.messages(old.id) and len(store.messages(new.id)) == 150
    assert store.message(original_id).original_peer_id == old.id  # type: ignore[union-attr]
    assert all(message.peer_id == new.id for message in store.pending(new.id))
    late = Message(old.id, text="queued before replacement")
    store.save_message(late)
    assert late.peer_id == new.id and late.original_peer_id == old.id
    with pytest.raises(ValueError, match="Прежний ключ"):
        store.receive(Message(old.id, text="retired identity", outgoing=False))
    with pytest.raises(ValueError):
        store.save_contact(old)
    with pytest.raises(ValueError):
        store.replace_contact_key(new.id, old)
    parsed = Contact.parse_card(replacement.card())
    assert not parsed.verified and parsed.retired_keys == []
    store.close()


def test_contact_replacement_rolls_back_when_any_history_record_is_damaged(tmp_path: Path) -> None:
    store = Store(tmp_path, os.urandom(32))
    old, new = contact(), contact()
    store.save_contact(old)
    messages = [Message(old.id, text=str(i)) for i in range(100)]
    for message in messages:
        store.save_message(message)
    with sqlite3.connect(tmp_path / "history.sqlite3") as db:
        payload = db.execute(
            "SELECT payload FROM records WHERE id=?", (messages[0].id,)
        ).fetchone()[0]
        db.execute("UPDATE records SET payload=? WHERE id=?", (payload, messages[80].id))
    with pytest.raises(ValueError, match="подменена"):
        store.replace_contact_key(old.id, new)
    assert store.contacts()[0].id == old.id
    assert store.message(messages[0].id).peer_id == old.id  # type: ignore[union-attr]
    assert store.resolve_peer(old.id) == old.id
    store.close()


async def test_retired_key_is_never_authorized_as_a_network_identity(tmp_path: Path) -> None:
    identity = Identity(SigningKey.generate(), os.urandom(32))
    store = Store(tmp_path, identity.storage_key)
    old, new = contact(), contact()
    store.save_contact(old)
    store.replace_contact_key(old.id, new, verified_new_key=True)
    service = Messenger(identity, store, lambda *_: None)
    try:
        with pytest.raises(ValueError):
            await service._require_peer(old.id)
        assert (await service._require_peer(old.id, resolve_alias=True)).id == new.id
        await service.queue_text(old.id, "explicitly migrated conversation")
        assert store.pending(new.id)[0].peer_id == new.id
    finally:
        await service.stop()
        store.close()


async def test_own_key_cannot_replace_a_peer_contact(tmp_path: Path) -> None:
    identity = Identity(SigningKey.generate(), os.urandom(32))
    store = Store(tmp_path, identity.storage_key)
    old = contact()
    store.save_contact(old)
    service = Messenger(identity, store, lambda *_: None)
    try:
        with pytest.raises(ValueError, match="ваша карточка"):
            await service.replace_contact(old.id, Contact(identity.public_key, "self"))
        assert store.contacts()[0].id == old.id
    finally:
        await service.stop()
        store.close()


async def test_delivery_resumes_after_rotation_and_manual_peer_card_update(tmp_path: Path) -> None:
    profiles = []
    for name in ("A", "B"):
        folder = tmp_path / name
        identity = Identity.create(folder, PASSWORD)
        store = Store(folder, identity.storage_key)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = int(sock.getsockname()[1])
        store.save_settings(NetworkSettings(bind_host="127.0.0.1", port=port))
        profiles.append((identity, store, Messenger(identity, store, lambda *_: None)))
    a, b = profiles
    a[1].save_contact(
        Contact(b[0].public_key, "B", Endpoint("127.0.0.1", b[2].settings.port), verified=True)
    )
    b[1].save_contact(
        Contact(a[0].public_key, "A", Endpoint("127.0.0.1", a[2].settings.port), verified=True)
    )

    async def until(predicate: Any) -> None:
        async with asyncio.timeout(12):
            while not predicate():
                await asyncio.sleep(0.02)

    try:
        await a[2].start()
        await b[2].start()
        await a[2].queue_text(b[0].public_key, "before rotation")
        await until(lambda: len(b[1].messages()) == 1 and not a[1].pending(b[0].public_key))
        await a[2].rotate_identity(PASSWORD)
        new_key = a[2].identity.public_key
        assert new_key != a[0].public_key
        assert a[1].contacts()[0].id == b[0].public_key and a[1].contacts()[0].verified
        await a[2].queue_text(b[0].public_key, "after rotation")
        assert len(b[1].messages()) == 1 and a[1].pending(b[0].public_key)
        assert b[1].contacts()[0].id == a[0].public_key  # No automatic key replacement.
        await b[2].replace_contact(
            a[0].public_key, Contact(new_key, "A", Endpoint("127.0.0.1", a[2].settings.port))
        )
        await until(lambda: len(b[1].messages()) == 2 and not a[1].pending(b[0].public_key))
        assert b[1].messages()[0].original_peer_id == a[0].public_key
        await b[2].queue_text(new_key, "reply with the new pinned key")
        await until(lambda: len(a[1].messages()) == 3 and not b[1].pending(new_key))
    finally:
        await asyncio.gather(*(item[2].stop() for item in profiles))
        for _, store, _ in profiles:
            store.close()
