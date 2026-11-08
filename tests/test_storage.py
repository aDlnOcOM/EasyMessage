"""History confidentiality, durable queue and peer-scoped acknowledgements."""

import os
import sqlite3
from pathlib import Path

import pytest
from nacl.exceptions import CryptoError
from nacl.signing import SigningKey

from easymessage.models import Contact, Endpoint, Message
from easymessage.storage import Store


def test_encrypted_history_files_and_restart(tmp_path: Path) -> None:
    key = os.urandom(32)
    store = Store(tmp_path, key)
    peer = SigningKey.generate().verify_key.encode().hex()
    contact = Contact(peer, "Private Contact", Endpoint("private.example", 1234))
    store.save_contact(contact)
    blob = store.save_blob(b"highly-private-file-contents")
    message = Message(peer, text="highly-private-message", filename="secret-name.txt", blob_id=blob)
    store.save_message(message)
    assert store.read_blob(blob) == b"highly-private-file-contents"
    store.close()
    raw = b"".join(p.read_bytes() for p in tmp_path.rglob("*") if p.is_file())
    for private in [b"Private Contact", b"private.example", b"highly-private", b"secret-name.txt"]:
        assert private not in raw
    reopened = Store(tmp_path, key)
    assert reopened.contacts() == [contact]
    assert reopened.pending(peer)[0].id == message.id
    assert not reopened.acknowledge("other-peer", message.id)
    assert reopened.acknowledge(peer, message.id)
    assert reopened.pending(peer) == []
    reopened.close()


def test_deduplication_and_ciphertext_substitution(tmp_path: Path) -> None:
    key = os.urandom(32)
    store = Store(tmp_path, key)
    a = Message("peer", text="first", outgoing=False, status="delivered")
    b = Message("peer", text="second", outgoing=False, status="delivered")
    assert store.receive(a)
    assert not store.receive(a)
    assert store.receive(b)
    assert len(store.messages()) == 2
    assert not store.acknowledge("peer", a.id)
    store.close()
    with sqlite3.connect(tmp_path / "history.sqlite3") as db:
        payload = db.execute("SELECT payload FROM records WHERE id=?", (a.id,)).fetchone()[0]
        db.execute("UPDATE records SET payload=? WHERE id=?", (payload, b.id))
    store = Store(tmp_path, key)
    with pytest.raises(ValueError, match="подменена"):
        store.messages()
    store.close()
    wrong_key = Store(tmp_path, os.urandom(32))
    with pytest.raises(CryptoError):
        wrong_key.messages()
    wrong_key.close()


def test_card_roundtrip_drops_verification_and_private_state() -> None:
    contact = Contact(
        SigningKey.generate().verify_key.encode().hex(),
        "Алиса",
        Endpoint("127.0.0.1", 1234),
        verified=True,
    )
    card = contact.card()
    parsed = Contact.parse_card(card)
    assert parsed.id == contact.id
    assert parsed.direct == contact.direct
    assert not parsed.verified
    with pytest.raises(ValueError):
        Contact.parse_card("https://example.com")
    with pytest.raises(ValueError):
        Contact.parse_card("easymessage:!invalid!")


def test_modified_peer_index_cannot_redirect_outbox(tmp_path: Path) -> None:
    key = os.urandom(32)
    store = Store(tmp_path, key)
    message = Message("intended-peer", text="must not be sent to another contact")
    store.save_message(message)
    store.close()
    with sqlite3.connect(tmp_path / "history.sqlite3") as db:
        db.execute("UPDATE records SET peer='attacker-peer' WHERE kind='message'")
    store = Store(tmp_path, key)
    try:
        with pytest.raises(ValueError, match="Индекс"):
            store.pending("attacker-peer")
        with pytest.raises(ValueError, match="Индекс"):
            store.acknowledge("attacker-peer", message.id)
        with pytest.raises(ValueError, match="Индекс"):
            store.message(message.id)
    finally:
        store.close()


def test_audio_preferences_are_private_and_encrypted(tmp_path: Path) -> None:
    from easymessage.audio import AudioSettings

    key = os.urandom(32)
    store = Store(tmp_path, key)
    settings = AudioSettings(input_device="private-microphone-id", input_gain=145)
    store.save_audio_settings(settings)
    store.close()
    assert b"private-microphone-id" not in (tmp_path / "history.sqlite3").read_bytes()
    store = Store(tmp_path, key)
    try:
        assert store.audio_settings() == settings
        assert "input_device" not in store.profile().shared().__dict__
    finally:
        store.close()
