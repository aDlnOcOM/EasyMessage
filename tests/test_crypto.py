"""Security boundaries: signatures, transcript binding, replay and vault passwords."""

import os
from pathlib import Path

import pytest
from nacl.exceptions import BadSignatureError, CryptoError
from nacl.public import PrivateKey
from nacl.signing import SigningKey

from easymessage.crypto import Identity, SessionCipher, sign_handshake, verify_handshake


def identity() -> Identity:
    """Create an ephemeral test identity."""
    return Identity(SigningKey.generate(), os.urandom(32))


def cipher_pair() -> tuple[SessionCipher, SessionCipher]:
    """Derive the two directions from a common signed transcript."""
    alice, bob = identity(), identity()
    a, b = PrivateKey.generate(), PrivateKey.generate()
    hello = sign_handshake(
        alice, {"ephemeral": a.public_key.encode().hex(), "challenge": os.urandom(32).hex()}
    )
    reply = sign_handshake(
        bob, {"ephemeral": b.public_key.encode().hex(), "challenge": os.urandom(32).hex()}
    )
    return (
        SessionCipher.derive(a, b.public_key.encode().hex(), hello, reply, initiator=True),
        SessionCipher.derive(b, a.public_key.encode().hex(), hello, reply, initiator=False),
    )


def test_encryption_tampering_replay_and_direction() -> None:
    alice, bob = cipher_pair()
    encrypted = alice.encrypt({"text": "секретный текст"})
    assert "секретный текст".encode() not in encrypted
    with pytest.raises(CryptoError):
        alice.decrypt(encrypted)
    corrupt = encrypted[:-1] + bytes([encrypted[-1] ^ 1])
    with pytest.raises(CryptoError):
        bob.decrypt(corrupt)
    assert bob.decrypt(encrypted) == {"text": "секретный текст"}
    with pytest.raises(ValueError, match="последовательность"):
        bob.decrypt(encrypted)
    assert alice.decrypt(bob.encrypt({"type": "ack"})) == {"type": "ack"}


def test_pinned_identity_and_signature() -> None:
    alice, attacker = identity(), identity()
    payload = sign_handshake(
        alice, {"ephemeral": os.urandom(32).hex(), "challenge": os.urandom(32).hex()}
    )
    assert verify_handshake(payload, alice.public_key) == alice.public_key
    with pytest.raises(ValueError, match="закреплённого"):
        verify_handshake(payload, attacker.public_key)
    payload["ephemeral"] = os.urandom(32).hex()
    with pytest.raises(BadSignatureError):
        verify_handshake(payload)


def test_vault_password_and_no_overwrite(tmp_path: Path) -> None:
    original = Identity.create(tmp_path, "a-strong-test-password")
    reopened = Identity.unlock(tmp_path, "a-strong-test-password")
    assert reopened.public_key == original.public_key
    assert reopened.storage_key == original.storage_key
    raw = (tmp_path / "identity.json").read_bytes()
    assert original.signing_key.encode().hex().encode() not in raw
    assert original.storage_key.hex().encode() not in raw
    with pytest.raises(ValueError, match="Неверный пароль"):
        Identity.unlock(tmp_path, "wrong-password")
    with pytest.raises(FileExistsError):
        Identity.create(tmp_path, "another-long-password")
    assert Identity.unlock(tmp_path, "a-strong-test-password").public_key == original.public_key
