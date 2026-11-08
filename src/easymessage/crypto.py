"""Identity vault and mutually authenticated, ephemeral E2EE sessions.

Cryptographic primitives are provided by libsodium via PyNaCl. The wire
protocol is application-specific and requires an independent security review.
"""

import base64
import hashlib
import os
import secrets
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Self

from nacl import pwhash
from nacl.exceptions import CryptoError
from nacl.public import Box, PrivateKey, PublicKey
from nacl.secret import SecretBox
from nacl.signing import SigningKey, VerifyKey

from easymessage.models import canonical, decode_object

DOMAIN = b"EasyMessage/1/handshake/"


@dataclass
class Identity:
    """Unlocked local signing identity and random history encryption key."""

    signing_key: SigningKey
    storage_key: bytes

    @property
    def public_key(self) -> str:
        """Public Ed25519 key suitable for invitation cards."""
        return self.signing_key.verify_key.encode().hex()

    @classmethod
    def create(cls, folder: Path, password: str) -> Self:
        """Create a password-protected profile without overwriting an existing vault."""
        if len(password) < 10:
            raise ValueError("Используйте пароль длиной не менее 10 символов")
        folder.mkdir(parents=True, exist_ok=True)
        identity = cls(SigningKey.generate(), secrets.token_bytes(SecretBox.KEY_SIZE))
        salt = secrets.token_bytes(pwhash.argon2id.SALTBYTES)
        key = _password_key(password, salt)
        payload = canonical(
            {"seed": identity.signing_key.encode().hex(), "storage": identity.storage_key.hex()}
        )
        vault = {"version": 1, "salt": salt.hex(), "data": SecretBox(key).encrypt(payload).hex()}
        # Publish only a complete vault, and never replace an existing identity.
        handle, temporary = tempfile.mkstemp(prefix=".identity-", dir=folder)
        try:
            with os.fdopen(handle, "wb") as stream:
                stream.write(canonical(vault))
                stream.flush()
                os.fsync(stream.fileno())
            if os.name == "nt":
                os.rename(temporary, folder / "identity.json")
            else:
                os.link(temporary, folder / "identity.json")
        finally:
            Path(temporary).unlink(missing_ok=True)
        return identity

    @classmethod
    def unlock(cls, folder: Path, password: str) -> Self:
        """Unlock a profile; authentication failure never resets the identity."""
        try:
            with (folder / "identity.json").open("rb") as stream:
                raw = stream.read(4097)
            if len(raw) > 4096:
                raise ValueError("Повреждённый профиль")
            vault = decode_object(raw)
            if type(vault.get("version")) is not int or vault["version"] != 1:
                raise ValueError("Неподдерживаемая версия профиля")
            key = _password_key(password, hex_field(vault, "salt", 16))
            payload = decode_object(SecretBox(key).decrypt(bytes.fromhex(vault["data"])))
            return cls(
                SigningKey(hex_field(payload, "seed", 32)), hex_field(payload, "storage", 32)
            )
        except (CryptoError, ValueError, KeyError, TypeError) as exc:
            raise ValueError("Неверный пароль или повреждённый профиль") from exc


def _password_key(password: str, salt: bytes) -> bytes:
    return pwhash.argon2id.kdf(
        SecretBox.KEY_SIZE,
        password.encode(),
        salt,
        opslimit=2,
        memlimit=64 * 1024 * 1024,
    )


def hex_field(data: dict[str, Any], name: str, length: int) -> bytes:
    """Read a fixed-size hexadecimal protocol field without type coercion."""
    value = data.get(name)
    if not isinstance(value, str) or len(value) != length * 2:
        raise ValueError(f"Некорректное поле {name}")
    decoded = bytes.fromhex(value)
    if len(decoded) != length:
        raise ValueError(f"Некорректное поле {name}")
    return decoded


def sign_handshake(identity: Identity, payload: dict[str, Any]) -> dict[str, Any]:
    """Sign a versioned handshake object with domain separation."""
    data = {**payload, "identity": identity.public_key, "version": 1}
    return {
        **data,
        "signature": identity.signing_key.sign(DOMAIN + canonical(data)).signature.hex(),
    }


def verify_handshake(data: dict[str, Any], expected_key: str | None = None) -> str:
    """Verify signed handshake fields, optionally requiring an already pinned key."""
    if type(data.get("version")) is not int or data["version"] != 1:
        raise ValueError("Несовместимая версия протокола")
    key = hex_field(data, "identity", 32).hex()
    if expected_key is not None and key != expected_key:
        raise ValueError("Ключ собеседника отличается от закреплённого")
    signature = hex_field(data, "signature", 64)
    signed = {k: v for k, v in data.items() if k != "signature"}
    VerifyKey(bytes.fromhex(key)).verify(DOMAIN + canonical(signed), signature)
    hex_field(data, "ephemeral", 32)
    hex_field(data, "challenge", 32)
    capabilities = data.get("capabilities", [])
    if (
        not isinstance(capabilities, list)
        or len(capabilities) > 16
        or any(not isinstance(item, str) or len(item) > 64 for item in capabilities)
    ):
        raise ValueError("Некорректные возможности протокола")
    return str(key)


class SessionCipher:
    """Directional session keys with strictly ordered replay protection."""

    def __init__(self, send_key: bytes, receive_key: bytes) -> None:
        self._send = SecretBox(send_key)
        self._receive = SecretBox(receive_key)
        self._sent = 0
        self._received = 0

    @classmethod
    def derive(
        cls,
        ephemeral: PrivateKey,
        peer_ephemeral: str,
        hello: dict[str, Any],
        reply: dict[str, Any],
        *,
        initiator: bool,
    ) -> Self:
        """Bind directional encryption keys to both signed handshake transcripts."""
        shared = Box(ephemeral, PublicKey(bytes.fromhex(peer_ephemeral))).shared_key()
        transcript = hashlib.sha256(DOMAIN + canonical([hello, reply])).digest()
        forward = hashlib.blake2b(b"initiator" + transcript, key=shared, digest_size=32).digest()
        backward = hashlib.blake2b(b"responder" + transcript, key=shared, digest_size=32).digest()
        return cls(forward, backward) if initiator else cls(backward, forward)

    def encrypt(self, data: dict[str, Any]) -> bytes:
        """Encrypt a frame with an authenticated monotonic sequence number."""
        payload = canonical({"sequence": self._sent, "data": data})
        encrypted = bytes(self._send.encrypt(payload))
        self._sent += 1
        return encrypted

    def decrypt(self, data: bytes) -> dict[str, Any]:
        """Authenticate a frame and reject replay or out-of-order delivery."""
        payload = decode_object(self._receive.decrypt(data))
        if (
            type(payload.get("sequence")) is not int
            or payload["sequence"] != self._received
            or not isinstance(payload.get("data"), dict)
        ):
            raise ValueError("Нарушена последовательность зашифрованных пакетов")
        self._received += 1
        return dict(payload["data"])


def encode_file(data: bytes) -> str:
    """Encode an attachment for the bounded encrypted message envelope."""
    return base64.b64encode(data).decode("ascii")
