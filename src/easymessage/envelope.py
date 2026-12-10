"""Versioned signed, recipient-encrypted packets independent of TCP session keys."""

import hashlib
import time
import uuid
from typing import Any

from nacl.public import Box, SealedBox
from nacl.secret import SecretBox
from nacl.signing import VerifyKey

from easymessage.crypto import Identity
from easymessage.models import canonical, decode_object

DOMAIN = b"EasyMessage/LAN/1/"
LIFETIME = 7 * 86400


class Envelope:
    """Bind an opaque filename, direction and encrypted payload to a single mailbox."""

    def __init__(self, identity: Identity, peer: str, box_id: str, *, outgoing: bool) -> None:
        self.signer = identity.signing_key if outgoing else None
        public = VerifyKey(bytes.fromhex(peer))
        self.verifier = public
        local = identity.signing_key.to_curve25519_private_key()
        remote = public.to_curve25519_public_key()
        sender, receiver = (identity.public_key, peer) if outgoing else (peer, identity.public_key)
        context = DOMAIN + bytes.fromhex(box_id + sender + receiver)
        master = Box(local, remote).shared_key()
        self._context = context
        self._key = hashlib.blake2b(context, key=master, digest_size=32).digest()
        self.tag = self._digest(b"route")
        self.outer = SecretBox(hashlib.blake2b(b"packet", key=self._key, digest_size=32).digest())
        self._encrypt = SealedBox(remote).encrypt
        self._decrypt = SealedBox(local).decrypt

    def _digest(self, label: bytes) -> str:
        return hashlib.blake2b(label, key=self._key, digest_size=16).hexdigest()

    def name(self, kind: str, message_id: str) -> str:
        """Conceal peer keys, message identifiers, names and packet type from storage."""
        if (
            kind not in ("message", "ack")
            or not isinstance(message_id, str)
            or str(uuid.UUID(message_id)) != message_id
        ):
            raise ValueError("Неверный идентификатор пакета.")
        return self.tag + "-" + self._digest(kind.encode() + uuid.UUID(message_id).bytes) + ".em1"

    def pack(self, payload: dict[str, Any], created: float | None = None) -> tuple[str, bytes]:
        """Sign the recipient and folder context, then encrypt before any file I/O."""
        if self.signer is None:
            raise ValueError("Неверное направление.")
        name = self.name(payload["type"], payload["id"])
        body = canonical(
            {
                "expires": int(time.time() if created is None else created) + LIFETIME,
                "payload": payload,
            }
        )
        signed = self.signer.sign(self._context + body)
        return name, bytes(self.outer.encrypt(self._encrypt(bytes(signed))))

    def unpack(self, name: str, packet: bytes) -> tuple[dict[str, Any], bool]:
        """Authenticate before parsing. Return only signed expiry information for cleanup."""
        if self.signer is not None:
            raise ValueError("Неверное направление.")
        raw = self.verifier.verify(self._decrypt(self.outer.decrypt(packet)))
        if not raw.startswith(self._context):
            raise ValueError("Пакет из другого хранилища.")
        envelope = decode_object(raw[len(self._context) :])
        payload, expiry = envelope["payload"], envelope["expires"]
        now = time.time()
        if (
            type(expiry) is not int
            or expiry > now + LIFETIME + 300
            or not isinstance(payload, dict)
            or self.name(payload["type"], payload["id"]) != name
        ):
            raise ValueError("Некорректный пакет или время на устройстве.")
        return payload, expiry <= now
