"""Transactional, encrypted local history and durable outbox."""

import hashlib
import os
import shutil
import sqlite3
import threading
import uuid
from collections.abc import Iterator
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any

from nacl.exceptions import CryptoError
from nacl.secret import SecretBox

from easymessage.audio import AudioSettings
from easymessage.limits import ReceiveLimitError
from easymessage.models import (
    MAX_FILE_SIZE,
    Contact,
    LocalProfile,
    Message,
    NetworkSettings,
    PublicProfile,
    canonical,
    decode_object,
    safe_filename,
)

BLOB_DOMAIN = b"EasyMessage/blob/2\x00"


class Store:
    """Encrypt record contents and attachments before they reach SQLite or disk."""

    def __init__(self, folder: Path, key: bytes) -> None:
        folder.mkdir(parents=True, exist_ok=True)
        self.folder = folder
        self.blobs = folder / "attachments"
        self.blobs.mkdir(exist_ok=True)
        self._box = SecretBox(key)
        self._lock = threading.RLock()
        self._inbox_usage: dict[str, tuple[int, int]] | None = None
        self._outbox: dict[str, Message] | None = None
        self._db = sqlite3.connect(folder / "history.sqlite3", check_same_thread=False)
        with self._db:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA secure_delete=ON")
            self._db.executescript(
                "CREATE TABLE IF NOT EXISTS records ("
                "kind TEXT NOT NULL, id TEXT NOT NULL, peer TEXT NOT NULL, "
                "payload BLOB NOT NULL, PRIMARY KEY(kind, id));"
                "CREATE INDEX IF NOT EXISTS records_peer ON records(kind, peer);"
            )

    def _seal(self, kind: str, key: str, value: dict[str, Any]) -> bytes:
        return bytes(self._box.encrypt(canonical({"kind": kind, "id": key, "value": value})))

    def _open(self, kind: str, key: str, data: bytes) -> dict[str, Any]:
        value = decode_object(self._box.decrypt(data))
        if value["kind"] != kind or value["id"] != key:
            raise ValueError("Запись истории подменена")
        return dict(value["value"])

    def _put(self, kind: str, key: str, value: dict[str, Any], peer: str = "") -> None:
        sealed = self._seal(kind, key, value)
        with self._lock, self._db:
            self._db.execute(
                "INSERT INTO records VALUES (?, ?, ?, ?) "
                "ON CONFLICT(kind, id) DO UPDATE SET payload=excluded.payload, peer=excluded.peer",
                (kind, key, peer, sealed),
            )

    def _list(self, kind: str, peer: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if peer is None:
                rows = self._db.execute(
                    "SELECT id, peer, payload FROM records WHERE kind=?", (kind,)
                )
            else:
                rows = self._db.execute(
                    "SELECT id, peer, payload FROM records WHERE kind=? AND peer=?", (kind, peer)
                )
            result = []
            for key, indexed_peer, data in rows.fetchall():
                value = self._open(kind, key, data)
                if kind == "message" and value["peer_id"] != indexed_peer:
                    raise ValueError("Индекс собеседника в истории подменён")
                result.append(value)
            return result

    def save_contact(self, contact: Contact) -> None:
        """Persist contact identity, routes and manual fingerprint verification."""
        with self._lock:
            if self.resolve_peer(contact.id) != contact.id:
                raise ValueError("Это прежний ключ уже обновлённого контакта")
            self._put("contact", contact.id, asdict(contact))

    def resolve_peer(self, peer: str) -> str:
        """Resolve an explicitly approved contact-key replacement without trusting names."""
        with self._lock:
            seen: set[str] = set()
            while True:
                if peer in seen or len(seen) > 256:
                    raise ValueError("Повреждена история ключей контакта")
                seen.add(peer)
                row = self._db.execute(
                    "SELECT payload FROM records WHERE kind='peer_alias' AND id=?", (peer,)
                ).fetchone()
                if row is None:
                    return peer
                data = self._open("peer_alias", peer, row[0])
                target = data.get("target")
                if not isinstance(target, str) or len(target) != 64:
                    raise ValueError("Повреждена история ключей контакта")
                bytes.fromhex(target)
                peer = target

    def replace_contact_key(
        self, old_key: str, contact: Contact, *, verified_new_key: bool = False
    ) -> Contact:
        """Replace a peer key atomically after explicit approval, preserving history provenance."""
        if type(verified_new_key) is not bool:
            raise ValueError("Некорректное подтверждение ключа")
        incoming = Contact.from_dict(asdict(contact))
        with self._lock:
            contacts = {item.id: item for item in self.contacts()}
            old = contacts.get(old_key)
            if old is None or incoming.id == old_key:
                raise ValueError("Выберите контакт с прежним ключом")
            if incoming.id in contacts or self.resolve_peer(incoming.id) != incoming.id:
                raise ValueError("Этот ключ уже добавлен или ранее заменён")
            if incoming.id in old.retired_keys or len(old.retired_keys) >= 256:
                raise ValueError("Нельзя вернуть прежний ключ контакта")
            replacement = replace(
                incoming,
                verified=verified_new_key,
                retired_keys=[*old.retired_keys, old_key],
                profile=replace(old.profile, name=incoming.name) if old.profile else None,
            )
            with self._db:
                while rows := self._db.execute(
                    "SELECT id, payload FROM records WHERE kind='message' AND peer=? LIMIT 64",
                    (old_key,),
                ).fetchall():
                    for key, payload in rows:
                        message = Message(**self._open("message", key, payload))
                        if message.peer_id != old_key:
                            raise ValueError("Индекс собеседника в истории подменён")
                        message.original_peer_id = message.original_peer_id or old_key
                        message.peer_id = replacement.id
                        if message.status == "stored":
                            message.status = "queued"
                        self._db.execute(
                            "UPDATE records SET peer=?, payload=? WHERE kind='message' AND id=?",
                            (replacement.id, self._seal("message", key, asdict(message)), key),
                        )
                self._db.execute("DELETE FROM records WHERE kind='contact' AND id=?", (old_key,))
                self._db.execute(
                    "INSERT INTO records VALUES ('contact', ?, '', ?)",
                    (replacement.id, self._seal("contact", replacement.id, asdict(replacement))),
                )
                self._db.execute(
                    "INSERT INTO records VALUES ('peer_alias', ?, '', ?)",
                    (old_key, self._seal("peer_alias", old_key, {"target": replacement.id})),
                )
            self._outbox = None
            self._inbox_usage = None
            return replacement

    def contacts(self) -> list[Contact]:
        """Load all contacts from encrypted storage."""
        return [Contact.from_dict(data) for data in self._list("contact")]

    def save_message(self, message: Message) -> None:
        """Persist a message and its current delivery status."""
        with self._lock:
            resolved = self.resolve_peer(message.peer_id)
            if resolved != message.peer_id:
                message.original_peer_id = message.original_peer_id or message.peer_id
                message.peer_id = resolved
            self._bind_attachment(message)
            self._put("message", message.id, asdict(message), message.peer_id)
            self._update_outbox(message)
            if not message.outgoing:
                self._inbox_usage = None

    def _bind_attachment(self, message: Message) -> None:
        if message.blob_id:
            data = self.read_blob(message.blob_id, message.content_hash)
            message.content_hash = hashlib.sha256(data).hexdigest()

    def _inbox_cost(self, message: Message) -> int:
        metadata = asdict(message)
        if message.kind in {"file", "image"}:
            metadata["blob_id"] = "0" * 36
            metadata["content_hash"] = "0" * 64
        return message.size + len(canonical(metadata)) + 512

    def _check_inbox_quota(self, message: Message) -> dict[str, tuple[int, int]]:
        if self._inbox_usage is None:
            self._inbox_usage = {}
            for stored in self._iter_messages():
                if not stored.outgoing:
                    count, size = self._inbox_usage.get(stored.peer_id, (0, 0))
                    self._inbox_usage[stored.peer_id] = count + 1, size + self._inbox_cost(stored)
        usage = self._inbox_usage
        settings = self.settings()
        count, size = usage.get(message.peer_id, (0, 0))
        cost = self._inbox_cost(message)
        if (
            count + 1 > settings.inbox_peer_messages
            or size + cost > settings.inbox_peer_mib * 1024**2
            or sum(value[0] for value in usage.values()) + 1 > settings.inbox_total_messages
            or sum(value[1] for value in usage.values()) + cost > settings.inbox_total_mib * 1024**2
        ):
            raise ReceiveLimitError(
                "Достигнут лимит входящей истории. Измените лимиты в настройках."
            )
        if shutil.disk_usage(self.folder).free < cost + 64 * 1024**2:
            raise ReceiveLimitError(
                "Недостаточно места для входящих данных: оставьте 64 МиБ свободными."
            )
        return usage

    def receive(self, message: Message, attachment: bytes | None = None) -> bool:
        """Commit a received message once; retransmissions are acknowledged again."""
        with self._lock:
            if self.resolve_peer(message.peer_id) != message.peer_id:
                raise ValueError("Прежний ключ контакта больше не принимается")
            existing = self.message(message.id)
            if existing:
                if any(
                    getattr(existing, name) != getattr(message, name)
                    for name in (
                        "peer_id",
                        "outgoing",
                        "text",
                        "kind",
                        "filename",
                        "size",
                        "content_hash",
                    )
                ):
                    raise ValueError("Конфликт идентификаторов сообщений")
                return False
            usage = self._check_inbox_quota(message)
            owned_blob = ""
            try:
                if attachment is not None:
                    if message.size != len(attachment):
                        raise ValueError("Недопустимый размер вложения")
                    owned_blob = message.blob_id = self.save_blob(attachment)
                self._bind_attachment(message)
                sealed = self._seal("message", message.id, asdict(message))
                with self._db:
                    self._db.execute(
                        "INSERT INTO records VALUES ('message', ?, ?, ?)",
                        (message.id, message.peer_id, sealed),
                    )
            except Exception:
                if owned_blob:
                    self.discard_blob(owned_blob)
                raise
            count, size = usage.get(message.peer_id, (0, 0))
            usage[message.peer_id] = count + 1, size + self._inbox_cost(message)
            return True

    def messages(self, peer: str | None = None) -> list[Message]:
        """Return history in local chronological order."""
        return sorted(self._iter_messages(peer), key=lambda m: m.created)

    def _iter_messages(
        self,
        peer: str | None = None,
        *,
        newest_first: bool = False,
        limit: int | None = None,
        offset: int = 0,
    ) -> Iterator[Message]:
        sql = "SELECT id, peer, payload FROM records WHERE kind='message'"
        parameters: list[Any] = []
        if peer is not None:
            sql += " AND peer=?"
            parameters.append(peer)
        sql += " ORDER BY rowid DESC" if newest_first else " ORDER BY rowid"
        if limit is not None:
            sql += " LIMIT ? OFFSET ?"
            parameters.extend((limit, offset))
        with self._lock:
            cursor = self._db.execute(sql, parameters)
            try:
                for key, indexed_peer, payload in cursor:
                    message = Message(**self._open("message", key, payload))
                    if message.peer_id != indexed_peer:
                        raise ValueError("Индекс собеседника в истории подменён")
                    yield message
            finally:
                cursor.close()

    def message_page(self, peer: str, offset: int = 0, query: str = "") -> list[Message]:
        """Load at most 100 messages, streaming encrypted search without retaining all history."""
        if offset < 0:
            raise ValueError("Недопустимая страница истории")
        if not query:
            messages = list(self._iter_messages(peer, newest_first=True, limit=100, offset=offset))
        else:
            messages = []
            skipped = 0
            for message in self._iter_messages(peer, newest_first=True):
                if query.casefold() not in (message.text + " " + message.filename).casefold():
                    continue
                if skipped < offset:
                    skipped += 1
                    continue
                messages.append(message)
                if len(messages) == 100:
                    break
        return sorted(reversed(messages), key=lambda m: m.created)

    def latest_messages(self) -> list[Message]:
        """Read one summary per contact instead of decrypting the entire history on updates."""
        with self._lock:
            rows = self._db.execute(
                "SELECT id, peer, payload FROM records WHERE rowid IN "
                "(SELECT MAX(rowid) FROM records WHERE kind='message' GROUP BY peer)"
            ).fetchall()
            result = []
            for key, peer, payload in rows:
                message = Message(**self._open("message", key, payload))
                if message.peer_id != peer:
                    raise ValueError("Индекс собеседника в истории подменён")
                result.append(message)
            return result

    def message_count(self, peer: str) -> int:
        """Return the indexed history count for navigation, never for security quotas."""
        with self._lock:
            return int(
                self._db.execute(
                    "SELECT COUNT(*) FROM records WHERE kind='message' AND peer=?", (peer,)
                ).fetchone()[0]
            )

    def message(self, message_id: str) -> Message | None:
        """Look up one authenticated record by its opaque message ID."""
        with self._lock:
            row = self._db.execute(
                "SELECT peer, payload FROM records WHERE kind='message' AND id=?", (message_id,)
            ).fetchone()
            if not row:
                return None
            message = Message(**self._open("message", message_id, row[1]))
            if message.peer_id != row[0]:
                raise ValueError("Индекс собеседника в истории подменён")
            return message

    def pending(self, peer: str) -> list[Message]:
        """Return durable messages that have no authenticated delivery acknowledgement."""
        with self._lock:
            if self._outbox is None:
                self._outbox = {
                    message.id: message
                    for message in self._iter_messages()
                    if message.outgoing and message.status in {"queued", "stored"}
                }
            return sorted(
                (replace(message) for message in self._outbox.values() if message.peer_id == peer),
                key=lambda m: m.created,
            )

    def _update_outbox(self, message: Message) -> None:
        if self._outbox is not None:
            if message.outgoing and message.status in {"queued", "stored"}:
                self._outbox[message.id] = replace(message)
            else:
                self._outbox.pop(message.id, None)

    def mark_stored(self, peer: str, message_id: str, stored: bool) -> bool:
        """Track shared copies without overriding an authenticated acknowledgement."""
        with self._lock:
            message = self.message(message_id)
            previous, new = ("queued", "stored") if stored else ("stored", "queued")
            if (
                not message
                or message.peer_id != peer
                or not message.outgoing
                or message.status != previous
            ):
                return False
            message.status = new
            self._put("message", message.id, asdict(message), peer)
            self._update_outbox(message)
            return True

    def reset_shared_copies(self) -> None:
        """Invalidate visible staging state when the mailbox or local identity changes."""
        with self._lock:
            for contact in self.contacts():
                for message in self.pending(contact.id):
                    if message.status == "stored":
                        self.mark_stored(contact.id, message.id, False)

    def fail_attachment(self, message_id: str) -> None:
        """Keep an unavailable outgoing file in history without blocking other messages."""
        with self._lock:
            message = self.message(message_id)
            if message and message.outgoing and message.status in {"queued", "stored"}:
                message.status = "failed"
                self._put("message", message.id, asdict(message), message.peer_id)
                self._update_outbox(message)

    def acknowledge(self, peer: str, message_id: str, *, mailbox_id: str = "") -> bool:
        """Mark only an outgoing message for this authenticated peer as delivered."""
        with self._lock:
            row = self._db.execute(
                "SELECT payload FROM records WHERE kind='message' AND id=? AND peer=?",
                (message_id, peer),
            ).fetchone()
            if not row:
                return False
            message = Message(**self._open("message", message_id, row[0]))
            if message.peer_id != peer:
                raise ValueError("Индекс собеседника в истории подменён")
            if not message.outgoing or (mailbox_id and message.mailbox_id != mailbox_id):
                return False
            message.status = "delivered"
            self._put("message", message.id, asdict(message), message.peer_id)
            self._update_outbox(message)
            return True

    def save_blob(self, data: bytes) -> str:
        """Store attachment bytes under a random, non-user-controlled identifier."""
        if len(data) > MAX_FILE_SIZE:
            raise ValueError("Слишком большой файл")
        blob_id = str(uuid.uuid4())
        path = self.blobs / blob_id
        try:
            with path.open("xb") as stream:
                stream.write(
                    self._box.encrypt(BLOB_DOMAIN + blob_id.encode("ascii") + b"\x00" + data)
                )
                stream.flush()
                os.fsync(stream.fileno())
        except OSError:
            path.unlink(missing_ok=True)
            raise
        return blob_id

    def read_blob(self, blob_id: str, expected_hash: str = "") -> bytes:
        """Authenticate and decrypt an attachment without writing plaintext to disk."""
        data = self._read_blob(blob_id)
        prefix = BLOB_DOMAIN + blob_id.encode("ascii") + b"\x00"
        if data.startswith(prefix) and (
            not expected_hash or hashlib.sha256(data[len(prefix) :]).hexdigest() == expected_hash
        ):
            data = data[len(prefix) :]
        elif not expected_hash:
            raise ValueError("Файл подменён или требует обновления формата")
        if expected_hash and hashlib.sha256(data).hexdigest() != expected_hash:
            raise ValueError("Содержимое файла подменено")
        return data

    def _read_blob(self, blob_id: str) -> bytes:
        uuid.UUID(blob_id)
        if str(uuid.UUID(blob_id)) != blob_id:
            raise ValueError("Некорректный идентификатор файла")
        limit = MAX_FILE_SIZE + len(BLOB_DOMAIN) + 37 + SecretBox.NONCE_SIZE + SecretBox.MACBYTES
        with (self.blobs / blob_id).open("rb") as stream:
            encrypted = stream.read(limit + 1)
        if len(encrypted) > limit:
            raise ValueError("Слишком большой файл")
        return bytes(self._box.decrypt(encrypted))

    def upgrade_attachments(self) -> bool:
        """Bind legacy attachments to their IDs and authenticated message records."""
        complete = True
        for message in self._iter_messages():
            if not message.blob_id or message.content_hash:
                continue
            try:
                # Unbound legacy bytes can start with any prefix; do not guess their format.
                data = self._read_blob(message.blob_id)
                prefix = BLOB_DOMAIN + message.blob_id.encode("ascii") + b"\x00"
                message.content_hash = hashlib.sha256(data).hexdigest()
                message.filename = safe_filename(message.filename)
                # Persist the digest first so an interrupted migration can be resumed safely.
                self._put("message", message.id, asdict(message), message.peer_id)
                path = self.blobs / message.blob_id
                temporary = path.with_suffix(".upgrade")
                try:
                    with temporary.open("wb") as stream:
                        stream.write(self._box.encrypt(prefix + data))
                        stream.flush()
                        os.fsync(stream.fileno())
                    temporary.replace(path)
                finally:
                    temporary.unlink(missing_ok=True)
            except (OSError, CryptoError, ValueError):
                complete = False
        return complete

    def discard_blob(self, blob_id: str) -> None:
        """Remove a newly written attachment after its message could not be committed."""
        if str(uuid.UUID(blob_id)) != blob_id:
            raise ValueError("Некорректный идентификатор файла")
        (self.blobs / blob_id).unlink(missing_ok=True)

    def settings(self) -> NetworkSettings:
        """Load profile network settings or use safe initial defaults."""
        rows = self._list("settings")
        settings = NetworkSettings(**rows[0]) if rows else NetworkSettings()
        profiles = self._list("profile")
        if profiles:
            settings.name = LocalProfile.from_dict(profiles[0]).public.name
        return settings

    def configure_automatic_tor(self) -> None:
        """Enable the bundled route once for profiles without an existing manual onion service."""
        rows = self._list("settings")
        if not rows or "managed_tor" not in rows[0]:
            settings = self.settings()
            settings.managed_tor = settings.tor_enabled and not settings.onion_host
            self.save_settings(settings)

    def set_managed_onion(self, hostname: str) -> None:
        """Publish the generated address without overwriting concurrent user settings."""
        with self._lock:
            settings = self.settings()
            if settings.managed_tor and settings.tor_enabled:
                settings.onion_host = hostname
                self.save_settings(settings)

    def save_settings(self, settings: NetworkSettings) -> None:
        """Persist validated network settings encrypted at rest."""
        settings.validate()
        with self._lock:
            # A delayed transport save must never roll back newer profile edits.
            profiles = self._list("profile")
            if profiles:
                settings = replace(settings, name=LocalProfile.from_dict(profiles[0]).public.name)
            self._put("settings", "network", asdict(settings))

    def profile(self) -> LocalProfile:
        """Read preferences or migrate the legacy display name without changing keys."""
        rows = self._list("profile")
        if rows:
            return LocalProfile.from_dict(rows[0])
        settings = self._list("settings")
        name = settings[0].get("name", "Я") if settings else "Я"
        return LocalProfile(public=PublicProfile(name=name))

    def save_profile(self, profile: LocalProfile) -> None:
        """Validate and persist all preferences encrypted, without touching identity keys."""
        validated = LocalProfile.from_dict(asdict(profile))
        self._put("profile", "local", asdict(validated))

    def update_peer_profile(self, peer: str, profile: PublicProfile) -> None:
        """Update presentation for a pinned peer while preserving routes and trust."""
        validated = PublicProfile.from_dict(asdict(profile))
        with self._lock:
            contact = next((c for c in self.contacts() if c.id == peer), None)
            if contact is None:
                raise ValueError("Профиль неизвестного собеседника")
            self.save_contact(replace(contact, name=validated.name, profile=validated))

    def close(self) -> None:
        """Flush and close the profile database."""
        with self._lock:
            self._db.close()

    def audio_settings(self) -> AudioSettings:
        """Load private device and processing preferences without activating hardware."""
        rows = self._list("audio_settings")
        settings = AudioSettings(**rows[0]) if rows else AudioSettings()
        settings.validate()
        return settings

    def save_audio_settings(self, settings: AudioSettings) -> None:
        """Persist validated audio preferences encrypted inside the local profile."""
        settings.validate()
        self._put("audio_settings", "local", asdict(settings))

    def tor_service_key(self) -> str:
        """Read the onion-service private key from authenticated encrypted storage."""
        rows = self._list("tor_service")
        return str(rows[0]["key"]) if rows else ""

    def save_tor_service_key(self, key: str) -> None:
        """Keep the onion-service identity encrypted independently of process cache data."""
        import base64

        if not key.startswith("ED25519-V3:") or len(key) > 128:
            raise ValueError("Некорректный ключ onion-сервиса")
        if len(base64.b64decode(key.split(":", 1)[1], validate=True)) != 64:
            raise ValueError("Некорректный ключ onion-сервиса")
        self._put("tor_service", "local", {"key": key})
