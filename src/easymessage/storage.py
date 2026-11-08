"""Transactional, encrypted local history and durable outbox."""

import json
import sqlite3
import threading
import uuid
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any

from nacl.secret import SecretBox

from easymessage.audio import AudioSettings
from easymessage.models import (
    Contact,
    LocalProfile,
    Message,
    NetworkSettings,
    PublicProfile,
    canonical,
)


class Store:
    """Encrypt record contents and attachments before they reach SQLite or disk."""

    def __init__(self, folder: Path, key: bytes) -> None:
        folder.mkdir(parents=True, exist_ok=True)
        self.folder = folder
        self.blobs = folder / "attachments"
        self.blobs.mkdir(exist_ok=True)
        self._box = SecretBox(key)
        self._lock = threading.RLock()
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
        value = json.loads(self._box.decrypt(data))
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
        self._put("contact", contact.id, asdict(contact))

    def contacts(self) -> list[Contact]:
        """Load all contacts from encrypted storage."""
        return [Contact.from_dict(data) for data in self._list("contact")]

    def save_message(self, message: Message) -> None:
        """Persist a message and its current delivery status."""
        self._put("message", message.id, asdict(message), message.peer_id)

    def receive(self, message: Message) -> bool:
        """Commit a received message once; retransmissions are acknowledged again."""
        sealed = self._seal("message", message.id, asdict(message))
        with self._lock, self._db:
            cursor = self._db.execute(
                "INSERT OR IGNORE INTO records VALUES ('message', ?, ?, ?)",
                (message.id, message.peer_id, sealed),
            )
            return cursor.rowcount == 1

    def messages(self, peer: str | None = None) -> list[Message]:
        """Return history in local chronological order."""
        return sorted(
            (Message(**data) for data in self._list("message", peer)), key=lambda m: m.created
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
        return [m for m in self.messages(peer) if m.outgoing and m.status != "delivered"]

    def acknowledge(self, peer: str, message_id: str) -> bool:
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
            if not message.outgoing:
                return False
            message.status = "delivered"
            self.save_message(message)
            return True

    def save_blob(self, data: bytes) -> str:
        """Store attachment bytes under a random, non-user-controlled identifier."""
        blob_id = str(uuid.uuid4())
        path = self.blobs / blob_id
        with path.open("xb") as stream:
            stream.write(self._box.encrypt(data))
        return blob_id

    def read_blob(self, blob_id: str) -> bytes:
        """Authenticate and decrypt an attachment without writing plaintext to disk."""
        uuid.UUID(blob_id)
        if str(uuid.UUID(blob_id)) != blob_id:
            raise ValueError("Некорректный идентификатор файла")
        return bytes(self._box.decrypt((self.blobs / blob_id).read_bytes()))

    def settings(self) -> NetworkSettings:
        """Load profile network settings or use safe initial defaults."""
        rows = self._list("settings")
        settings = NetworkSettings(**rows[0]) if rows else NetworkSettings()
        profiles = self._list("profile")
        if profiles:
            settings.name = LocalProfile.from_dict(profiles[0]).public.name
        return settings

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
