"""Async messaging service: authentication, reliable delivery and reconnects."""

import asyncio
import base64
import contextlib
import hashlib
import logging
import secrets
import time
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from nacl.exceptions import CryptoError
from nacl.public import PrivateKey

from easymessage.crypto import (
    Identity,
    SessionCipher,
    encode_file,
    sign_handshake,
    verify_handshake,
)
from easymessage.models import (
    MAX_FILE_SIZE,
    MAX_TEXT_SIZE,
    Contact,
    Message,
    NetworkSettings,
    PublicProfile,
    canonical,
    decode_object,
    safe_filename,
)
from easymessage.storage import Store
from easymessage.transport import (
    HANDSHAKE_LIMIT,
    Stream,
    close_stream,
    open_direct,
    open_tor,
    read_frame,
    write_frame,
)
from easymessage.voice import SIGNALS, VOICE_CAPABILITY, VoiceService

logger = logging.getLogger(__name__)
EventSink = Callable[[str, Any], None]


@dataclass
class Link:
    """A single authenticated peer stream with serialized encrypted writes."""

    peer: str
    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter
    cipher: SessionCipher
    route: str
    initiator: bool
    supports_profile: bool = False
    supports_voice: bool = False
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    async def send(self, payload: dict[str, Any]) -> None:
        """Serialize sequence assignment and network writes atomically."""
        async with self.lock:
            async with asyncio.timeout(40):
                await write_frame(self.writer, self.cipher.encrypt(payload))


class Messenger:
    """UI-independent peer service with encrypted, durable at-least-once delivery."""

    def __init__(self, identity: Identity, store: Store, emit: EventSink) -> None:
        self.identity = identity
        self.store = store
        self.emit = emit
        self.settings = store.settings()
        self.links: dict[str, Link] = {}
        self._server: asyncio.Server | None = None
        self._tasks: set[asyncio.Task[Any]] = set()
        self._connectors: dict[str, asyncio.Task[Any]] = {}
        self._stopping = False
        self._incoming = 0
        self.voice = VoiceService(
            self._send_call_signal,
            self._open_media,
            emit,
            lambda peer: self.links[peer].initiator if peer in self.links else True,
        )

    async def _send_call_signal(self, peer: str, payload: dict[str, Any]) -> None:
        link = self.links.get(peer)
        if link is None:
            raise ValueError("Для звонка собеседник должен быть в сети")
        if not link.supports_voice:
            raise ValueError("Для звонка обновите оба клиента до версии с поддержкой голоса")
        await link.send(payload)

    async def _open_media(self, peer: str) -> Stream:
        contact = await self._require_peer(peer)
        link = self.links.get(peer)
        if link is None:
            raise ValueError("Соединение с собеседником прервано")
        if self.settings.tor_only or link.route == "Tor":
            if not contact.tor:
                raise ValueError("В карточке собеседника нет onion-адреса для звонка")
            return await open_tor(contact.tor, self.settings)
        if contact.direct:
            try:
                return await open_direct(contact.direct)
            except (OSError, TimeoutError):
                pass
        if contact.tor and self.settings.tor_enabled:
            return await open_tor(contact.tor, self.settings)
        raise OSError("Не удалось открыть отдельное соединение для голоса")

    def _spawn(self, coroutine: Any) -> asyncio.Task[Any]:
        task = asyncio.create_task(coroutine)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return task

    async def start(self) -> None:
        """Start the listener and reconnect workers for all known contacts."""
        self.settings.validate()
        try:
            self._server = await asyncio.start_server(
                self._accepted, self.settings.bind_host, self.settings.port
            )
            self.emit("listener", {"ok": True, "port": self.settings.port})
        except OSError:
            logger.warning("Listener could not bind to the configured address")
            self.emit(
                "error",
                "Не удалось открыть порт. Проверьте адрес, порт и другой экземпляр приложения.",
            )
            self.emit("listener", {"ok": False, "port": self.settings.port})
        await self.refresh_contacts()

    async def refresh_contacts(self) -> None:
        """Ensure every saved contact has an independent reconnect worker."""
        for contact in await asyncio.to_thread(self.store.contacts):
            task = self._connectors.get(contact.id)
            if task is None or task.done():
                self._connectors[contact.id] = self._spawn(self._reconnect(contact.id))

    async def apply_settings(self, settings: NetworkSettings) -> None:
        """Save settings and restart the local listener and established streams."""
        settings.validate()
        await asyncio.to_thread(self.store.save_settings, settings)
        if self._server:
            self._server.close()
            await self._server.wait_closed()
        for link in list(self.links.values()):
            await close_stream(link.writer)
        self.settings = settings
        await self.start()
        self.emit("changed", None)

    async def queue_text(self, peer: str, text: str) -> None:
        """Persist text before it is eligible for network delivery."""
        text = text.strip()
        if not text or len(text) > MAX_TEXT_SIZE:
            raise ValueError(f"Сообщение должно содержать от 1 до {MAX_TEXT_SIZE} символов")
        await self._require_peer(peer)
        await asyncio.to_thread(self.store.save_message, Message(peer, text=text))
        self.emit("changed", peer)

    async def queue_file(self, peer: str, path: Path) -> None:
        """Read a bounded file off the UI thread and enqueue its encrypted blob."""
        await self._require_peer(peer)

        def load() -> bytes:
            with path.open("rb") as stream:
                data = stream.read(MAX_FILE_SIZE + 1)
            if len(data) > MAX_FILE_SIZE:
                raise ValueError("В первом релизе размер файла ограничен 8 МБ")
            return data

        data = await asyncio.to_thread(load)
        blob_id = await asyncio.to_thread(self.store.save_blob, data)
        kind = "image" if path.suffix.lower() in {".png", ".jpg", ".jpeg", ".webp"} else "file"
        message = Message(
            peer, kind=kind, filename=path.name[:240], size=len(data), blob_id=blob_id
        )
        try:
            await asyncio.to_thread(self.store.save_message, message)
        except Exception:
            await asyncio.to_thread(self.store.discard_blob, blob_id)
            raise
        self.emit("changed", peer)

    async def _require_peer(self, peer: str) -> Contact:
        for contact in await asyncio.to_thread(self.store.contacts):
            if contact.id == peer:
                return contact
        raise ValueError("Сначала добавьте собеседника")

    def _accepted(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        # Limit unauthenticated work before spawning tasks or allocating frames.
        if self._incoming >= 16 or self._stopping:
            writer.close()
            return
        self._incoming += 1
        self._spawn(self._inbound(reader, writer))

    async def _inbound(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            async with asyncio.timeout(12):
                hello = decode_object(await read_frame(reader, HANDSHAKE_LIMIT))
            if hello.get("type") == "voice_connect":
                await self.voice.accept_media(hello, reader, writer)
                return
            async with asyncio.timeout(12):
                peer = verify_handshake(hello)
                await self._require_peer(peer)
                if (
                    hello.get("role") != "hello"
                    or hello.get("recipient") != self.identity.public_key
                ):
                    raise ValueError("Handshake предназначен другому профилю")
                ephemeral = PrivateKey.generate()
                reply = sign_handshake(
                    self.identity,
                    {
                        "role": "reply",
                        "capabilities": ["profile-v1", VOICE_CAPABILITY],
                        "ephemeral": ephemeral.public_key.encode().hex(),
                        "challenge": secrets.token_hex(32),
                        "hello_hash": hashlib.sha256(canonical(hello)).hexdigest(),
                    },
                )
                await write_frame(writer, canonical(reply))
                cipher = SessionCipher.derive(
                    ephemeral, hello["ephemeral"], hello, reply, initiator=False
                )
                del ephemeral
                # TCP does not identify whether Tor forwarded an inbound connection.
                link = Link(
                    peer,
                    reader,
                    writer,
                    cipher,
                    "Входящее P2P",
                    False,
                    supports_profile="profile-v1" in hello.get("capabilities", []),
                    supports_voice=VOICE_CAPABILITY in hello.get("capabilities", []),
                )
                await link.send({"type": "ready"})
                if cipher.decrypt(await read_frame(reader, HANDSHAKE_LIMIT)) != {"type": "ready"}:
                    raise ValueError("Нет подтверждения ключа сессии")
            await self._run_link(link)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.debug("Rejected or interrupted inbound peer connection", exc_info=True)
        finally:
            self._incoming -= 1
            await close_stream(writer)

    async def _dial(self, contact: Contact, *, tor: bool) -> None:
        endpoint = contact.tor if tor else contact.direct
        if endpoint is None:
            raise OSError("Нет адреса собеседника")
        reader, writer = await (open_tor(endpoint, self.settings) if tor else open_direct(endpoint))
        try:
            async with asyncio.timeout(40 if tor else 10):
                ephemeral = PrivateKey.generate()
                hello = sign_handshake(
                    self.identity,
                    {
                        "role": "hello",
                        "capabilities": ["profile-v1", VOICE_CAPABILITY],
                        "recipient": contact.public_key,
                        "ephemeral": ephemeral.public_key.encode().hex(),
                        "challenge": secrets.token_hex(32),
                    },
                )
                await write_frame(writer, canonical(hello))
                reply = decode_object(await read_frame(reader, HANDSHAKE_LIMIT))
                verify_handshake(reply, contact.public_key)
                if (
                    reply.get("role") != "reply"
                    or reply.get("hello_hash") != hashlib.sha256(canonical(hello)).hexdigest()
                ):
                    raise ValueError("Ответ не соответствует handshake")
                cipher = SessionCipher.derive(
                    ephemeral, reply["ephemeral"], hello, reply, initiator=True
                )
                del ephemeral
                link = Link(
                    contact.id,
                    reader,
                    writer,
                    cipher,
                    "Tor" if tor else "Прямое P2P",
                    True,
                    supports_profile="profile-v1" in reply.get("capabilities", []),
                    supports_voice=VOICE_CAPABILITY in reply.get("capabilities", []),
                )
                await link.send({"type": "ready"})
                if cipher.decrypt(await read_frame(reader, HANDSHAKE_LIMIT)) != {"type": "ready"}:
                    raise ValueError("Нет подтверждения ключа сессии")
            await self._run_link(link)
        finally:
            await close_stream(writer)

    async def _reconnect(self, peer: str) -> None:
        delay = 1.0
        while not self._stopping:
            if peer in self.links:
                delay = 1
                await asyncio.sleep(1)
                continue
            contact = await self._require_peer(peer)
            self.emit("peer", {"id": peer, "state": "connecting", "route": ""})
            routes = []
            if contact.direct and not self.settings.tor_only:
                routes.append(False)
            if contact.tor and self.settings.tor_enabled:
                routes.append(True)
            for tor in routes:
                if peer in self.links or self._stopping:
                    break
                try:
                    await self._dial(contact, tor=tor)
                    delay = 1
                except asyncio.CancelledError:
                    raise
                except Exception:
                    logger.debug("Connection attempt failed", exc_info=True)
            if peer not in self.links:
                self.emit("peer", {"id": peer, "state": "offline", "route": ""})
            await asyncio.sleep(delay + secrets.randbelow(500) / 1000)
            delay = min(delay * 2, 20)

    async def _run_link(self, link: Link) -> None:
        existing = self.links.get(link.peer)
        if existing:
            # Stable tie-break resolves simultaneous dials while still allowing either peer to dial.
            preferred = self.identity.public_key < link.peer
            if existing.initiator == preferred or link.initiator != preferred:
                return
            await close_stream(existing.writer)
        self.links[link.peer] = link
        self.emit(
            "peer",
            {"id": link.peer, "state": "online", "route": link.route, "voice": link.supports_voice},
        )
        sender = self._spawn(self._send_loop(link))
        try:
            while not self._stopping:
                encrypted = await asyncio.wait_for(read_frame(link.reader), 50)
                payload = link.cipher.decrypt(encrypted)
                kind = payload.get("type")
                if kind == "message":
                    await self._receive(link, payload)
                elif kind in SIGNALS and link.supports_voice:
                    await self.voice.receive_signal(link.peer, payload)
                elif kind == "profile" and link.supports_profile:
                    profile = PublicProfile.from_dict(payload["profile"])
                    await asyncio.to_thread(self.store.update_peer_profile, link.peer, profile)
                    self.emit("profile", link.peer)
                elif kind == "ack":
                    if await asyncio.to_thread(
                        self.store.acknowledge, link.peer, str(payload["id"])
                    ):
                        self.emit("changed", link.peer)
                elif kind == "ping":
                    await link.send({"type": "pong"})
                elif kind != "pong":
                    raise ValueError("Неизвестный тип сообщения")
        finally:
            sender.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await sender
            if self.links.get(link.peer) is link:
                self.links.pop(link.peer, None)
                await self.voice.peer_disconnected(link.peer)
                self.emit("peer", {"id": link.peer, "state": "offline", "route": ""})

    async def _send_loop(self, link: Link) -> None:
        sent: dict[str, float] = {}
        last_ping = 0.0
        last_profile = b""
        try:
            while not self._stopping:
                if link.supports_profile:
                    local_profile = await asyncio.to_thread(self.store.profile)
                    shared = asdict(local_profile.shared())
                    digest = hashlib.sha256(canonical(shared)).digest()
                    if digest != last_profile:
                        await link.send({"type": "profile", "profile": shared})
                        last_profile = digest
                pending = await asyncio.to_thread(self.store.pending, link.peer)
                for message in pending:
                    if time.monotonic() - sent.get(message.id, -100) < 12:
                        continue
                    payload: dict[str, Any] = {
                        "type": "message",
                        "id": message.id,
                        "kind": message.kind,
                        "text": message.text,
                        "filename": message.filename,
                        "size": message.size,
                    }
                    if message.blob_id:
                        try:
                            data = await asyncio.to_thread(
                                self.store.read_blob, message.blob_id, message.content_hash
                            )
                        except (OSError, CryptoError, ValueError):
                            await asyncio.to_thread(self.store.fail_attachment, message.id)
                            self.emit("changed", link.peer)
                            self.emit("error", "Вложение недоступно. Отправьте файл повторно.")
                            continue
                        payload["data"] = encode_file(data)
                        payload["sha256"] = hashlib.sha256(data).hexdigest()
                    await link.send(payload)
                    sent[message.id] = time.monotonic()
                pending_ids = {m.id for m in pending}
                sent = {key: value for key, value in sent.items() if key in pending_ids}
                if time.monotonic() - last_ping > 15:
                    await link.send({"type": "ping"})
                    last_ping = time.monotonic()
                await asyncio.sleep(0.4)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.debug("Encrypted sender interrupted", exc_info=True)
            await close_stream(link.writer)

    async def _receive(self, link: Link, payload: dict[str, Any]) -> None:
        message_id = str(uuid.UUID(payload["id"]))
        kind = payload["kind"]
        text = payload.get("text", "")
        if (
            kind not in {"text", "file", "image"}
            or not isinstance(text, str)
            or len(text) > MAX_TEXT_SIZE
        ):
            raise ValueError("Некорректное сообщение")
        message = Message(
            link.peer, text=text, kind=kind, id=message_id, outgoing=False, status="delivered"
        )
        data = None
        if kind in {"file", "image"}:
            encoded = payload["data"]
            if not isinstance(encoded, str) or len(encoded) > (MAX_FILE_SIZE + 2) // 3 * 4:
                raise ValueError("Слишком большой файл")
            data = base64.b64decode(encoded, validate=True)
            if (
                type(payload.get("size")) is not int
                or len(data) > MAX_FILE_SIZE
                or len(data) != payload["size"]
            ):
                raise ValueError("Недопустимый размер файла")
            digest = hashlib.sha256(data).hexdigest()
            if not isinstance(payload.get("sha256"), str) or payload["sha256"] != digest:
                raise ValueError("Повреждённый файл")
            name = payload["filename"]
            if not isinstance(name, str) or not 1 <= len(name) <= 240:
                raise ValueError("Недопустимое имя файла")
            # A remote filename is display text only, never a local destination path.
            message.filename = safe_filename(name)
            message.size = len(data)
            message.content_hash = digest
        elif not text.strip():
            raise ValueError("Пустое сообщение")
        existing = await asyncio.to_thread(self.store.message, message_id)
        if existing:
            if (
                existing.peer_id != link.peer
                or existing.outgoing
                or any(
                    getattr(existing, field) != getattr(message, field)
                    for field in ("text", "kind", "filename", "size", "content_hash")
                )
            ):
                raise ValueError("Конфликт идентификаторов сообщений")
            await link.send({"type": "ack", "id": message_id})
            return
        if data is not None:
            message.blob_id = await asyncio.to_thread(self.store.save_blob, data)
        try:
            received = await asyncio.to_thread(self.store.receive, message)
        except Exception:
            if message.blob_id:
                await asyncio.to_thread(self.store.discard_blob, message.blob_id)
            raise
        if received:
            self.emit("received", link.peer)
        elif message.blob_id:
            await asyncio.to_thread(self.store.discard_blob, message.blob_id)
        await link.send({"type": "ack", "id": message_id})

    async def stop(self) -> None:
        """Stop listener, peer tasks and streams before the profile is closed."""
        self._stopping = True
        await self.voice.stop()
        if self._server:
            self._server.close()
            await self._server.wait_closed()
        for link in list(self.links.values()):
            link.writer.close()
        tasks = list(self._tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self.links.clear()
