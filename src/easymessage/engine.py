"""Async messaging service: authentication, reliable delivery and reconnects."""

import asyncio
import contextlib
import hashlib
import logging
import secrets
import sqlite3
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any

from nacl.exceptions import CryptoError
from nacl.public import PrivateKey

from easymessage import windows_lan
from easymessage.attachments import MAX_BATCH, Selection, preview_kind
from easymessage.crypto import (
    Identity,
    SessionCipher,
    sign_handshake,
    verify_handshake,
)
from easymessage.lan import available
from easymessage.limits import AttachmentPacer, InboundBudget, ReceiveLimitError
from easymessage.mailbox import Mailbox
from easymessage.messages import decode_message, encode_message
from easymessage.models import (
    MAX_TEXT_SIZE,
    Contact,
    Endpoint,
    Message,
    NetworkSettings,
    PublicProfile,
    canonical,
    decode_object,
)
from easymessage.storage import Store
from easymessage.tor import ManagedTor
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
    permitted: Callable[[], bool] = field(default=lambda: True, repr=False)

    async def send(self, payload: dict[str, Any]) -> None:
        """Serialize sequence assignment and network writes atomically."""
        async with self.lock:
            if not self.permitted() or self.writer.is_closing():
                raise ConnectionAbortedError("Настройки соединения изменились")
            async with asyncio.timeout(40):
                await write_frame(self.writer, self.cipher.encrypt(payload))


class Messenger:
    """UI-independent peer service with encrypted, durable at-least-once delivery."""

    def __init__(self, identity: Identity, store: Store, emit: EventSink) -> None:
        self.identity = identity
        self.store = store
        self.emit = emit
        self.settings = store.settings().active()
        self.links: dict[str, Link] = {}
        self._server: asyncio.Server | None = None
        self._tasks: set[asyncio.Task[Any]] = set()
        self._connectors: dict[str, asyncio.Task[Any]] = {}
        self._stopping = False
        self._identity_changing = False
        self._tor: ManagedTor | None = None
        self._mailbox: Mailbox | None = None
        self._lan_retry: asyncio.Task[Any] | None = None
        self._generation = 0
        self._settings_lock = asyncio.Lock()
        self._start_lock = asyncio.Lock()
        self._admissions: OrderedDict[asyncio.StreamWriter, asyncio.Task[Any]] = OrderedDict()
        self._budgets: dict[str, InboundBudget] = {}
        self._outgoing_files: dict[str, AttachmentPacer] = {}
        self._limit_notices: set[str] = set()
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

    def _direct_endpoint(self, contact: Contact) -> Endpoint | None:
        if self.settings.tor_only:
            return None
        target = (contact.lan or contact.direct) if self.settings.lan_address else contact.direct
        return target if target and self.settings.allows_host(target.host) else None

    async def _direct_stream(self, endpoint: Endpoint) -> Stream:
        if self.settings.tor_only or not self.settings.allows_host(endpoint.host):
            raise ConnectionAbortedError("Адрес вне выбранной сети")
        if self.settings.lan_address:
            if not available(self.settings.lan_address, self.settings.lan_prefix):
                raise ConnectionAbortedError("Локальная сеть недоступна")
            if self.settings.lan_adapter:
                return await windows_lan.connect(
                    self.settings.lan_address,
                    self.settings.lan_prefix,
                    self.settings.lan_adapter,
                    endpoint.host,
                    endpoint.port,
                )
            return await asyncio.wait_for(
                asyncio.open_connection(
                    endpoint.host, endpoint.port, local_addr=(self.settings.lan_address, 0)
                ),
                5,
            )
        return await open_direct(endpoint)

    async def _open_media(self, peer: str) -> Stream:
        generation = self._generation
        contact = await self._require_peer(peer)
        link = self.links.get(peer)
        if link is None:
            raise ValueError("Соединение с собеседником прервано")
        if not self._current_generation(generation):
            raise ConnectionAbortedError("Настройки соединения изменились")
        if self.settings.tor_only or link.route == "Tor":
            if not contact.tor:
                raise ValueError("В карточке собеседника нет onion-адреса для звонка")
            return await self._checked_stream(open_tor(contact.tor, self.settings), generation)
        direct = self._direct_endpoint(contact)
        if direct:
            try:
                return await self._checked_stream(self._direct_stream(direct), generation)
            except (OSError, TimeoutError):
                if not self._current_generation(generation):
                    raise
                pass
        if contact.tor and self.settings.tor_enabled:
            return await self._checked_stream(open_tor(contact.tor, self.settings), generation)
        raise OSError("Не удалось открыть отдельное соединение для голоса")

    def _current_generation(self, generation: int) -> bool:
        return not self._stopping and not self._identity_changing and generation == self._generation

    async def _checked_stream(self, coroutine: Any, generation: int) -> Stream:
        reader, writer = await coroutine
        if not self._current_generation(generation):
            writer.transport.abort()
            await close_stream(writer)
            raise ConnectionAbortedError("Настройки соединения изменились")
        return reader, writer

    def _spawn(self, coroutine: Any) -> asyncio.Task[Any]:
        task = asyncio.create_task(coroutine)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return task

    async def start(self) -> None:
        """Start the listener and reconnect workers for all known contacts."""
        async with self._start_lock:
            if self._stopping:
                return
            if self._server is not None:
                await self.refresh_contacts()
                return
            await self._start_listener()

    async def _start_listener(self) -> None:
        self.settings.validate()
        generation, settings = self._generation, self.settings
        try:
            if settings.lan_address and not available(settings.lan_address, settings.lan_prefix):
                raise OSError("Локальная сеть недоступна")
            if settings.lan_adapter:
                windows_lan.adapter(settings.lan_address, settings.lan_prefix, settings.lan_adapter)
            server = await asyncio.start_server(
                lambda reader, writer: self._accepted(reader, writer, generation),
                settings.bind_host,
                settings.port,
            )
            if not self._current_generation(generation):
                server.close()
                await server.wait_closed()
                return
            self._server = server
            self.emit(
                "listener",
                {
                    "ok": True,
                    "port": settings.port,
                    "lan": settings.lan_address,
                    "pinned": bool(settings.lan_adapter),
                },
            )
        except OSError:
            if not self._current_generation(generation):
                return
            if not settings.lan_address or self._lan_retry is None or self._lan_retry.done():
                logger.warning("Listener could not bind to the configured address")
                self.emit("error", "Не удалось открыть порт. Проверьте адрес и порт.")
            self.emit("listener", {"ok": False, "port": self.settings.port})
        if settings.lan_address and self._server is None:
            if self._lan_retry is None or self._lan_retry.done():
                self.emit(
                    "error",
                    "Проверьте Wi-Fi или Ethernet и доступ к LAN в настройках VPN."
                    if settings.lan_adapter
                    else "Нет связи с локальной сетью. Повторим подключение.",
                )
                self._lan_retry = self._spawn(self._retry_lan_listener(generation))
            return
        await self.refresh_contacts()
        if not self._current_generation(generation):
            return
        if settings.lan_address and settings.lan_folder:
            self._mailbox = Mailbox(
                self.identity,
                self.store,
                settings,
                self.emit,
                self._budgets,
                lambda key: key in self.links,
            )
            self._spawn(self._mailbox.run())
        if self._server is not None and self.settings.managed_tor and self.settings.tor_enabled:
            self._spawn(self._run_tor(generation))
        elif self.settings.managed_tor and self.settings.tor_enabled:
            self.emit(
                "tor",
                {
                    "state": "error",
                    "progress": 0,
                    "reason": "Локальный порт занят. Измените TCP-порт в настройках.",
                },
            )

    async def _retry_lan_listener(self, generation: int) -> None:
        while self._current_generation(generation) and self._server is None:
            await asyncio.sleep(8)
            if self._current_generation(generation) and available(
                self.settings.lan_address, self.settings.lan_prefix
            ):
                await self.start()

    async def _run_tor(self, generation: int) -> None:
        while self._current_generation(generation):
            tor = self._tor = ManagedTor(self.store, self.emit)
            try:
                if self._server is None or not self._server.sockets:
                    raise OSError("Локальный порт не открыт")
                local_host = str(self._server.sockets[0].getsockname()[0])
                endpoint = await tor.start(
                    self.settings.port,
                    self.settings.onion_port,
                    self.settings.tor_bridge_mode,
                    local_host=local_host,
                )
                if not self._current_generation(generation):
                    return
                self.settings = replace(
                    self.settings,
                    socks_host="127.0.0.1",
                    socks_port=endpoint.socks_port,
                    onion_host=endpoint.onion_host,
                )
                await asyncio.to_thread(self.store.set_managed_onion, endpoint.onion_host)
                if self._current_generation(generation):
                    self.emit("card", None)
                if tor.monitor:
                    await tor.monitor
            except asyncio.CancelledError:
                raise
            except (OSError, ValueError, TimeoutError):
                self.emit(
                    "tor",
                    {
                        "state": "error",
                        "progress": tor.progress,
                        "reason": "Tor недоступен. Проверьте интернет или выберите мосты.",
                    },
                )
            finally:
                await tor.stop()
                if self._tor is tor:
                    self._tor = None
            await asyncio.sleep(10)

    async def refresh_contacts(self, *, restart: bool = False) -> None:
        """Ensure every saved contact has an independent reconnect worker."""
        generation = self._generation
        for contact in await asyncio.to_thread(self.store.contacts):
            if not self._current_generation(generation):
                return
            task = self._connectors.get(contact.id)
            if restart and contact.id not in self.links and task is not None and not task.done():
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
            if self._current_generation(generation) and (task is None or task.done()):
                self._connectors[contact.id] = self._spawn(self._reconnect(contact.id))

    async def apply_settings(self, settings: NetworkSettings) -> None:
        """Save settings and restart the local listener and established streams."""
        settings.validate()
        async with self._settings_lock:
            await asyncio.to_thread(self.store.save_settings, settings)
            if self._stopping:
                return
            changed_box = self.settings.lan_box_id != settings.lan_box_id
            self.settings = settings.active()
            self._budgets.clear()
            self._limit_notices.clear()
            await self._disconnect_network()
            if changed_box:
                await asyncio.to_thread(self.store.reset_shared_copies)
            if not self._stopping:
                await self.start()
            self.emit("changed", None)

    async def _disconnect_network(self) -> None:
        self._generation += 1
        if self._mailbox:
            self._mailbox.stop()
            self._mailbox = None
        if self._server:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        for link in list(self.links.values()):
            link.writer.transport.abort()
        self._abort_admissions()
        if self.voice.current:
            await self.voice.peer_disconnected(self.voice.current.peer)
        tasks = list(self._tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self.links.clear()
        self._connectors.clear()

    async def rotate_identity(self, password: str) -> None:
        """Replace only the local signing identity after password verification and network pause."""
        async with self._settings_lock:
            prepared = await asyncio.to_thread(
                self.identity.prepare_rotation, self.store.folder, password
            )
            if self._stopping:
                raise ValueError("Приложение завершает работу")
            self._identity_changing = True
            self.emit("identity_changing", None)
            try:
                await self._disconnect_network()
                if self._stopping:
                    raise ValueError("Приложение завершает работу")
                # Shield the file replacement from cancellation. If shutdown arrives after
                # publication, memory must still adopt the identity already present on disk.
                worker = asyncio.get_running_loop().run_in_executor(None, prepared.commit)
                cancelled = False
                while True:
                    try:
                        replacement = await asyncio.shield(worker)
                        break
                    except asyncio.CancelledError:
                        cancelled = True
                self.identity = replacement
                self.emit("identity", replacement)
                await asyncio.to_thread(self.store.reset_shared_copies)
                if cancelled:
                    raise asyncio.CancelledError
            finally:
                self._identity_changing = False
                if not self._stopping:
                    await self.start()

    async def replace_contact(self, old_key: str, contact: Contact) -> None:
        """Apply a manually verified contact key while retiring all old network sessions."""
        if contact.id == self.identity.public_key or contact.id in self.identity.retired_keys:
            raise ValueError("Это ваша карточка. Нужна карточка собеседника.")
        async with self._settings_lock:
            self._identity_changing = True
            self.emit("identity_changing", None)
            try:
                await self._disconnect_network()
                await asyncio.to_thread(
                    self.store.replace_contact_key, old_key, contact, verified_new_key=True
                )
                self.emit("contact_replaced", {"old": old_key, "new": contact.id})
            finally:
                self._identity_changing = False
                if not self._stopping:
                    await self.start()

    async def queue_text(self, peer: str, text: str) -> None:
        """Persist text before it is eligible for network delivery."""
        settings = self.settings
        text = text.strip()
        if not text or len(text) > MAX_TEXT_SIZE:
            raise ValueError(f"Сообщение должно содержать от 1 до {MAX_TEXT_SIZE} символов")
        peer = (await self._require_peer(peer, resolve_alias=True)).id
        await asyncio.to_thread(
            self.store.save_message,
            Message(
                peer, text=text, mailbox_id=settings.lan_box_id, lan_only=bool(settings.lan_address)
            ),
        )
        self.emit("changed", peer)

    async def queue_file(self, peer: str, path: Path) -> None:
        """Queue a single local file with the same checks as a reviewed selection."""
        generation = self._generation
        selection = await asyncio.to_thread(Selection.inspect, path)
        peer = (await self._require_peer(peer, resolve_alias=True)).id
        await self._queue_selection(peer, selection, generation)

    async def queue_files(self, peer: str, files: tuple[Selection, ...]) -> None:
        """Persist a bounded batch in order, keeping failed items available to retry."""
        if not 1 <= len(files) <= MAX_BATCH:
            raise ValueError(f"Выберите от 1 до {MAX_BATCH} файлов.")
        generation = self._generation
        failed = []
        for item in files:
            if self._stopping:
                return
            try:
                if not self._current_generation(generation):
                    raise ValueError("Настройки изменились. Повторите отправку.")
                await self._queue_selection(peer, item, generation)
            except (ValueError, OSError, sqlite3.Error, CryptoError) as exc:
                reason = (
                    str(exc)
                    if isinstance(exc, ValueError)
                    else "Проверьте доступ к файлу и место на диске."
                )
                failed.append((item, reason))
        self.emit("files_saved", {"peer": peer, "files": files, "failed": failed})

    async def _queue_selection(self, peer: str, selection: Selection, generation: int) -> None:
        data = await asyncio.to_thread(selection.read)
        async with self._settings_lock:
            if not self._current_generation(generation):
                raise ValueError("Настройки изменились. Повторите отправку.")
            await self._require_peer(peer)
            await asyncio.to_thread(self._store_file, peer, selection.path, data, self.settings)
        self.emit("changed", peer)

    def _store_file(self, peer: str, path: Path, data: bytes, settings: NetworkSettings) -> None:
        blob_id = self.store.save_blob(data)
        kind = "image" if preview_kind(path.name) in {"image", "gif"} else "file"
        message = Message(
            peer,
            kind=kind,
            filename=path.name[:240],
            size=len(data),
            blob_id=blob_id,
            mailbox_id=settings.lan_box_id,
            lan_only=bool(settings.lan_address),
        )
        try:
            self.store.save_message(message)
        except Exception:
            self.store.discard_blob(blob_id)
            raise

    async def _require_peer(self, peer: str, *, resolve_alias: bool = False) -> Contact:
        if resolve_alias:
            peer = await asyncio.to_thread(self.store.resolve_peer, peer)
        for contact in await asyncio.to_thread(self.store.contacts):
            if contact.id == peer:
                return contact
        raise ValueError("Сначала добавьте собеседника")

    @property
    def _incoming(self) -> int:
        return len(self._admissions)

    def _release_admission(self, writer: asyncio.StreamWriter) -> None:
        self._admissions.pop(writer, None)

    def _abort_admissions(self) -> None:
        for writer in self._admissions:
            writer.transport.abort()
        self._admissions.clear()

    def _accepted(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, generation: int
    ) -> None:
        if not self._current_generation(generation):
            writer.close()
            return
        address = writer.get_extra_info("peername")
        source = address[0] if address else "unknown"
        if not self.settings.allows_host(source) or (
            self.settings.lan_address
            and not available(self.settings.lan_address, self.settings.lan_prefix)
        ):
            writer.close()
            return
        if self.settings.lan_adapter:
            try:
                windows_lan.pin(
                    writer.get_extra_info("socket"),
                    self.settings.lan_address,
                    self.settings.lan_prefix,
                    self.settings.lan_adapter,
                    source,
                )
            except OSError:
                writer.close()
                return
        same_source = [
            w
            for w in self._admissions
            if (w.get_extra_info("peername") or ("unknown",))[0] == source
        ]
        # Evict the oldest unfinished proof, never an authenticated chat or call.
        # Loopback Tor users share a source, so saturation replaces a pending slot
        # rather than permanently denying every subsequent connection from that IP.
        victim = (
            same_source[0]
            if len(same_source) >= 4
            else (next(iter(self._admissions)) if self._incoming >= 16 else None)
        )
        if victim is not None:
            task = self._admissions.pop(victim)
            victim.transport.abort()
            task.cancel()
        self._admissions[writer] = self._spawn(self._inbound(reader, writer, generation))

    async def _inbound(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, generation: int
    ) -> None:
        try:
            async with asyncio.timeout(12):
                hello = decode_object(await read_frame(reader, HANDSHAKE_LIMIT))
            if hello.get("type") == "voice_connect":
                await self.voice.accept_media(
                    hello, reader, writer, authenticated=lambda: self._release_admission(writer)
                )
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
                    "LAN" if self.settings.lan_address else "Входящее P2P",
                    False,
                    supports_profile="profile-v1" in hello.get("capabilities", []),
                    supports_voice=VOICE_CAPABILITY in hello.get("capabilities", []),
                    permitted=lambda: self._current_generation(generation),
                )
                await link.send({"type": "ready"})
                if cipher.decrypt(await read_frame(reader, HANDSHAKE_LIMIT)) != {"type": "ready"}:
                    raise ValueError("Нет подтверждения ключа сессии")
                self._release_admission(writer)
            await self._run_link(link)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.debug("Rejected or interrupted inbound peer connection", exc_info=True)
        finally:
            self._release_admission(writer)
            await close_stream(writer)

    async def _dial(self, contact: Contact, *, tor: bool) -> None:
        generation = self._generation
        if (
            self._stopping
            or (not tor and self.settings.tor_only)
            or (tor and not self.settings.tor_enabled)
        ):
            raise ConnectionAbortedError("Прямой транспорт запрещён")
        endpoint = contact.tor if tor else self._direct_endpoint(contact)
        if endpoint is None:
            raise OSError("Нет адреса собеседника")
        reader, writer = await self._checked_stream(
            open_tor(endpoint, self.settings) if tor else self._direct_stream(endpoint), generation
        )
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
                    "Tor" if tor else "LAN" if self.settings.lan_address else "Прямое P2P",
                    True,
                    supports_profile="profile-v1" in reply.get("capabilities", []),
                    supports_voice=VOICE_CAPABILITY in reply.get("capabilities", []),
                    permitted=lambda: self._current_generation(generation),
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
            budget = self._budgets.get(peer)
            if budget and budget.blocked_until > time.monotonic():
                await asyncio.sleep(min(5, budget.blocked_until - time.monotonic()))
                continue
            if peer in self.links:
                delay = 1
                await asyncio.sleep(1)
                continue
            contact = await self._require_peer(peer)
            self.emit("peer", {"id": peer, "state": "connecting", "route": ""})
            routes = []
            reason = "В карточке нет доступного адреса. Попросите обновлённую карточку."
            if self._direct_endpoint(contact):
                routes.append(False)
            elif self.settings.lan_address:
                reason = "Попросите карточку из этой локальной сети."
            tor_starting = self.settings.managed_tor and (self._tor is None or not self._tor.ready)
            if contact.tor and self.settings.tor_enabled and not tor_starting:
                routes.append(True)
            elif contact.tor and tor_starting:
                reason = (
                    "Локальный порт занят. Измените TCP-порт в настройках."
                    if self._server is None
                    else "Tor запускается. Ожидаем готовности сети."
                )
            for tor in routes:
                if peer in self.links or self._stopping:
                    break
                try:
                    await self._dial(contact, tor=tor)
                    delay = 1
                except asyncio.CancelledError:
                    raise
                except (ValueError, CryptoError):
                    reason = "Не подтверждён ключ соединения. Проверьте актуальность карточки."
                    logger.debug("Peer authentication failed", exc_info=True)
                except (OSError, TimeoutError):
                    reason = (
                        "Tor не смог подключиться к собеседнику. Убедитесь, что он в сети."
                        if tor
                        else "Нет связи по LAN. Проверьте адрес и разрешение локальной сети в VPN."
                        if self.settings.lan_adapter
                        else "Нет связи по LAN. Проверьте сеть и адрес в карточке."
                        if self.settings.lan_address
                        else "Прямой адрес недоступен через интернет. Нужен входящий порт или Tor."
                    )
                except Exception:
                    logger.debug("Connection attempt failed", exc_info=True)
            if peer not in self.links:
                self.emit("peer", {"id": peer, "state": "offline", "route": "", "reason": reason})
            await asyncio.sleep(delay + secrets.randbelow(500) / 1000)
            delay = min(delay * 2, 20)

    async def _run_link(self, link: Link) -> None:
        if not link.permitted():
            raise ConnectionAbortedError("Соединение устарело")
        self._budgets.setdefault(link.peer, InboundBudget()).consume("connection", 0)
        existing = self.links.get(link.peer)
        if existing:
            # Stable tie-break resolves simultaneous dials while still allowing either peer to dial.
            preferred = self.identity.public_key < link.peer
            if existing.initiator == preferred or link.initiator != preferred:
                return
            await close_stream(existing.writer)
        if not link.permitted():
            raise ConnectionAbortedError("Соединение устарело")
        self.links[link.peer] = link
        self.emit(
            "peer",
            {"id": link.peer, "state": "online", "route": link.route, "voice": link.supports_voice},
        )
        sender = self._spawn(self._send_loop(link))
        try:
            while not self._stopping:
                encrypted = await asyncio.wait_for(read_frame(link.reader), 50)
                if not link.permitted():
                    raise ConnectionAbortedError("Соединение устарело")
                payload = link.cipher.decrypt(encrypted)
                kind = payload.get("type")
                try:
                    budget = self._budgets.setdefault(link.peer, InboundBudget())
                    budget.consume(
                        str(kind),
                        len(encrypted),
                        attachment=(kind == "message" and payload.get("kind") in {"file", "image"}),
                    )
                    if kind == "message":
                        await self._receive(link, payload)
                        self._limit_notices.discard(link.peer)
                except ReceiveLimitError as exc:
                    budget.blocked_until = max(budget.blocked_until, time.monotonic() + 30)
                    if link.peer not in self._limit_notices:
                        self._limit_notices.add(link.peer)
                        self.emit("error", str(exc))
                    raise
                if kind == "message":
                    continue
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
        pacer = self._outgoing_files.setdefault(link.peer, AttachmentPacer())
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
                files_paused = False
                for message in pending:
                    if message.lan_only and link.route != "LAN":
                        continue
                    if time.monotonic() - sent.get(message.id, -100) < 12:
                        continue
                    if message.blob_id and (files_paused or not pacer.available(message.size)):
                        files_paused = True
                        continue
                    try:
                        payload = await asyncio.to_thread(encode_message, self.store, message)
                    except (OSError, CryptoError, ValueError):
                        await asyncio.to_thread(self.store.fail_attachment, message.id)
                        self.emit("changed", link.peer)
                        self.emit("error", "Вложение недоступно. Отправьте файл повторно.")
                        continue
                    await link.send(payload)
                    if message.blob_id:
                        pacer.record(message.size)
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
        message, data = await asyncio.to_thread(decode_message, link.peer, payload)
        if await asyncio.to_thread(self.store.receive, message, data):
            self.emit("received", link.peer)
        await link.send({"type": "ack", "id": message.id})

    async def stop(self) -> None:
        """Stop listener, peer tasks and streams before the profile is closed."""
        self._stopping = True
        self._generation += 1
        if self._mailbox:
            self._mailbox.stop()
            self._mailbox = None
        self._abort_admissions()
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
