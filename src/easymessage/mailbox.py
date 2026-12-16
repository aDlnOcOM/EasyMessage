"""Bounded store-and-forward delivery between verified contacts on a private LAN."""

import asyncio
import concurrent.futures
import logging
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass
from threading import Event, Thread
from typing import Any

from nacl.exceptions import CryptoError

from easymessage import windows_lan
from easymessage.crypto import Identity
from easymessage.envelope import LIFETIME, Envelope
from easymessage.lan import available
from easymessage.limits import InboundBudget, ReceiveLimitError
from easymessage.mailbox_files import MAX_BYTES, MAX_PACKETS, Folder
from easymessage.messages import decode_message, encode_message
from easymessage.models import Message, NetworkSettings
from easymessage.storage import Store
from easymessage.transport import MAX_FRAME

logger = logging.getLogger(__name__)
INVALID = (CryptoError, ValueError, TypeError, KeyError, AttributeError, OverflowError)
FULL = "Хранилище заполнено. Прямой чат доступен."


@dataclass
class Channel:
    """Keys are specific to one contact, folder and direction."""

    peer: str
    incoming: Envelope
    outgoing: Envelope


async def _storage_io[T](action: Callable[..., T], *args: Any) -> T:
    """Keep slow Windows SMB calls out of the executor used by chat, voice and shutdown."""
    result: concurrent.futures.Future[T] = concurrent.futures.Future()

    def work() -> None:
        if not result.set_running_or_notify_cancel():
            return
        try:
            result.set_result(action(*args))
        except Exception as exc:
            result.set_exception(exc)

    Thread(target=work, daemon=True, name="LAN-storage").start()
    return await asyncio.wrap_future(result)


class Mailbox:
    """Poll asynchronously. Only the transport loop can start a new operation."""

    def __init__(
        self,
        identity: Identity,
        store: Store,
        settings: NetworkSettings,
        emit: Callable[[str, Any], None],
        budgets: dict[str, InboundBudget],
        online: Callable[[str], bool],
    ) -> None:
        self._stopped = Event()
        self.identity = identity
        self.store = store
        self.settings = settings
        self.emit = emit
        self.budgets = budgets
        self.online = online
        self._channels: dict[str, Channel] = {}
        self._folder: Folder | None = None
        self._sent: dict[str, tuple[int, int]] = {}
        self._cursor = 0
        self._outstanding: dict[str, tuple[str, str]] = {}
        self._turn = 0
        self._initialized = False
        self._last_status = ""
        self._notice = ""

    def stop(self) -> None:
        """Cancel publication even when Windows has not finished flushing a temporary file."""
        self._stopped.set()
        if self._folder:
            self._folder.stop.set()

    async def run(self) -> None:
        """Retry disconnected shares without suspending the direct chat or voice loop."""
        try:
            while not self._stopped.is_set():
                try:
                    async with asyncio.timeout(35):
                        status = await self.sync()
                except (OSError, sqlite3.Error):
                    if self._folder:
                        self._folder.stop.set()
                    status = "Папка недоступна. Повторим подключение."
                except ValueError as exc:
                    status = str(exc)
                except Exception:
                    logger.exception("LAN mailbox sync failed")
                    status = "Ошибка хранилища. Проверьте папку."
                if self._stopped.is_set():
                    break
                if status != self._last_status:
                    self._last_status = status
                    self.emit("mailbox", status)
                await asyncio.sleep(4)
        finally:
            self.stop()

    async def _refresh(self) -> None:
        contacts = await asyncio.to_thread(self.store.contacts)
        verified = {
            c.id for c in contacts if c.verified and c.lan and c.id != self.identity.public_key
        }
        self._channels = {k: v for k, v in self._channels.items() if k in verified}
        for peer in verified - self._channels.keys():
            try:
                box_id = self.settings.lan_box_id
                self._channels[peer] = Channel(
                    peer,
                    Envelope(self.identity, peer, box_id, outgoing=False),
                    Envelope(self.identity, peer, box_id, outgoing=True),
                )
            except INVALID:
                self._notice = "Проверьте ключ собеседника."

    async def sync(self) -> str:
        """Perform one bounded round, independently of whether both peers are online."""
        cfg = self.settings
        if self._stopped.is_set():
            raise InterruptedError
        if not cfg.lan_address or cfg.tor_only or not cfg.lan_folder or not cfg.lan_box_id:
            raise ValueError("Хранилище отключено.")
        if not await asyncio.to_thread(available, cfg.lan_address, cfg.lan_prefix):
            raise ValueError("Выбранная локальная сеть недоступна.")
        if cfg.lan_adapter:
            await asyncio.to_thread(
                windows_lan.adapter, cfg.lan_address, cfg.lan_prefix, cfg.lan_adapter
            )
        self._notice = ""
        await self._refresh()
        folder = self._folder = await _storage_io(
            Folder, cfg.lan_folder, cfg.lan_address, cfg.lan_prefix, cfg.lan_box_id, cfg.lan_adapter
        )
        if self._stopped.is_set():
            folder.stop.set()
            raise InterruptedError
        files = await _storage_io(folder.scan)
        self._sent = {name: stamp for name, stamp in self._sent.items() if name in files}
        if self._stopped.is_set():
            raise InterruptedError
        if not self._initialized:
            for channel in self._channels.values():
                for pending in await asyncio.to_thread(self.store.pending, channel.peer):
                    if pending.status == "stored" and pending.mailbox_id == cfg.lan_box_id:
                        name = channel.outgoing.name("message", pending.id)
                        self._outstanding[name] = (channel.peer, pending.id)
            self._initialized = True
        for name, (peer, mid) in list(self._outstanding.items())[:32]:
            record = await asyncio.to_thread(self.store.message, mid)
            if not record or record.peer_id != peer or record.status != "stored":
                if name in files:
                    await _storage_io(folder.remove, name)
                self._outstanding.pop(name, None)
            elif name not in files:
                self._outstanding.pop(name, None)
                await self._mark(record, False)
            else:
                self._outstanding[name] = self._outstanding.pop(name)
        routes = {c.incoming.tag: c for c in self._channels.values()}
        incoming = [n for n in files if n[:32] in routes]
        incoming.sort(key=lambda n: files[n][1])
        offset = self._cursor % max(1, len(incoming))
        volume = 0
        for name in (incoming[offset:] + incoming[:offset])[:32]:
            if volume >= 24 * 1024 * 1024:
                break
            self._cursor += 1
            size = files[name][0]
            if not 0 < size <= MAX_FRAME:
                self._notice = "Пропущен повреждённый пакет."
                continue
            volume += size
            channel = routes[name[:32]]
            try:
                await self._receive(folder, name, channel)
            except ReceiveLimitError as exc:
                self._notice = str(exc)
            except FileNotFoundError:
                continue
            except INVALID:
                self._notice = "Пропущен повреждённый пакет. Проверьте время на обоих ПК."
        channels = list(self._channels.values())
        index = self._turn % max(1, len(channels))
        self._turn += 1
        count, used = len(files), sum(size for size, _ in files.values())
        sent = 0
        for channel in channels[index:] + channels[:index]:
            if self.online(channel.peer):
                continue
            for message in await asyncio.to_thread(self.store.pending, channel.peer):
                if not message.lan_only or message.mailbox_id != cfg.lan_box_id:
                    continue
                name = channel.outgoing.name("message", message.id)
                if time.time() - message.created >= LIFETIME:
                    if name in files:
                        await _storage_io(folder.remove, name)
                    if message.status == "stored":
                        await self._mark(message, False)
                    continue
                stamp = files.get(name)
                if stamp and self._sent.get(name) == stamp:
                    continue
                if sent >= 16 or volume >= 32 * 1024 * 1024:
                    break
                if not stamp and count >= MAX_PACKETS:
                    self._notice = FULL
                    break
                if used - (stamp[0] if stamp else 0) + message.size > MAX_BYTES:
                    self._notice = FULL
                    continue
                sent += 1
                try:
                    body = await asyncio.to_thread(encode_message, self.store, message)
                except (OSError, CryptoError, ValueError):
                    await asyncio.to_thread(self.store.fail_attachment, message.id)
                    self.emit("changed", channel.peer)
                    self._notice = "Вложение недоступно. Отправьте файл повторно."
                    continue
                _, packet = await asyncio.to_thread(channel.outgoing.pack, body, message.created)
                if used + len(packet) - (stamp[0] if stamp else 0) > MAX_BYTES:
                    self._notice = FULL
                    continue
                if self.online(channel.peer):
                    break
                await _storage_io(folder.write, name, packet)
                try:
                    self._sent[name] = await _storage_io(folder.stamp, name)
                except FileNotFoundError:
                    continue
                self._outstanding[name] = (channel.peer, message.id)
                count += int(not stamp)
                used += len(packet) - (stamp[0] if stamp else 0)
                volume += len(packet)
                await self._mark(message, True)
        if self._notice:
            return self._notice
        if not channels:
            return "Папка готова. Обменяйтесь LAN-карточками и сверьте ключи."
        return "Хранилище подключено · " + cfg.lan_box_id[:8].upper()

    async def _mark(self, message: Message, stored: bool) -> None:
        if await asyncio.to_thread(self.store.mark_stored, message.peer_id, message.id, stored):
            self.emit("changed", message.peer_id)

    async def _receive(self, folder: Folder, name: str, channel: Channel) -> None:
        raw = await _storage_io(folder.read, name)
        payload, expired = await asyncio.to_thread(channel.incoming.unpack, name, raw)
        if expired:
            await _storage_io(folder.remove, name)
            return
        peer, kind, mid = channel.peer, payload["type"], payload["id"]
        budget = self.budgets.setdefault(peer, InboundBudget())
        budget.consume(kind, len(raw), attachment=payload.get("kind") in ("file", "image"))
        if kind == "ack":
            if await asyncio.to_thread(
                self.store.acknowledge, peer, mid, mailbox_id=self.settings.lan_box_id
            ):
                self.emit("changed", peer)
        else:
            message, data = await asyncio.to_thread(decode_message, peer, payload)
            message.lan_only = True
            if await asyncio.to_thread(self.store.receive, message, data):
                self.emit("received", peer)
            ack, packet = await asyncio.to_thread(channel.outgoing.pack, {"type": "ack", "id": mid})
            await _storage_io(folder.write, ack, packet)
        await _storage_io(folder.remove, name)
