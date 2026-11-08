"""Qt/asyncio boundary: networking stays on its own event-loop thread."""

import asyncio
import concurrent.futures
import logging
import threading
from collections import deque
from collections.abc import Coroutine
from typing import Any

from PySide6.QtCore import QObject, Signal

from easymessage.crypto import Identity
from easymessage.engine import Messenger
from easymessage.storage import Store

logger = logging.getLogger(__name__)


class Bridge(QObject):
    """Forward domain events safely to Qt and submit work without blocking the UI."""

    domain_event = Signal(str, object)

    def __init__(self, identity: Identity, store: Store) -> None:
        super().__init__()
        self.loop = asyncio.new_event_loop()
        self._closing = False
        self._audio_lock = threading.Lock()
        self._audio_packets: deque[tuple[str, bytes]] = deque(maxlen=8)
        self._audio_call_id: str | None = None
        self.engine = Messenger(identity, store, self._receive)
        self.engine.voice.can_send_audio = self._audio_permitted
        self._worker = threading.Thread(target=self._run, name="easymessage-network", daemon=True)

    def _receive(self, kind: str, data: Any) -> None:
        if kind == "voice_packet":
            call = self.engine.voice.current
            with self._audio_lock:
                if call is not None:
                    self._audio_packets.append((call.id, data))
            return
        if kind == "call" and data.get("state") == "ended":
            with self._audio_lock:
                self._audio_packets.clear()
        self.domain_event.emit(kind, data)

    def take_voice_packets(self) -> list[bytes]:
        """Drain a bounded mailbox; audio never builds up in Qt's general event queue."""
        with self._audio_lock:
            packets = [
                packet for call_id, packet in self._audio_packets if call_id == self._audio_call_id
            ]
            self._audio_packets.clear()
            return packets

    def set_audio_call(self, call_id: str | None) -> None:
        """Grant or revoke the UI's audio lease and discard packets from another call."""
        with self._audio_lock:
            self._audio_call_id = call_id
            self._audio_packets.clear()

    def _queue_voice_packet(self, call_id: str, packet: bytes) -> None:
        call = self.engine.voice.current
        if call is not None and call.id == call_id and self._audio_permitted(call_id):
            self.engine.voice.queue_packet(packet)

    def _audio_permitted(self, call_id: str) -> bool:
        with self._audio_lock:
            return self._audio_call_id == call_id and not self._closing

    def send_voice_packet(self, packet: bytes) -> None:
        """Hand an encoded frame to the bounded media queue without spawning per-frame futures."""
        if not self._closing and self._worker.is_alive():
            with self._audio_lock:
                call_id = self._audio_call_id
            if call_id is not None:
                self.loop.call_soon_threadsafe(self._queue_voice_packet, call_id, packet)

    def _run(self) -> None:
        asyncio.set_event_loop(self.loop)
        self.loop.run_forever()
        tasks = asyncio.all_tasks(self.loop)
        for task in tasks:
            task.cancel()
        self.loop.run_until_complete(asyncio.gather(*tasks, return_exceptions=True))
        self.loop.run_until_complete(self.loop.shutdown_asyncgens())
        self.loop.run_until_complete(self.loop.shutdown_default_executor())
        self.loop.close()

    def start(self) -> None:
        """Launch the service after the UI has connected its event handlers."""
        self._worker.start()
        self.submit(self.engine.start())

    def submit(
        self,
        coroutine: Coroutine[Any, Any, Any],
        *,
        completion: tuple[str, dict[str, Any]] | None = None,
    ) -> None:
        """Schedule an action and surface actionable failures through Qt events."""
        if self._closing:
            coroutine.close()
            return
        future = asyncio.run_coroutine_threadsafe(coroutine, self.loop)

        def completed(result: concurrent.futures.Future[Any]) -> None:
            success = False
            try:
                result.result()
                success = True
            except (ValueError, OSError) as exc:
                self.domain_event.emit("error", str(exc))
            except concurrent.futures.CancelledError:
                pass
            except Exception:
                logger.exception("Background action failed")
                self.domain_event.emit("error", "Не удалось выполнить действие. Повторите попытку.")
            finally:
                if completion is not None and not self._closing:
                    kind, data = completion
                    self.domain_event.emit(kind, {**data, "success": success})

        future.add_done_callback(completed)

    def stop(self) -> bool:
        """Gracefully stop all networking before the database is closed."""
        if not self._worker.is_alive():
            return True
        if not self._closing:
            self._closing = True
            future = asyncio.run_coroutine_threadsafe(self.engine.stop(), self.loop)
            try:
                future.result(timeout=8)
            except (TimeoutError, concurrent.futures.CancelledError):
                logger.warning("Timed out waiting for network shutdown")
            finally:
                self.loop.call_soon_threadsafe(self.loop.stop)
        self._worker.join(timeout=10)
        return not self._worker.is_alive()
