"""Qt/asyncio boundary: networking stays on its own event-loop thread."""

import asyncio
import concurrent.futures
import logging
import threading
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
        self.engine = Messenger(identity, store, self.domain_event.emit)
        self._worker = threading.Thread(target=self._run, name="easymessage-network", daemon=True)

    def _run(self) -> None:
        asyncio.set_event_loop(self.loop)
        self.loop.run_forever()
        self.loop.run_until_complete(self.loop.shutdown_asyncgens())
        self.loop.run_until_complete(self.loop.shutdown_default_executor())
        self.loop.close()

    def start(self) -> None:
        """Launch the service after the UI has connected its event handlers."""
        self._worker.start()
        self.submit(self.engine.start())

    def submit(self, coroutine: Coroutine[Any, Any, Any]) -> None:
        """Schedule an action and surface actionable failures through Qt events."""
        future = asyncio.run_coroutine_threadsafe(coroutine, self.loop)

        def completed(result: concurrent.futures.Future[Any]) -> None:
            try:
                result.result()
            except (ValueError, OSError) as exc:
                self.domain_event.emit("error", str(exc))
            except concurrent.futures.CancelledError:
                pass
            except Exception:
                logger.exception("Background action failed")
                self.domain_event.emit("error", "Не удалось выполнить действие. Повторите попытку.")

        future.add_done_callback(completed)

    def stop(self) -> None:
        """Gracefully stop all networking before the database is closed."""
        if not self._worker.is_alive():
            return
        future = asyncio.run_coroutine_threadsafe(self.engine.stop(), self.loop)
        try:
            future.result(timeout=8)
        except (TimeoutError, concurrent.futures.CancelledError):
            logger.warning("Timed out waiting for network shutdown")
        self.loop.call_soon_threadsafe(self.loop.stop)
        self._worker.join(timeout=10)
