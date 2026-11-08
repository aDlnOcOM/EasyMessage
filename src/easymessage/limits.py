"""Bounded per-contact input rate independent of transport reconnects."""

import time
from collections import deque


class ReceiveLimitError(ValueError):
    """Incoming data cannot be accepted under the local resource policy."""


class InboundBudget:
    """Apply a rolling one-minute budget before decoding attachments or updating UI."""

    def __init__(self) -> None:
        self.events: deque[tuple[float, str, int, bool]] = deque()
        self.blocked_until = 0.0

    def consume(self, kind: str, size: int, *, attachment: bool = False) -> None:
        """Reserve input capacity, rejecting floods across subsequent connections."""
        now = time.monotonic()
        while self.events and self.events[0][0] <= now - 60:
            self.events.popleft()
        if now < self.blocked_until:
            raise ReceiveLimitError("Слишком много входящих данных. Приём временно ограничен.")
        if (
            len(self.events) >= 300
            or sum(event[2] for event in self.events) + size > 32 * 1024 * 1024
            or kind == "message"
            and sum(event[1] == kind for event in self.events) >= 60
            or kind == "profile"
            and sum(event[1] == kind for event in self.events) >= 6
            or attachment
            and sum(event[3] for event in self.events) >= 8
        ):
            self.blocked_until = max(now + 1, self.events[0][0] + 60) if self.events else now + 60
            raise ReceiveLimitError("Слишком много входящих данных. Приём временно ограничен.")
        self.events.append((now, kind, size, attachment))
