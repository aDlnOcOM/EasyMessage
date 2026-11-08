"""Consent-gated call signalling and a separate authenticated E2EE media stream."""

import asyncio
import base64
import contextlib
import hashlib
import hmac
import secrets
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from easymessage.audio import MAX_OPUS_PACKET
from easymessage.crypto import SessionCipher
from easymessage.models import canonical, decode_object
from easymessage.transport import Stream, close_stream, read_frame, write_frame

VOICE_CAPABILITY = "voice-opus-v1"
CODEC = "opus/48000/mono/20"
SIGNALS = {"call_invite", "call_accept", "call_reject", "call_end", "call_mute"}
DOMAIN = b"EasyMessage/voice/1/"
MEDIA_LIMIT = 4096
SendSignal = Callable[[str, dict[str, Any]], Awaitable[None]]
OpenMedia = Callable[[str], Awaitable[Stream]]
Emit = Callable[[str, Any], None]


def proof(secret: bytes, role: bytes, body: dict[str, Any]) -> str:
    """Bind media establishment to a one-call secret delivered through E2EE signalling."""
    return hmac.new(secret, DOMAIN + role + canonical(body), hashlib.sha256).hexdigest()


def media_cipher(
    secret: bytes, hello: dict[str, Any], reply: dict[str, Any], *, initiator: bool
) -> SessionCipher:
    """Derive fresh directional media keys from the secret and both random challenges."""
    digest = hashlib.sha256(canonical([hello, reply])).digest()
    forward = hashlib.blake2b(DOMAIN + b"caller" + digest, key=secret, digest_size=32).digest()
    backward = hashlib.blake2b(DOMAIN + b"callee" + digest, key=secret, digest_size=32).digest()
    return SessionCipher(forward, backward) if initiator else SessionCipher(backward, forward)


@dataclass
class Call:
    """Ephemeral one-call state; secrets and audio are never persisted."""

    peer: str
    id: str
    secret: bytes
    incoming: bool
    state: str
    writer: asyncio.StreamWriter | None = None
    packets: asyncio.Queue[tuple[bytes, int]] = field(default_factory=lambda: asyncio.Queue(3))
    deadline: asyncio.Task[Any] | None = None
    dial: asyncio.Task[Any] | None = None
    sender: asyncio.Task[Any] | None = None
    signalling: asyncio.Task[Any] | None = None
    dropped: int = 0
    received: int = 0
    rtt_ms: float = 0
    jitter_ms: float = 0
    started: float = 0
    remote_muted: bool = False
    local_muted: bool = False
    media_dialer: bool = True


class VoiceService:
    """One-to-one calls with explicit consent, bounded latency and fail-closed teardown."""

    def __init__(
        self,
        send: SendSignal,
        open_media: OpenMedia,
        emit: Emit,
        initiates_media: Callable[[str], bool] | None = None,
    ) -> None:
        self.send_signal = send
        self.open_media = open_media
        self.emit = emit
        self.initiates_media = initiates_media or (lambda _: True)
        self.current: Call | None = None
        self._tasks: set[asyncio.Task[Any]] = set()
        self._stopped = False
        self.can_send_audio: Callable[[str], bool] = lambda _: True

    def _spawn(self, coroutine: Any) -> asyncio.Task[Any]:
        task = asyncio.create_task(coroutine)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return task

    def _state(self, call: Call, state: str, reason: str = "") -> None:
        call.state = state
        self.emit(
            "call",
            {
                "peer": call.peer,
                "id": call.id,
                "state": state,
                "incoming": call.incoming,
                "reason": reason,
                "remote_muted": call.remote_muted,
            },
        )

    async def invite(self, peer: str) -> None:
        """Ring an online compatible peer without opening either microphone."""
        if self._stopped:
            raise ValueError("Приложение завершает работу")
        if self.current:
            raise ValueError("Сначала завершите текущий звонок")
        call = Call(peer, str(uuid.uuid4()), secrets.token_bytes(32), False, "outgoing")
        call.media_dialer = self.initiates_media(peer)
        self.current = call
        self._state(call, "outgoing")
        call.deadline = self._spawn(self._timeout(call))
        try:
            call.signalling = self._spawn(
                self.send_signal(
                    peer,
                    {
                        "type": "call_invite",
                        "id": call.id,
                        "token": call.secret.hex(),
                        "codec": CODEC,
                        "dialer": "caller" if call.media_dialer else "callee",
                    },
                )
            )
            await call.signalling
        except BaseException:
            if self.current is call:
                await self._finish("connection_lost", notify=False)
            raise

    async def receive_signal(self, peer: str, data: dict[str, Any]) -> None:
        """Handle control messages only after the chat transport authenticated the peer."""
        if self._stopped:
            return
        kind = data["type"]
        call_id = str(uuid.UUID(data["id"]))
        if kind == "call_invite":
            secret = bytes.fromhex(data["token"])
            if len(secret) != 32 or data.get("codec") != CODEC:
                raise ValueError("Несовместимый аудиоформат звонка")
            if self.current:
                await self.send_signal(
                    peer, {"type": "call_reject", "id": call_id, "reason": "busy"}
                )
                return
            incoming = self.current = Call(peer, call_id, secret, True, "incoming")
            if data.get("dialer", "caller") not in {"caller", "callee"}:
                self.current = None
                raise ValueError("Некорректное направление медиаканала")
            incoming.media_dialer = data.get("dialer", "caller") == "callee"
            self._state(incoming, "incoming")
            incoming.deadline = self._spawn(self._timeout(incoming))
            return
        call = self.current
        if not call or call.id != call_id or call.peer != peer:
            return  # Late control packets must not affect another peer or a newer call.
        if kind == "call_accept" and not call.incoming and call.state == "outgoing":
            self._state(call, "connecting")
            if call.media_dialer:
                call.dial = self._spawn(self._connect(call))
        elif kind in {"call_reject", "call_end"}:
            reason = str(data.get("reason", "ended"))
            await self._finish(
                reason
                if reason
                in {"busy", "declined", "ended", "timeout", "connection_lost", "audio_unavailable"}
                else "ended",
                notify=False,
            )
        elif kind == "call_mute":
            call.remote_muted = data.get("muted") is True
            self._state(call, call.state)

    async def accept(self, call_id: str | None = None) -> None:
        """Consent to the current incoming call; capture still waits for authenticated media."""
        call = self.current
        if call_id is not None and (call is None or call.id != call_id):
            return
        if not call or not call.incoming or call.state != "incoming":
            raise ValueError("Входящий звонок уже завершён")
        self._state(call, "connecting")
        await self.send_signal(call.peer, {"type": "call_accept", "id": call.id})
        if self.current is call and call.media_dialer:
            call.dial = self._spawn(self._connect(call))

    async def hangup(self, reason: str = "ended", *, call_id: str | None = None) -> None:
        """End or decline a call and release every media resource."""
        if call_id is not None and (self.current is None or self.current.id != call_id):
            return
        await self._finish(reason, notify=True)

    async def set_muted(self, muted: bool, *, call_id: str | None = None) -> None:
        """Share only the mute indicator, never local processing preferences."""
        if call := self.current:
            if call_id is not None and call.id != call_id:
                return
            call.local_muted = muted
            if muted:
                while not call.packets.empty():
                    call.packets.get_nowait()
            await self.send_signal(call.peer, {"type": "call_mute", "id": call.id, "muted": muted})

    async def peer_disconnected(self, peer: str) -> None:
        """Stop capture promptly when the authenticated control connection is lost."""
        if self.current and self.current.peer == peer:
            await self._finish("connection_lost", notify=False)

    async def _timeout(self, call: Call) -> None:
        await asyncio.sleep(45)
        if self.current is call and call.state != "active":
            await self._finish("timeout", notify=True)

    async def _connect(self, call: Call) -> None:
        writer: asyncio.StreamWriter | None = None
        try:
            reader, writer = await self.open_media(call.peer)
            if self.current is not call:
                return
            call.writer = writer
            async with asyncio.timeout(30):
                hello = {"type": "voice_connect", "id": call.id, "nonce": secrets.token_hex(32)}
                hello["proof"] = proof(call.secret, b"hello", hello)
                await write_frame(writer, canonical(hello))
                reply = decode_object(await read_frame(reader, MEDIA_LIMIT))
                signed = {key: value for key, value in reply.items() if key != "proof"}
                if (
                    reply.get("id") != call.id
                    or reply.get("hello_hash") != hashlib.sha256(canonical(hello)).hexdigest()
                    or len(bytes.fromhex(reply["nonce"])) != 32
                ):
                    raise ValueError("Некорректный ответ медиаканала")
                if not hmac.compare_digest(proof(call.secret, b"reply", signed), reply["proof"]):
                    raise ValueError("Медиаканал не аутентифицирован")
                cipher = media_cipher(call.secret, hello, reply, initiator=True)
                await write_frame(writer, cipher.encrypt({"type": "ready"}))
                if cipher.decrypt(await read_frame(reader, MEDIA_LIMIT)) != {"type": "ready"}:
                    raise ValueError("Нет подтверждения ключей медиаканала")
            await self._media(call, reader, writer, cipher)
        except asyncio.CancelledError:
            raise
        except Exception:
            if self.current is call:
                await self._finish("connection_lost", notify=True)
        finally:
            if writer:
                await close_stream(writer)

    async def accept_media(
        self,
        hello: dict[str, Any],
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        authenticated: Callable[[], None] | None = None,
    ) -> None:
        """Accept exactly one media stream after local consent and token authentication."""
        call = self.current
        if (
            not call
            or call.media_dialer
            or call.state != "connecting"
            or call.writer
            or hello.get("id") != call.id
        ):
            raise ValueError("Медиаканал не ожидается")
        signed = {key: value for key, value in hello.items() if key != "proof"}
        if len(bytes.fromhex(hello["nonce"])) != 32 or not hmac.compare_digest(
            proof(call.secret, b"hello", signed), hello["proof"]
        ):
            raise ValueError("Неверное подтверждение медиаканала")
        call.writer = writer
        try:
            async with asyncio.timeout(30):
                reply = {
                    "id": call.id,
                    "nonce": secrets.token_hex(32),
                    "hello_hash": hashlib.sha256(canonical(hello)).hexdigest(),
                }
                reply["proof"] = proof(call.secret, b"reply", reply)
                await write_frame(writer, canonical(reply))
                cipher = media_cipher(call.secret, hello, reply, initiator=False)
                await write_frame(writer, cipher.encrypt({"type": "ready"}))
                if cipher.decrypt(await read_frame(reader, MEDIA_LIMIT)) != {"type": "ready"}:
                    raise ValueError("Нет подтверждения ключей медиаканала")
            if authenticated:
                authenticated()
            await self._media(call, reader, writer, cipher)
        finally:
            if self.current is call:
                await self._finish("connection_lost", notify=True)

    def queue_packet(self, packet: bytes) -> None:
        """Queue live audio only for an active, consented call; drop old frames on congestion."""
        call = self.current
        if (
            not call
            or call.state != "active"
            or call.local_muted
            or not 1 <= len(packet) <= MAX_OPUS_PACKET
        ):
            return
        if call.packets.full():
            call.packets.get_nowait()
            call.dropped += 1
        call.packets.put_nowait((packet, int(time.monotonic() * 1000)))

    async def _send_media(
        self,
        call: Call,
        writer: asyncio.StreamWriter,
        cipher: SessionCipher,
        lock: asyncio.Lock,
        payload: dict[str, Any],
    ) -> None:
        async with lock, asyncio.timeout(2):
            if self.current is not call or call.state != "active":
                raise ConnectionAbortedError("Звонок завершён")
            if payload.get("type") == "audio" and not self.can_send_audio(call.id):
                call.dropped += 1
                return
            await write_frame(writer, cipher.encrypt(payload))

    async def _media(
        self,
        call: Call,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        cipher: SessionCipher,
    ) -> None:
        if self.current is not call or call.state != "connecting":
            return  # A late handshake must never reactivate capture after hangup.
        lock = asyncio.Lock()

        async def send(payload: dict[str, Any]) -> None:
            await self._send_media(call, writer, cipher, lock, payload)

        call.started = time.monotonic()
        if call.deadline:
            call.deadline.cancel()
        self._state(call, "active")
        call.sender = self._spawn(self._send_audio(call, send))
        last_arrival, last_timestamp = 0.0, 0
        baseline: float | None = None
        try:
            while self.current is call:
                payload = cipher.decrypt(
                    await asyncio.wait_for(read_frame(reader, MEDIA_LIMIT), 10)
                )
                if self.current is not call:
                    break
                kind = payload.get("type")
                if kind == "audio":
                    encoded, stamp = payload["data"], payload["timestamp"]
                    if (
                        not isinstance(encoded, str)
                        or len(encoded) > 1700
                        or type(stamp) is not int
                        or stamp < 0
                    ):
                        raise ValueError("Некорректный аудиопакет")
                    packet = base64.b64decode(encoded, validate=True)
                    if not 1 <= len(packet) <= MAX_OPUS_PACKET:
                        raise ValueError("Слишком большой аудиопакет")
                    now = time.monotonic()
                    transit = now - stamp / 1000
                    baseline = transit if baseline is None else min(baseline, transit)
                    if last_arrival:
                        deviation = abs((now - last_arrival) * 1000 - (stamp - last_timestamp))
                        call.jitter_ms += (deviation - call.jitter_ms) / 16
                    last_arrival, last_timestamp = now, stamp
                    if transit - baseline > 0.6:
                        call.dropped += 1
                        continue
                    call.received += 1
                    self.emit("voice_packet", packet)
                elif kind == "ping":
                    await send({"type": "pong", "tick": payload["tick"]})
                elif kind == "pong":
                    tick = payload.get("tick")
                    if isinstance(tick, (int, float)) and 0 <= time.monotonic() - tick < 30:
                        call.rtt_ms = (time.monotonic() - tick) * 1000
                else:
                    raise ValueError("Неизвестный медиапакет")
        finally:
            if self.current is call:
                await self._finish("connection_lost", notify=True)

    async def _send_audio(
        self, call: Call, send: Callable[[dict[str, Any]], Awaitable[None]]
    ) -> None:
        last_ping = 0.0
        try:
            while self.current is call:
                try:
                    packet, timestamp = await asyncio.wait_for(call.packets.get(), 0.25)
                except TimeoutError:
                    packet, timestamp = b"", 0
                if packet and not call.local_muted:
                    if int(time.monotonic() * 1000) - timestamp > 150:
                        call.dropped += 1
                    else:
                        await send(
                            {
                                "type": "audio",
                                "timestamp": timestamp,
                                "data": base64.b64encode(packet).decode(),
                            }
                        )
                if time.monotonic() - last_ping >= 1:
                    last_ping = time.monotonic()
                    await send({"type": "ping", "tick": last_ping})
                    self.emit(
                        "call_stats",
                        {
                            "rtt_ms": call.rtt_ms,
                            "jitter_ms": call.jitter_ms,
                            "dropped": call.dropped,
                            "received": call.received,
                        },
                    )
        except asyncio.CancelledError:
            raise
        except Exception:
            if self.current is call:
                await self._finish("connection_lost", notify=True)

    async def _finish(self, reason: str, *, notify: bool) -> None:
        call, self.current = self.current, None
        if call is None:
            return
        self._state(call, "ended", reason)
        task = asyncio.current_task()
        pending = [
            item
            for item in (call.deadline, call.dial, call.sender, call.signalling)
            if item and item is not task and not item.done()
        ]
        for item in pending:
            item.cancel()
        if call.writer:
            await close_stream(call.writer)
        if notify:
            with contextlib.suppress(OSError, ValueError, TimeoutError):
                await asyncio.wait_for(
                    self.send_signal(
                        call.peer, {"type": "call_end", "id": call.id, "reason": reason}
                    ),
                    2,
                )
        await asyncio.gather(*pending, return_exceptions=True)

    async def stop(self) -> None:
        """Release call secrets, pending invites, sockets and workers on application shutdown."""
        self._stopped = True
        await self._finish("ended", notify=False)
        tasks = list(self._tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
