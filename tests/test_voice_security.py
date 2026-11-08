"""Media token authentication, independent keys and replay rejection."""

import asyncio
import os
import uuid
from typing import Any
from unittest.mock import Mock

import pytest
from nacl.exceptions import CryptoError

from easymessage.crypto import SessionCipher
from easymessage.voice import Call, VoiceService, media_cipher, proof


def test_media_keys_are_directional_and_bound_to_both_challenges() -> None:
    key = os.urandom(32)
    hello, reply = {"nonce": os.urandom(32).hex()}, {"nonce": os.urandom(32).hex()}
    a = media_cipher(key, hello, reply, initiator=True)
    b = media_cipher(key, hello, reply, initiator=False)
    packet = a.encrypt({"audio": "private"})
    assert b.decrypt(packet) == {"audio": "private"}
    with pytest.raises(ValueError):
        b.decrypt(packet)
    with pytest.raises(CryptoError):
        a.decrypt(packet)
    another = media_cipher(key, hello, {"nonce": os.urandom(32).hex()}, initiator=False)
    with pytest.raises(CryptoError):
        another.decrypt(packet)
    assert proof(key, b"hello", hello) != proof(key, b"reply", hello)


async def test_audio_lease_is_rechecked_after_waiting_for_the_writer() -> None:
    async def send(peer: str, data: dict[str, Any]) -> None:
        return None

    async def connect(peer: str) -> Any:
        raise AssertionError("No connection needed")

    service = VoiceService(send, connect, lambda *_: None)
    call = service.current = Call("peer", str(uuid.uuid4()), os.urandom(32), False, "active")
    writer = Mock(spec=asyncio.StreamWriter)
    lock = asyncio.Lock()
    await lock.acquire()
    pending = asyncio.create_task(
        service._send_media(
            call,
            writer,
            SessionCipher(os.urandom(32), os.urandom(32)),
            lock,
            {"type": "audio", "data": "buffered before hangup"},
        )
    )
    await asyncio.sleep(0)
    service.can_send_audio = lambda _: False
    lock.release()
    await pending
    writer.write.assert_not_called()
    assert call.dropped == 1
    await service.stop()


async def test_media_before_consent_or_with_wrong_token_is_rejected() -> None:
    async def send(peer: str, data: dict[str, Any]) -> None:
        return None

    async def connect(peer: str) -> Any:
        raise AssertionError("No media connection before consent")

    service = VoiceService(send, connect, lambda *_: None)
    call = service.current = Call("peer", str(uuid.uuid4()), os.urandom(32), True, "incoming")
    call.media_dialer = False
    hello = {"type": "voice_connect", "id": call.id, "nonce": os.urandom(32).hex()}
    hello["proof"] = proof(call.secret, b"hello", hello)
    writer = Mock(spec=asyncio.StreamWriter)
    with pytest.raises(ValueError, match="не ожидается"):
        await service.accept_media(hello, asyncio.StreamReader(), writer)
    assert call.writer is None
    call.state = "connecting"
    hello["proof"] = "00" * 32
    with pytest.raises(ValueError, match="Неверное"):
        await service.accept_media(hello, asyncio.StreamReader(), writer)
    assert call.writer is None
    await service.stop()


async def test_congestion_queue_is_bounded_and_calls_do_not_overlap() -> None:
    async def send(peer: str, data: dict[str, Any]) -> None:
        return None

    async def connect(peer: str) -> Any:
        raise AssertionError("Unexpected connect")

    service = VoiceService(send, connect, lambda *_: None)
    await service.invite("peer")
    with pytest.raises(ValueError, match="текущий звонок"):
        await service.invite("other")
    assert service.current is not None
    service.current.state = "active"
    for _ in range(200):
        service.queue_packet(b"frame")
    assert service.current.packets.qsize() == 3
    assert service.current.dropped == 197
    await service.set_muted(True)
    service.queue_packet(b"must not leave while muted")
    assert service.current.packets.empty()
    await service.stop()
    assert service.current is None


async def test_cancelling_call_during_busy_control_channel_never_sends_late_invite() -> None:
    entered, released = asyncio.Event(), asyncio.Event()
    sent: list[str] = []

    async def send(peer: str, data: dict[str, Any]) -> None:
        if data["type"] == "call_invite":
            entered.set()
            await released.wait()
        sent.append(data["type"])

    async def connect(peer: str) -> Any:
        raise AssertionError("Cancelled call must not establish media")

    service = VoiceService(send, connect, lambda *_: None)
    invite = asyncio.create_task(service.invite("peer"))
    await entered.wait()
    await service.hangup()
    with pytest.raises(asyncio.CancelledError):
        await invite
    released.set()
    await asyncio.sleep(0)
    assert "call_invite" not in sent
    assert service.current is None
    await service.stop()


async def test_late_media_handshake_cannot_reactivate_ended_call() -> None:
    async def send(peer: str, data: dict[str, Any]) -> None:
        return None

    async def connect(peer: str) -> Any:
        raise AssertionError("Unexpected dial")

    events: list[str] = []
    service = VoiceService(send, connect, lambda kind, _: events.append(kind))
    ended = Call("peer", str(uuid.uuid4()), os.urandom(32), True, "connecting")
    cipher = media_cipher(ended.secret, {"nonce": "old"}, {"nonce": "old"}, initiator=False)
    await service._media(ended, asyncio.StreamReader(), Mock(spec=asyncio.StreamWriter), cipher)
    assert not events
    assert service.current is None
