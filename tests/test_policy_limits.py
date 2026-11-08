"""Security regressions for transport epochs, admission fairness and persistent quotas."""

import asyncio
import hashlib
import os
import socket
import uuid
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, Mock

import pytest
from nacl.signing import SigningKey

from easymessage.crypto import Identity
from easymessage.engine import Messenger
from easymessage.limits import InboundBudget, ReceiveLimitError
from easymessage.models import Contact, Endpoint, Message, NetworkSettings
from easymessage.storage import Store
from easymessage.transport import Stream


def peer(folder: Path) -> tuple[Identity, Store, Messenger]:
    """Create a disposable loopback-only service."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = int(sock.getsockname()[1])
    identity = Identity(SigningKey.generate(), os.urandom(32))
    store = Store(folder, identity.storage_key)
    store.save_settings(NetworkSettings(bind_host="127.0.0.1", port=port))
    return identity, store, Messenger(identity, store, lambda *_: None)


async def until(predicate: Any) -> None:
    """Wait for a real state transition with a finite test deadline."""
    async with asyncio.timeout(8):
        while not predicate():
            await asyncio.sleep(0.02)


async def test_switch_to_tor_only_cancels_started_direct_connection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ai, ast, a = peer(tmp_path / "a")
    bi, bst, b = peer(tmp_path / "b")
    ast.save_contact(Contact(bi.public_key, "B", Endpoint("127.0.0.1", b.settings.port)))
    bst.save_contact(Contact(ai.public_key, "A"))
    entered, release = asyncio.Event(), asyncio.Event()
    connections: list[bool] = []

    async def delayed_connect(endpoint: Endpoint) -> Stream:
        entered.set()
        await release.wait()
        connections.append(True)
        return await asyncio.open_connection(endpoint.host, endpoint.port)

    monkeypatch.setattr("easymessage.engine.open_direct", delayed_connect)
    try:
        await b.start()
        await a.start()
        await asyncio.wait_for(entered.wait(), 3)
        await a.apply_settings(replace(a.settings, tor_only=True))
        await a.queue_text(bi.public_key, "must remain queued under Tor-only")
        release.set()
        await asyncio.sleep(0.15)
        assert a.settings.tor_only and not connections
        assert not a.links and not bst.messages()
        assert ast.pending(bi.public_key)
    finally:
        release.set()
        await a.stop()
        await b.stop()
        ast.close()
        bst.close()


async def test_old_media_connection_cannot_return_after_policy_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, store, service = peer(tmp_path)
    identity = SigningKey.generate().verify_key.encode().hex()
    store.save_contact(Contact(identity, "peer", Endpoint("127.0.0.1", 1234)))
    service.links[identity] = SimpleNamespace(
        route="Прямое P2P", writer=Mock(spec=asyncio.StreamWriter)
    )  # type: ignore[assignment]
    entered, release = asyncio.Event(), asyncio.Event()
    writer = Mock(spec=asyncio.StreamWriter)

    async def delayed_connect(endpoint: Endpoint) -> Stream:
        entered.set()
        await release.wait()
        return asyncio.StreamReader(), writer

    monkeypatch.setattr("easymessage.engine.open_direct", delayed_connect)
    pending = asyncio.create_task(service._open_media(identity))
    try:
        await entered.wait()
        await service.apply_settings(replace(service.settings, tor_only=True))
        release.set()
        with pytest.raises(OSError, match="изменились"):
            await pending
        writer.transport.abort.assert_called_once()
    finally:
        release.set()
        await service.stop()
        await asyncio.gather(pending, return_exceptions=True)
        store.close()


async def test_silent_clients_do_not_exclude_an_authenticated_peer(tmp_path: Path) -> None:
    ai, ast, a = peer(tmp_path / "a")
    bi, bst, b = peer(tmp_path / "b")
    contact = Contact(bi.public_key, "B", Endpoint("127.0.0.1", b.settings.port))
    ast.save_contact(contact)
    bst.save_contact(Contact(ai.public_key, "A"))
    clients: list[Stream] = []
    try:
        await b.start()
        for _ in range(16):
            clients.append(await asyncio.open_connection("127.0.0.1", b.settings.port))
        assert b._incoming <= 4
        a._spawn(a._dial(contact, tor=False))
        await a.queue_text(bi.public_key, "valid peer gets admitted")
        await until(lambda: bool(bst.messages()))
        assert bst.messages()[0].text == "valid peer gets admitted"
        assert b.links[ai.public_key].writer not in b._admissions
        for _ in range(20):
            clients.append(await asyncio.open_connection("127.0.0.1", b.settings.port))
        await a.queue_text(bi.public_key, "authenticated link survives new silent clients")
        await until(lambda: len(bst.messages()) == 2)
        assert b._incoming <= 4
    finally:
        for _, writer in clients:
            writer.close()
        await a.stop()
        await b.stop()
        await asyncio.gather(*(w.wait_closed() for _, w in clients), return_exceptions=True)
        ast.close()
        bst.close()


async def test_stop_closes_an_admission_before_its_coroutine_has_started(tmp_path: Path) -> None:
    _, store, service = peer(tmp_path)
    writer = Mock(spec=asyncio.StreamWriter)
    writer.get_extra_info.return_value = ("127.0.0.1", 12345)
    service._accepted(asyncio.StreamReader(), writer, service._generation)
    try:
        await service.stop()
        writer.transport.abort.assert_called_once()
        assert service._incoming == 0
    finally:
        store.close()


def test_inbox_count_limits_survive_restart_and_allow_other_contacts(tmp_path: Path) -> None:
    key = os.urandom(32)
    store = Store(tmp_path, key)
    settings = replace(store.settings(), inbox_peer_messages=1, inbox_total_messages=2)
    store.save_settings(settings)
    first = Message("A", text="first", outgoing=False)
    assert store.receive(first)
    assert not store.receive(first)  # A lost acknowledgement remains recoverable at the quota.
    with pytest.raises(ReceiveLimitError):
        store.receive(Message("A", text="over peer quota", outgoing=False))
    assert store.receive(Message("B", text="another contact", outgoing=False))
    store.close()
    store = Store(tmp_path, key)
    try:
        with pytest.raises(ReceiveLimitError):
            store.receive(Message("C", text="over total quota", outgoing=False))
        assert len(store.messages()) == 2
        store.save_settings(replace(settings, inbox_peer_messages=2, inbox_total_messages=3))
        assert store.receive(Message("A", text="explicitly raised limit", outgoing=False))
    finally:
        store.close()


def test_attachment_quota_is_checked_before_writing_a_blob(tmp_path: Path) -> None:
    store = Store(tmp_path, os.urandom(32))
    try:
        store.save_settings(replace(store.settings(), inbox_peer_mib=1, inbox_total_mib=2))
        data = b"a" * 800000
        assert store.receive(Message("A", kind="file", size=len(data), outgoing=False), data)
        assert len(list(store.blobs.iterdir())) == 1
        overflow = b"b" * 300000
        with pytest.raises(ReceiveLimitError):
            store.receive(Message("A", kind="file", size=len(overflow), outgoing=False), overflow)
        assert len(list(store.blobs.iterdir())) == 1
        assert store.receive(Message("B", text="other peer still works", outgoing=False))
    finally:
        store.close()


def test_disk_reserve_rejects_incoming_data_without_partial_history(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = Store(tmp_path, os.urandom(32))
    monkeypatch.setattr(
        "easymessage.storage.shutil.disk_usage", lambda _: SimpleNamespace(free=64 * 1024**2)
    )
    try:
        with pytest.raises(ReceiveLimitError, match="64 МиБ"):
            store.receive(Message("peer", text="not committed", outgoing=False))
        assert not store.messages() and not list(store.blobs.iterdir())
    finally:
        store.close()


@pytest.mark.parametrize(
    ("kind", "count", "size", "attachment"),
    [
        ("message", 60, 100, False),
        ("profile", 6, 100, False),
        ("message", 8, 100, True),
        ("message", 2, 12 * 1024**2, True),
    ],
)
def test_rate_limits_expire_and_do_not_affect_other_peers(
    monkeypatch: pytest.MonkeyPatch, kind: str, count: int, size: int, attachment: bool
) -> None:
    clock = [100.0]
    monkeypatch.setattr("easymessage.limits.time.monotonic", lambda: clock[0])
    budget = InboundBudget()
    for _ in range(count):
        budget.consume(kind, size, attachment=attachment)
    with pytest.raises(ReceiveLimitError):
        budget.consume(kind, size, attachment=attachment)
    InboundBudget().consume("message", 100)
    clock[0] += 61
    budget.consume(kind, size, attachment=attachment)


async def test_over_quota_file_is_not_acknowledged_or_left_on_disk(tmp_path: Path) -> None:
    import base64

    _, store, service = peer(tmp_path)
    store.save_settings(replace(store.settings(), inbox_peer_messages=1))
    link = AsyncMock()
    link.peer = "peer"
    try:
        await service._receive(link, {"id": str(uuid.uuid4()), "kind": "text", "text": "first"})
        data = b"file over quota"
        with pytest.raises(ReceiveLimitError):
            await service._receive(
                link,
                {
                    "id": str(uuid.uuid4()),
                    "kind": "file",
                    "filename": "file.bin",
                    "size": len(data),
                    "data": base64.b64encode(data).decode(),
                    "sha256": hashlib.sha256(data).hexdigest(),
                },
            )
        assert link.send.await_count == 1
        assert len(store.messages()) == 1 and not list(store.blobs.iterdir())
    finally:
        await service.stop()
        store.close()


def test_history_pages_and_streaming_search_are_bounded(tmp_path: Path) -> None:
    store = Store(tmp_path, os.urandom(32))
    try:
        for index in range(250):
            store.save_message(Message("peer", text=f"item {index:03}", created=1000.0))
        assert len(store.message_page("peer")) == 100
        assert store.message_page("peer")[0].text == "item 150"
        assert store.message_page("peer", 200)[0].text == "item 000"
        assert len(store.message_page("peer", 200)) == 50
        assert store.message_page("peer", query="item 005")[0].text == "item 005"
        assert store.latest_messages()[0].text == "item 249"
    finally:
        store.close()


def test_outbox_poll_does_not_rescan_incoming_history(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = Store(tmp_path, os.urandom(32))
    try:
        store.receive(Message("peer", text="received", outgoing=False))
        outgoing = Message("peer", text="queued")
        store.save_message(outgoing)
        assert store.pending("peer") == [outgoing]

        def no_scan(*args: Any, **kwargs: Any) -> Any:
            raise AssertionError("Outbox polling must not decrypt the full history again")

        monkeypatch.setattr(store, "_iter_messages", no_scan)
        for _ in range(10):
            store.receive(Message("peer", text="more received data", outgoing=False))
            assert store.pending("peer") == [outgoing]
        assert store.acknowledge("peer", outgoing.id)
        assert not store.pending("peer")
        later = Message("peer", text="another queued message")
        store.save_message(later)
        assert store.pending("peer") == [later]
    finally:
        store.close()
