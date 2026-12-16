"""LAN selection, privacy boundaries and real sockets on the selected interface."""

import asyncio
import os
import socket
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from nacl.signing import SigningKey

from easymessage import windows_lan
from easymessage.crypto import Identity
from easymessage.engine import Messenger
from easymessage.lan import interfaces, local_interface, same_lan
from easymessage.mailbox_files import probe
from easymessage.models import Contact, Endpoint, NetworkSettings
from easymessage.storage import Store


def test_lan_cards_isolate_routes() -> None:
    key = SigningKey.generate().verify_key.encode().hex()
    saved = NetworkSettings(
        advertised_host="example.org",
        onion_host="a" * 56 + ".onion",
        managed_tor=True,
        lan_address="192.168.4.7",
        lan_prefix=24,
    )
    active = saved.active()
    assert not active.tor_enabled and not active.managed_tor and not active.onion_host
    assert active.bind_host == saved.lan_address
    lan = Contact.parse_card(saved.invitation(key).card())
    assert lan.lan == Endpoint(saved.lan_address, saved.port)
    assert not lan.direct and not lan.tor
    normal = replace(saved, lan_address="", lan_prefix=0).invitation(key)
    lan.preserve_routes(normal)
    assert lan.direct == normal.direct and lan.tor == normal.tor
    normal.preserve_routes(lan)
    assert normal.lan == lan.lan
    with pytest.raises(ValueError, match="Только Tor"):
        replace(saved, tor_only=True, bind_host="127.0.0.1").validate()


@pytest.mark.parametrize(
    "target",
    [
        "192.168.5.3",
        "192.168.4.0",
        "192.168.4.255",
        "10.0.0.1",
        "1.1.1.1",
        "localhost",
        "::1",
        "example.com",
        "127.0.0.1",
    ],
)
def test_lan_denies_other_routes(target: str) -> None:
    assert not same_lan("192.168.4.7", 24, target)
    assert same_lan("192.168.4.7", 24, "192.168.4.9")
    with pytest.raises(ValueError):
        local_interface("192.168.4.7", 8)


async def test_lan_prevents_external_dial(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    identity = Identity(SigningKey.generate(), os.urandom(32))
    store = Store(tmp_path, identity.storage_key)
    store.save_settings(NetworkSettings(lan_address="192.168.2.4", lan_prefix=24))
    engine = Messenger(identity, store, lambda *_: None)
    peer = Contact("aa" * 32, "Б", Endpoint("example.org", 80), Endpoint("a" * 56 + ".onion", 123))
    dial = AsyncMock()
    monkeypatch.setattr(asyncio, "open_connection", dial)
    try:
        for tor in (True, False):
            with pytest.raises(OSError):
                await engine._dial(peer, tor=tor)
        dial.assert_not_called()
    finally:
        await engine.stop()
        store.close()


async def test_lan_queue_does_not_escape_after_switch(tmp_path: Path) -> None:
    identity = Identity(SigningKey.generate(), os.urandom(32))
    store = Store(tmp_path, identity.storage_key)
    peer = "aa" * 32
    store.save_contact(Contact(peer, "Б", Endpoint("example.org", 80)))
    store.save_settings(NetworkSettings(lan_address="192.168.1.2", lan_prefix=24))
    service = Messenger(identity, store, lambda *_: None)
    try:
        await service.queue_text(peer, "local only")
        service.settings = NetworkSettings()
        await service.queue_text(peer, "ordinary")
        link = SimpleNamespace(peer=peer, route="Tor", supports_profile=False, send=AsyncMock())
        worker = asyncio.create_task(service._send_loop(link))
        async with asyncio.timeout(5):
            while not link.send.await_count:
                await asyncio.sleep(0.01)
        worker.cancel()
        await asyncio.gather(worker, return_exceptions=True)
        bodies = [call.args[0].get("text") for call in link.send.await_args_list]
        assert "ordinary" in bodies and "local only" not in bodies
    finally:
        await service.stop()
        store.close()


async def test_mailbox_with_non_overlapping_clients(tmp_path: Path) -> None:
    if not interfaces():
        pytest.skip("No active private IPv4 interface")
    _, address, prefix = interfaces()[0]
    shared = tmp_path / "shared"
    shared.mkdir()
    box = probe(str(shared), address, prefix)
    identities = [Identity(SigningKey.generate(), os.urandom(32)) for _ in range(2)]
    ports = []
    with socket.socket() as first, socket.socket() as second:
        for sock in (first, second):
            sock.bind((address, 0))
            ports.append(sock.getsockname()[1])
    for stage, index in enumerate((0, 1, 0)):
        ident, other = identities[index], identities[1 - index]
        store = Store(tmp_path / str(index), ident.storage_key)
        cfg = NetworkSettings(
            lan_address=address,
            lan_prefix=prefix,
            port=ports[index],
            lan_folder=str(shared),
            lan_box_id=box,
        )
        store.save_settings(cfg)
        card = replace(cfg, port=ports[1 - index]).invitation(other.public_key)
        store.save_contact(replace(card, verified=True))
        synced = asyncio.Event()

        def report(kind: str, data: object, signal: asyncio.Event = synced) -> None:
            if kind == "mailbox":
                signal.set()

        client = Messenger(ident, store, report)
        try:
            if stage == 0:
                await client.queue_text(other.public_key, "never online together")
            await client.start()
            await asyncio.wait_for(synced.wait(), 14)
            history = store.messages()
            assert history[0].status == ("stored" if stage == 0 else "delivered")
            assert history[0].text == "never online together" and not client.links
            assert len(list(shared.rglob("*.em1"))) == (0 if stage == 2 else 1)
        finally:
            await client.stop()
            store.close()


@pytest.mark.parametrize("pinned", [False, True])
async def test_two_lan_clients(tmp_path: Path, pinned: bool) -> None:
    guid = ""
    for _, address, prefix in interfaces():
        if pinned:
            try:
                _, guid = windows_lan.adapter(address, prefix)
            except OSError:
                continue
        break
    else:
        pytest.skip("No matching active private IPv4 adapter")
    peers = []
    try:
        for name in ("alice", "bob"):
            identity = Identity(SigningKey.generate(), os.urandom(32))
            store = Store(tmp_path / name, identity.storage_key)
            with socket.socket() as tcp:
                tcp.bind((address, 0))
                port = tcp.getsockname()[1]
            settings = NetworkSettings(
                lan_address=address,
                lan_prefix=prefix,
                port=port,
                managed_tor=True,
                lan_adapter=guid,
            )
            store.save_settings(settings)
            node = Messenger(identity, store, lambda *_: None)
            peers.append(node)
            await node.start()
            assert node._server and not node._tor
        alice, bob = peers
        for client, other in ((alice, bob), (bob, alice)):
            client.store.save_contact(other.settings.invitation(other.identity.public_key))
            await client.refresh_contacts()
        await alice.queue_text(bob.identity.public_key, "в локальной сети")
        async with asyncio.timeout(12):
            while alice.store.pending(bob.identity.public_key):
                await asyncio.sleep(0.05)
        assert bob.store.messages()[0].text == "в локальной сети"
        assert alice.links[bob.identity.public_key].route == "LAN"
        if pinned:
            for client in peers:
                link = next(iter(client.links.values()))
                sock = link.writer.get_extra_info("socket")
                assert (
                    sock.getsockopt(socket.IPPROTO_IP, windows_lan.IP_UNICAST_IF)
                    == windows_lan.adapter(address, prefix, guid)[0]
                )
    finally:
        for peer in peers:
            await peer.stop()
            peer.store.close()
