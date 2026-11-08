"""Encrypted profile migration, privacy boundaries and pinned-contact presentation."""

import base64
import json
import os
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any

import pytest
from nacl.signing import SigningKey

from easymessage.models import (
    Appearance,
    Contact,
    Endpoint,
    LocalProfile,
    Message,
    NetworkSettings,
    PublicProfile,
)
from easymessage.storage import Store


def test_profile_migration_persistence_and_encryption(tmp_path: Path, avatar_data: str) -> None:
    key = os.urandom(32)
    store = Store(tmp_path, key)
    store.save_settings(NetworkSettings(name="Legacy name"))
    assert store.profile().public.name == "Legacy name"
    original_message = Message("peer", text="history must survive")
    store.save_message(original_message)
    profile = LocalProfile(
        public=PublicProfile(
            name="New name",
            about="private biography marker",
            avatar=avatar_data,
            color="#8dbef3",
            cover="waves",
        ),
        appearance=Appearance(
            theme="midnight", accent="#c3a2ee", font_size=17, compact=True, bubble_style="square"
        ),
        share_details=False,
    )
    store.save_profile(profile)
    assert store.settings().name == "New name"
    store.close()
    for path in tmp_path.rglob("*"):
        if path.is_file():
            raw = path.read_bytes()
            assert b"private biography marker" not in raw
            assert avatar_data.encode() not in raw
    store = Store(tmp_path, key)
    try:
        assert store.profile() == profile
        assert store.messages()[0] == original_message
    finally:
        store.close()


def test_profile_update_preserves_pinned_identity(tmp_path: Path, avatar_data: str) -> None:
    store = Store(tmp_path, os.urandom(32))
    peer = SigningKey.generate().verify_key.encode().hex()
    contact = Contact(peer, "Old name", Endpoint("127.0.0.1", 45820), verified=True)
    store.save_contact(contact)
    profile = PublicProfile(name="New name", about="A few words", avatar=avatar_data)
    try:
        store.update_peer_profile(peer, profile)
        updated = store.contacts()[0]
        assert updated.id == contact.id
        assert updated.direct == contact.direct
        assert updated.verified
        assert updated.profile == profile
        assert updated.name == "New name"
        public_card = json.loads(base64.urlsafe_b64decode(updated.card().split(":", 1)[1] + "==="))
        assert "profile" not in public_card
        assert "avatar" not in public_card
        assert not Contact.parse_card(updated.card()).verified
        with pytest.raises(ValueError, match="неизвестного"):
            store.update_peer_profile("unknown", profile)
    finally:
        store.close()


def test_visibility_never_exposes_local_appearance(avatar_data: str) -> None:
    profile = LocalProfile(
        public=PublicProfile(name="Alice", about="private bio", avatar=avatar_data),
        appearance=Appearance(theme="midnight", font_size=18),
    )
    shared = asdict(profile.shared())
    assert shared["avatar"] == avatar_data
    assert "appearance" not in shared and "share_details" not in shared
    hidden = replace(profile, share_details=False).shared()
    assert hidden == PublicProfile(name="Alice")


def test_delayed_transport_save_cannot_revert_profile_name(tmp_path: Path) -> None:
    store = Store(tmp_path, os.urandom(32))
    old_settings = store.settings()
    try:
        store.save_profile(LocalProfile(public=PublicProfile(name="Fresh name")))
        store.save_settings(old_settings)
        assert store.profile().public.name == "Fresh name"
        assert store.settings().name == "Fresh name"
    finally:
        store.close()


@pytest.mark.parametrize(
    "values",
    [
        {"name": ""},
        {"name": "x" * 81},
        {"about": "x" * 241},
        {"color": "red; background: url(https://tracker.invalid)"},
        {"avatar": "https://tracker.invalid/photo.png"},
        {"cover": "unknown"},
    ],
)
def test_invalid_profile_fields(values: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        PublicProfile.from_dict(values)


def test_corrupted_or_truncated_avatar_rejected(avatar_data: str) -> None:
    raw = bytearray(base64.b64decode(avatar_data))
    raw[-5] ^= 1
    with pytest.raises(ValueError, match="повреждён"):
        PublicProfile(avatar=base64.b64encode(raw).decode())
    with pytest.raises(ValueError):
        PublicProfile(avatar=base64.b64encode(base64.b64decode(avatar_data)[:-10]).decode())
