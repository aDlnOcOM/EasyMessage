"""Native UI actions preserve drafts, queue messages and require explicit key verification."""

import asyncio
import os
import socket
import sqlite3
import threading
import time
import uuid
from collections.abc import Callable, Coroutine, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, Mock

import pytest
from nacl.signing import SigningKey
from PySide6.QtCore import QCoreApplication, QEvent, QObject, QPoint, Qt, QTimer, Signal
from PySide6.QtGui import QImage
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QFileDialog, QPushButton

from easymessage.app import seed_demo
from easymessage.attachments import Selection
from easymessage.crypto import Identity
from easymessage.models import Contact, Message, NetworkSettings
from easymessage.storage import Store
from easymessage.ui.attachments import DropArea
from easymessage.ui.cards import ConfirmContactKeyDialog, MyCardDialog
from easymessage.ui.dialogs import ContactDialog, VerifyDialog
from easymessage.ui.file_dialog import choose_file
from easymessage.ui.profile_editor import ProfileEditor
from easymessage.ui.profile_widgets import AvatarCropDialog, normalize_avatar, read_avatar_source
from easymessage.ui.theme import STYLESHEET
from easymessage.ui.window import MainWindow


@pytest.fixture(scope="module")
def app() -> QApplication:
    """Create one headless Qt application for actual widget interactions."""
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    instance = QApplication.instance() or QApplication([])
    assert isinstance(instance, QApplication)
    instance.setStyleSheet(STYLESHEET)
    return instance


@pytest.fixture
def window(app: QApplication, tmp_path: Path) -> Iterator[MainWindow]:
    """Open a network-disabled window backed by the real encrypted store."""
    identity = Identity(SigningKey.generate(), os.urandom(32))
    store = Store(tmp_path, identity.storage_key)
    for name in ("Алиса", "Боб"):
        store.save_contact(Contact(SigningKey.generate().verify_key.encode().hex(), name))
    widget = MainWindow(identity, store, demo=True)
    widget.show()
    app.processEvents()
    yield widget
    widget.close()
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    app.processEvents()


def test_send_search_and_drafts(window: MainWindow, app: QApplication) -> None:
    window.contact_list.setCurrentRow(0)
    first = window.peer
    window.composer.setPlainText("draft for first peer")
    window.contact_list.setCurrentRow(1)
    window.composer.setPlainText("draft for second peer")
    window.contact_list.setCurrentRow(0)
    assert window.composer.toPlainText() == "draft for first peer"
    QTest.keyClick(window.composer, Qt.Key.Key_Return)
    app.processEvents()
    assert window.composer.toPlainText() == ""
    assert window.store.messages(first)[0].text == "draft for first peer"
    assert window.store.messages(first)[0].status == "queued"
    window.message_search.setText("not-found")
    assert window.message_layout.count() == 3  # Two spacers and the empty-result label.
    window.search.setText("нет такого собеседника")
    assert all(window.contact_list.item(i).isHidden() for i in range(2))


def test_key_verification_requires_manual_comparison(window: MainWindow) -> None:
    contact = next(iter(window.contacts.values()))
    dialog = VerifyDialog(window.identity.public_key, contact, window)
    confirm_button = dialog.findChild(QPushButton)
    assert confirm_button is not None and not confirm_button.isEnabled()
    dialog.confirm.setChecked(True)
    assert confirm_button.isEnabled()
    assert not contact.verified  # Merely opening the dialog never changes trust.


def test_contact_key_replacement_requires_a_fresh_confirmation(window: MainWindow) -> None:
    old = next(iter(window.contacts.values()))
    new = Contact(SigningKey.generate().verify_key.encode().hex(), old.name)
    dialog = ConfirmContactKeyDialog(old, new, window)
    assert not dialog.apply.isEnabled()
    assert window.store.contacts()[0].id != new.id
    dialog.confirm.setChecked(True)
    assert dialog.apply.isEnabled()
    dialog.reject()
    assert new.id not in {item.id for item in window.store.contacts()}


def test_own_card_cannot_export_an_unroutable_invitation(window: MainWindow) -> None:
    dialog = MyCardDialog(window.identity.public_key, NetworkSettings(), parent=window)
    QApplication.clipboard().setText("not replaced on invalid card")
    assert not dialog.copy.isEnabled()
    dialog.copy_card()
    assert QApplication.clipboard().text() == "not replaced on invalid card"
    dialog.set_card(window.identity.public_key, NetworkSettings(onion_host="a" * 56 + ".onion"))
    assert dialog.copy.isEnabled()
    dialog.copy_card()
    card = Contact.parse_card(QApplication.clipboard().text())
    assert card.id == window.identity.public_key and card.tor is not None
    dialog.set_busy(True)
    assert not dialog.copy.isEnabled() and not dialog.rotate.isEnabled()
    dialog.reject()
    assert dialog.busy
    dialog.set_busy(False)
    dialog.reject()


def test_old_own_card_is_not_imported_as_another_person(window: MainWindow) -> None:
    old_key = SigningKey.generate().verify_key.encode().hex()
    dialog = ContactDialog(window.identity.public_key, window, retired_keys=(old_key,))
    dialog.card.setPlainText(Contact(old_key, "old self").card())
    dialog.import_card()
    assert dialog.result() == 0 and "ваша карточка" in dialog.error.text()


def test_identity_refresh_preserves_contacts_and_composer(window: MainWindow) -> None:
    window.contact_list.setCurrentRow(0)
    window.composer.setPlainText("draft before key change")
    before = window.store.contacts()
    replacement = Identity(
        SigningKey.generate(), window.identity.storage_key, (window.identity.public_key,)
    )
    window._event("identity", replacement)
    assert window.identity is replacement
    assert window.store.contacts() == before
    assert window.composer.toPlainText() == "draft before key change"


def test_file_picker_keeps_timers_running_and_cancel_does_nothing(window: MainWindow) -> None:
    chosen: list[Path] = []
    dialog = choose_file(window, "Выбрать файл", chosen.append)
    assert dialog.parent() is window
    assert not dialog.testOption(QFileDialog.Option.DontUseNativeDialog)
    assert not QApplication.testAttribute(Qt.ApplicationAttribute.AA_DontUseNativeDialogs)
    ticks: list[bool] = []
    timer = QTimer(window)
    timer.setInterval(10)
    timer.timeout.connect(lambda: ticks.append(True))
    timer.start()
    QTest.qWait(70)
    timer.stop()
    assert ticks and dialog.isVisible()
    dialog.reject()
    assert chosen == []


def test_file_picker_returns_only_confirmed_local_file(window: MainWindow, tmp_path: Path) -> None:
    path = tmp_path / "chosen.png"
    path.write_bytes(b"image bytes are validated after selection")
    chosen: list[Path] = []
    dialog = choose_file(window, "Фото профиля", chosen.append)
    dialog.selectFile(str(path))
    assert chosen == []
    dialog.accept()
    assert chosen == [path]


@pytest.mark.parametrize("accept", [False, True])
def test_save_picker_decrypts_only_after_confirmation(
    window: MainWindow, tmp_path: Path, accept: bool
) -> None:
    from easymessage.models import Message

    data = b"private attachment"
    message = Message(
        "peer", kind="file", filename="attachment.txt", blob_id=window.store.save_blob(data)
    )
    destination = tmp_path / "plaintext.txt"
    window.save_attachment(message)
    dialog = window.findChild(QFileDialog)
    assert dialog is not None
    assert dialog.acceptMode() == QFileDialog.AcceptMode.AcceptSave
    assert not dialog.testOption(QFileDialog.Option.DontConfirmOverwrite)
    dialog.selectFile(str(destination))
    assert not destination.exists()
    if accept:
        dialog.accept()
        assert destination.read_bytes() == data
    else:
        dialog.reject()
        assert not destination.exists()


def test_multiple_picker_returns_confirmed_files_only(
    window: MainWindow, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from PySide6.QtCore import QUrl

    paths = [tmp_path / "one.txt", tmp_path / "two.md"]
    results: list[list[Path]] = []
    dialog = choose_file(window, "Прикрепить", results.append, multiple=True)
    assert dialog.fileMode() == QFileDialog.FileMode.ExistingFiles
    urls = [QUrl.fromLocalFile(str(path)) for path in paths]
    monkeypatch.setattr(dialog, "selectedUrls", lambda: urls)
    dialog.finished.emit(QFileDialog.DialogCode.Accepted)
    assert results == [paths]
    dialog.hide()


def test_attachment_picker_keeps_original_recipient(
    window: MainWindow, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    callbacks: list[Callable[[list[Path]], None]] = []

    def open_picker(
        parent: object, title: str, selected: Callable[[list[Path]], None], *, multiple: bool
    ) -> None:
        assert multiple
        callbacks.append(selected)

    def submit(coroutine: Coroutine[Any, Any, Any]) -> None:
        asyncio.run(coroutine)

    queue_files = AsyncMock()
    window.contact_list.setCurrentRow(0)
    original_peer = window.peer
    monkeypatch.setattr("easymessage.ui.window.choose_file", open_picker)
    monkeypatch.setattr(
        window,
        "bridge",
        SimpleNamespace(
            engine=SimpleNamespace(queue_files=queue_files),
            submit=submit,
        ),
    )
    window.attach_file()
    window.contact_list.setCurrentRow(1)
    path = tmp_path / "file.txt"
    path.write_bytes(b"original")
    callbacks[0]([path])
    queue_files.assert_not_awaited()
    assert window._review
    window._review.send.click()
    queue_files.assert_awaited_once_with(original_peer, (Selection.inspect(path),))


def test_drop_into_chat_preserves_draft_and_requires_review(
    window: MainWindow, tmp_path: Path, app: QApplication
) -> None:
    from PySide6.QtCore import QMimeData, QPointF, QUrl
    from PySide6.QtGui import QDragEnterEvent, QDropEvent

    window.contact_list.setCurrentRow(0)
    window.composer.setPlainText("unsent text")
    path = tmp_path / "file.md"
    path.write_bytes(b"# Local file")
    mime = QMimeData()
    mime.setUrls([QUrl.fromLocalFile(str(path))])
    args = (
        QPointF(10, 10),
        Qt.DropAction.CopyAction,
        mime,
        Qt.MouseButton.LeftButton,
        Qt.KeyboardModifier.NoModifier,
    )
    area = window.findChild(DropArea)
    assert area and area.acceptDrops() and not window.composer.viewport().acceptDrops()
    enter = QDragEnterEvent(*args)
    app.sendEvent(area, enter)
    assert enter.isAccepted() and area.hint.isVisible()
    drop = QDropEvent(*args)
    app.sendEvent(area, drop)
    assert drop.isAccepted() and window._review and window._review.isVisible()
    assert [item.path for item in window._review.items] == [path]
    window._review.reject()
    assert window.composer.toPlainText() == "unsent text"
    assert not window.store.messages() and not window._review


def test_preview_reauthenticates_and_never_saves_plaintext(window: MainWindow) -> None:
    window.contact_list.setCurrentRow(0)
    data = b"# Private message"
    blob = window.store.save_blob(data)
    message = Message(window.peer, kind="file", filename="note.md", blob_id=blob, size=len(data))
    window.store.save_message(message)
    before = set(window.store.folder.rglob("*"))
    bubble = window._bubble(message)
    next(b for b in bubble.findChildren(QPushButton) if b.text() == "Просмотр").click()
    assert window._preview and window._preview.isVisible()
    window._preview.close()
    assert not window._preview and before == set(window.store.folder.rglob("*"))
    (window.store.blobs / blob).write_bytes(b"invalid")
    window.preview_attachment(message)
    assert not window._preview and window.toast.isVisible()
    bubble.deleteLater()


def test_avatar_picker_loads_photo_only_after_selection(
    window: MainWindow, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    editor = ProfileEditor(window.store.profile(), window.identity.public_key, window)
    loaded: list[Path] = []
    monkeypatch.setattr(editor, "load_avatar", loaded.append)
    editor.choose_avatar()
    dialog = editor.findChild(QFileDialog)
    assert dialog is not None
    assert "*.webp" in dialog.nameFilters()[0]
    assert loaded == []
    path = tmp_path / "avatar.png"
    path.write_bytes(b"chosen photo")
    dialog.selectFile(str(path))
    dialog.accept()
    assert loaded == [path]
    editor.reject()


def test_import_card_rejects_self_and_bad_data(window: MainWindow) -> None:
    dialog = ContactDialog(window.identity.public_key, window)
    own = Contact(window.identity.public_key, "Я")
    dialog.card.setPlainText(own.card())
    dialog.import_card()
    assert dialog.result() == 0
    assert "ваша карточка" in dialog.error.text()
    dialog.card.setPlainText("easymessage:W10")  # JSON array rather than a card object.
    dialog.import_card()
    assert dialog.result() == 0


def test_tor_only_settings_require_loopback() -> None:
    settings = NetworkSettings(tor_only=True)
    with pytest.raises(ValueError, match="127.0.0.1"):
        settings.validate()
    settings.bind_host = "127.0.0.1"
    settings.validate()


def test_demo_image_decodes(app: QApplication, tmp_path: Path) -> None:
    store = Store(tmp_path, os.urandom(32))
    try:
        seed_demo(store)
        image = next(m for m in store.messages() if m.kind == "image")
        assert not QImage.fromData(store.read_blob(image.blob_id)).isNull()
    finally:
        store.close()


def test_live_window_network_bridge_starts_and_stops(app: QApplication, tmp_path: Path) -> None:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    identity = Identity(SigningKey.generate(), os.urandom(32))
    store = Store(tmp_path, identity.storage_key)
    store.save_settings(NetworkSettings(bind_host="127.0.0.1", port=port))
    window = MainWindow(identity, store)
    window.show()
    try:
        deadline = time.monotonic() + 5
        while "Локальный узел" not in window.status_label.text() and time.monotonic() < deadline:
            QTest.qWait(20)
        assert "Локальный узел" in window.status_label.text()
    finally:
        window.close()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    assert window.bridge is not None
    assert not window.bridge._worker.is_alive()


@pytest.mark.parametrize("fail", [False, True])
def test_send_clears_draft_only_after_commit(
    app: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail: bool
) -> None:
    identity = Identity(SigningKey.generate(), os.urandom(32))
    store = Store(tmp_path, identity.storage_key)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    store.save_settings(NetworkSettings(bind_host="127.0.0.1", port=port))
    contact = Contact(SigningKey.generate().verify_key.encode().hex(), "peer")
    store.save_contact(contact)
    widget = MainWindow(identity, store)
    widget.contact_list.setCurrentRow(0)
    if fail:

        def fail_save(message: object) -> None:
            raise sqlite3.OperationalError("disk full")

        monkeypatch.setattr(store, "save_message", fail_save)
    try:
        widget.composer.setPlainText("unsaved draft")
        widget.send_text()
        widget.send_text()  # Repeated Enter must not create another queued record.
        assert widget.composer.toPlainText() == "unsaved draft"
        assert not widget.send_button.isEnabled()
        deadline = time.monotonic() + 5
        while widget._pending_texts and time.monotonic() < deadline:
            QTest.qWait(20)
        assert not widget._pending_texts
        assert widget.composer.toPlainText() == ("unsaved draft" if fail else "")
        assert len(store.messages()) == (0 if fail else 1)
    finally:
        widget.close()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)


def test_completion_preserves_newer_draft_and_another_peer(window: MainWindow) -> None:
    window.contact_list.setCurrentRow(0)
    first = window.peer
    window.composer.setPlainText("edited while saving")
    window._event("text_saved", {"peer": first, "text": "sent", "success": True})
    assert window.composer.toPlainText() == "edited while saving"
    window.contact_list.setCurrentRow(1)
    window.composer.setPlainText("another peer draft")
    window._event("text_saved", {"peer": first, "text": "edited while saving", "success": True})
    assert window.composer.toPlainText() == "another peer draft"
    assert first not in window.drafts


def test_close_destroys_audio_runtime_in_the_gui_thread(app: QApplication, tmp_path: Path) -> None:
    identity = Identity(SigningKey.generate(), os.urandom(32))
    store = Store(tmp_path, identity.storage_key)
    widget = MainWindow(identity, store, demo=True)
    destroyed: list[int] = []
    gui_thread = threading.get_ident()
    widget.audio.destroyed.connect(lambda *_: destroyed.append(threading.get_ident()))
    assert widget.audio.parent() is widget
    widget.close()
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    assert destroyed == [gui_thread]


def test_history_update_preserves_reading_position(window: MainWindow, app: QApplication) -> None:
    from easymessage.models import Message

    window.contact_list.setCurrentRow(0)
    assert window.peer
    for index in range(35):
        window.store.save_message(Message(window.peer, text=f"message {index}"))
    window._event("changed", window.peer)
    scroll = window.message_scroll.verticalScrollBar()
    deadline = time.monotonic() + 3
    while (
        not scroll.maximum() or scroll.value() != scroll.maximum()
    ) and time.monotonic() < deadline:
        QTest.qWait(20)
    assert scroll.maximum() > 0
    scroll.setValue(80)
    window._event("changed", window.peer)
    QTest.qWait(300)
    assert scroll.value() == 80


def test_queued_active_event_cannot_restart_capture_after_local_hangup(
    window: MainWindow, app: QApplication, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Events(QObject):
        event = Signal(str, object)

    started: list[str] = []
    leases: list[str | None] = []

    def start(mode: str) -> None:
        started.append(mode)
        window.audio.mode = mode

    def submit(coroutine: Coroutine[Any, Any, Any]) -> None:
        coroutine.close()  # The network hangup is deliberately delayed.

    monkeypatch.setattr(window.audio, "start", start)
    monkeypatch.setattr(
        window,
        "bridge",
        SimpleNamespace(
            engine=SimpleNamespace(voice=SimpleNamespace(hangup=AsyncMock())),
            submit=submit,
            set_audio_call=leases.append,
        ),
    )
    events = Events()
    events.event.connect(window._event, Qt.ConnectionType.QueuedConnection)
    call = {"id": str(uuid.uuid4()), "peer": "peer", "state": "outgoing", "incoming": False}
    window._event("call", call)
    window._event("call", {**call, "state": "connecting"})
    events.event.emit("call", {**call, "state": "active"})
    window.hangup_call()
    app.processEvents()
    assert started == [] and window.audio.mode == "idle"
    assert window.call_data is None and leases[-1] is None
    newer = {**call, "id": str(uuid.uuid4())}
    window._event("call", newer)
    window._event("call", {**newer, "state": "active"})
    assert started == ["call"] and window.audio.mode == "call"
    window._event("call", {**call, "state": "ended"})
    assert (
        window.audio.mode == "call" and window.call_data and window.call_data["id"] == newer["id"]
    )


def test_old_audio_packets_cannot_enter_a_new_call(window: MainWindow) -> None:
    from easymessage.ui.bridge import Bridge
    from easymessage.voice import Call

    bridge = Bridge(window.identity, window.store)
    old_id, new_id = str(uuid.uuid4()), str(uuid.uuid4())
    try:
        bridge.engine.voice.current = Call("peer", old_id, os.urandom(32), False, "active")
        bridge.set_audio_call(old_id)
        bridge._receive("voice_packet", b"old audio")
        bridge.set_audio_call(new_id)
        assert bridge.take_voice_packets() == []
        bridge.engine.voice.current = Call("peer", new_id, os.urandom(32), False, "active")
        bridge._queue_voice_packet(old_id, b"stale captured audio")
        assert bridge.engine.voice.current.packets.empty()
        bridge._queue_voice_packet(new_id, b"current audio")
        assert bridge.engine.voice.current.packets.qsize() == 1
        bridge.set_audio_call(None)
        bridge._queue_voice_packet(new_id, b"captured before local cancellation")
        assert bridge.engine.voice.current.packets.qsize() == 1
    finally:
        bridge.loop.close()


def test_history_updates_are_coalesced(window: MainWindow, monkeypatch: pytest.MonkeyPatch) -> None:
    refreshed: list[bool] = []
    monkeypatch.setattr(window, "_refresh_contacts", lambda: refreshed.append(True))
    for _ in range(20):
        window._event("changed", None)
    assert not refreshed
    QTest.qWait(200)
    assert refreshed == [True]


def test_history_paging_keeps_widget_count_bounded(window: MainWindow) -> None:
    from easymessage.models import Message

    window.contact_list.setCurrentRow(0)
    assert window.peer
    for index in range(250):
        window.store.save_message(Message(window.peer, text=f"item {index:03}"))
    window._render_messages()
    assert window.message_layout.count() < 110
    assert window.older_messages.isEnabled()
    window._change_page(100)
    assert window._history_offset == 100 and window.message_layout.count() < 110
    generation = window._render_generation
    window._event("received", window.peer)
    QTest.qWait(200)
    assert window._history_offset == 100 and window._render_generation == generation
    window.message_search.setText("item 005")
    assert window._history_offset == 0
    assert len(window.store.message_page(window.peer, query="item 005")) == 1


def test_failed_live_device_change_reports_audio_fault(
    window: MainWindow, monkeypatch: pytest.MonkeyPatch
) -> None:
    from dataclasses import replace

    def fail_start(mode: str, *, muted: bool = False, deafened: bool = False) -> None:
        raise ValueError("device disconnected")

    monkeypatch.setattr(window.audio, "start", fail_start)
    window.audio.mode = "call"
    with pytest.raises(ValueError, match="disconnected"):
        window.audio.configure(replace(window.audio.settings, input_device="missing"))
    assert window.audio.mode == "idle"
    assert window.toast.text() == "device disconnected"


def test_profile_editor_cancel_and_save(
    window: MainWindow, app: QApplication, avatar_data: str
) -> None:
    original = window.store.profile()
    original_style = app.styleSheet()
    window.contact_list.setCurrentRow(0)
    window.composer.setPlainText("unsent draft")
    editor = ProfileEditor(original, window.identity.public_key, window)
    editor.name_input.setText("Алексей")
    editor.about_input.setPlainText("Draft biography")
    editor.accent_input.set_color("#8dbef3")
    editor.theme_input.setCurrentIndex(1)
    assert window.store.profile() == original
    assert app.styleSheet() == original_style
    editor.reject()
    assert window.store.profile() == original
    editor = ProfileEditor(original, window.identity.public_key, window)
    editor.name_input.setText("Алексей")
    editor.about_input.setPlainText("Saved biography")
    editor.avatar_data = avatar_data
    editor.accent_input.set_color("#8dbef3")
    editor.compact_input.setChecked(True)
    editor.font_input.setValue(18)
    editor.theme_input.setCurrentIndex(2)
    editor.bubble_input.setCurrentIndex(2)
    editor.save()
    assert editor.result() == 1
    window.save_profile(editor.profile)
    assert window.store.profile().public.avatar == avatar_data
    assert window.store.profile().public.about == "Saved biography"
    assert "#8dbef3" in app.styleSheet()
    assert "#19191d" in app.styleSheet()
    assert "border-radius: 3px" in app.styleSheet()
    assert window.composer.toPlainText() == "unsent draft"
    assert window.contact_list.item(0).sizeHint().height() == 72
    assert window.composer.height() == 48
    editor = ProfileEditor(window.store.profile(), window.identity.public_key, window)
    editor.remove_avatar()
    editor.reset_appearance()
    assert editor.collect().public.avatar == ""
    assert window.store.profile().public.avatar == avatar_data  # Draft removal is cancellable.


def test_profile_editor_limits_and_no_markup(window: MainWindow) -> None:
    editor = ProfileEditor(window.store.profile(), window.identity.public_key, window)
    editor.about_input.setPlainText("x" * 241)
    assert not editor.save_button.isEnabled()
    editor.save()
    assert editor.result() == 0
    editor.about_input.setPlainText("<img src='https://tracker.invalid/image'>")
    assert editor.save_button.isEnabled()
    editor.save()
    assert editor.profile.public.about.startswith("<img")  # Rendered as plain text by the card.


def test_avatar_crop_and_metadata_removal(app: QApplication, tmp_path: Path) -> None:
    import base64

    from easymessage.models import validate_avatar

    source = QImage(800, 400, QImage.Format.Format_RGB32)
    source.fill(Qt.GlobalColor.green)
    source.setText("private GPS", "private-marker")
    path = tmp_path / "private-file-name.png"
    source.save(str(path))
    decoded = read_avatar_source(path)
    crop = AvatarCropDialog(decoded)
    crop.show()
    app.processEvents()
    crop.zoom.setValue(200)
    QTest.mousePress(crop.canvas, Qt.MouseButton.LeftButton, pos=QPoint(160, 160))
    QTest.mouseMove(crop.canvas, QPoint(200, 160))
    QTest.mouseRelease(crop.canvas, Qt.MouseButton.LeftButton, pos=QPoint(200, 160))
    assert crop.canvas.offset.x() != 0
    crop.rotate()
    assert crop.canvas.image.width() == 400
    assert crop.zoom.value() == 100
    crop.use_photo()
    validate_avatar(crop.result_avatar)
    result = QImage.fromData(base64.b64decode(crop.result_avatar))
    assert result.width() == result.height() == 192
    assert not result.textKeys()
    assert b"private-marker" not in base64.b64decode(crop.result_avatar)
    assert normalize_avatar(source)
    bad = tmp_path / "bad.png"
    bad.write_text("<svg></svg>")
    with pytest.raises(ValueError):
        read_avatar_source(bad)


def test_audio_dialog_does_not_capture_on_open_and_cancel_restores_settings(
    window: MainWindow,
) -> None:
    from easymessage.ui.audio_dialog import AudioDialog

    original = window.audio.settings
    dialog = AudioDialog(window.audio, window)
    assert window.audio.mode == "idle"
    assert window.audio.source is None
    dialog.gain.setValue(175)
    dialog.noise.setCurrentIndex(2)
    assert window.audio.settings.input_gain == 175
    assert window.store.audio_settings().input_gain == 100
    dialog.reject()
    assert window.audio.settings == original
    assert window.audio.source is None
    dialog = AudioDialog(window.audio, window)
    dialog.gain.setValue(140)
    dialog.save()
    window.store.save_audio_settings(dialog.settings)
    assert window.store.audio_settings().input_gain == 140
    assert window.audio.source is None


def test_microphone_test_requires_explicit_action(
    window: MainWindow, monkeypatch: pytest.MonkeyPatch
) -> None:
    from easymessage.ui.audio_dialog import AudioDialog

    started: list[str] = []

    def start(mode: str) -> None:
        started.append(mode)
        window.audio.mode = mode

    monkeypatch.setattr(window.audio, "start", start)
    transmitted: list[bytes] = []
    window.audio.packet.connect(transmitted.append)
    dialog = AudioDialog(window.audio, window)
    assert not started
    QTest.mouseClick(dialog.test_button, Qt.MouseButton.LeftButton)
    assert started == ["test"]
    assert not transmitted
    dialog.reject()
    assert window.audio.mode == "idle"


def test_hard_mute_releases_capture_and_ptt_releases_on_focus_loss(
    window: MainWindow, monkeypatch: pytest.MonkeyPatch
) -> None:
    from PySide6.QtCore import QEvent
    from PySide6.QtGui import QKeyEvent

    from easymessage.audio import AudioSettings

    stopped: list[bool] = []
    opened: list[bool] = []

    class Source:
        def stop(self) -> None:
            stopped.append(True)

        def deleteLater(self) -> None:
            return None

    window.audio.mode = "call"
    window.audio.source = Source()  # type: ignore[assignment]
    monkeypatch.setattr(window.audio, "_open_input", lambda: opened.append(True))
    window.audio.set_muted(True)
    assert stopped == [True] and window.audio.source is None
    window.audio.set_muted(False)
    assert opened == [True]
    window.audio.settings = AudioSettings(push_to_talk=True)
    press = QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_F8, Qt.KeyboardModifier.NoModifier)
    window.audio.eventFilter(window, press)
    assert window.audio.ptt_pressed
    window.audio.eventFilter(window, QEvent(QEvent.Type.ApplicationDeactivate))
    assert not window.audio.ptt_pressed
    restarted: list[dict[str, bool]] = []

    def restart(mode: str, *, muted: bool = False, deafened: bool = False) -> None:
        restarted.append({"muted": muted, "deafened": deafened})

    monkeypatch.setattr(window.audio, "start", restart)
    window.audio.muted = True
    from dataclasses import replace

    window.audio.configure(replace(window.audio.settings, input_device="another-device"))
    assert restarted == [{"muted": True, "deafened": False}]


def test_audio_rate_and_device_format_conversion(app: QApplication) -> None:
    import numpy as np
    from PySide6.QtMultimedia import QAudioFormat

    from easymessage.ui.audio_runtime import RateConverter, pack_device, unpack_device

    converter = RateConverter(44100, 48000)
    source = np.linspace(-0.5, 0.5, 4410)
    chunks = np.concatenate([converter.convert(source[i : i + 441]) for i in range(0, 4410, 441)])
    assert abs(len(chunks) - 4800) <= 2
    assert np.diff(chunks).max() < 0.001
    fmt = QAudioFormat()
    fmt.setSampleRate(48000)
    fmt.setChannelCount(2)
    fmt.setSampleFormat(QAudioFormat.SampleFormat.Int16)
    recovered = unpack_device(pack_device(source, fmt), fmt)
    assert np.max(np.abs(recovered - source)) < 0.0001


def test_call_start_accepts_success_enums_returned_by_real_qt(
    window: MainWindow, monkeypatch: pytest.MonkeyPatch
) -> None:
    from PySide6.QtCore import QBuffer, QIODevice
    from PySide6.QtMultimedia import QAudioFormat, QAudioSink, QAudioSource

    import easymessage.ui.audio_runtime as hardware

    fmt = QAudioFormat()
    fmt.setSampleRate(48000)
    fmt.setChannelCount(1)
    fmt.setSampleFormat(QAudioFormat.SampleFormat.Int16)
    # Constructors do not open hardware. Read the actual binding's enum types;
    # old QAudio constants have the same values but compare unequal in Qt 6.12.
    real_sink, real_source = QAudioSink(fmt, window), QAudioSource(fmt, window)
    sink, source = Mock(spec=QAudioSink), Mock(spec=QAudioSource)
    sink.error.return_value = real_sink.error()
    source.error.return_value = real_source.error()
    output_io, input_io = QBuffer(window), QBuffer(window)
    output_io.open(QIODevice.OpenModeFlag.ReadWrite)
    input_io.open(QIODevice.OpenModeFlag.ReadWrite)
    sink.start.return_value, source.start.return_value = output_io, input_io
    monkeypatch.setattr(hardware, "select_device", lambda *args, **kwargs: object())
    monkeypatch.setattr(window.audio, "_format", lambda _: fmt)
    monkeypatch.setattr(hardware, "QAudioSink", lambda *args: sink)
    monkeypatch.setattr(hardware, "QAudioSource", lambda *args: source)
    window.audio.start("call")
    assert window.audio.mode == "call"
    assert window.audio.output_io is output_io and window.audio.input_io is input_io
    assert window.audio.codec is not None
    window.audio.stop()
    sink.stop.assert_called_once()
    source.stop.assert_called_once()


def test_real_qt_device_error_releases_call_capture_and_playback(window: MainWindow) -> None:
    from PySide6.QtMultimedia import QAudioSink, QAudioSource, QtAudio

    class States(QObject):
        changed = Signal(object)

    sink, source = Mock(spec=QAudioSink), Mock(spec=QAudioSource)
    sink.error.return_value = QtAudio.Error.IOError
    sink.state.return_value = QtAudio.State.StoppedState
    source.error.return_value = QtAudio.Error.NoError
    source.state.return_value = QtAudio.State.ActiveState
    window.audio.sink, window.audio.source = sink, source
    window.audio.mode = "call"
    faults: list[str] = []
    window.audio.fault.connect(faults.append)
    # PySide cannot emit the native QAudio::State alias from Python. Exercise
    # delivery to the zero-argument Qt slot with the actual QtAudio state value.
    signal_source = States(window)
    signal_source.changed.connect(window.audio._device_state)
    signal_source.changed.emit(QtAudio.State.StoppedState)
    assert window.audio.mode == "idle"
    assert window.audio.sink is None and window.audio.source is None
    sink.stop.assert_called_once()
    source.stop.assert_called_once()
    assert len(faults) == 1


def test_output_open_failure_does_not_start_call_microphone(
    window: MainWindow, monkeypatch: pytest.MonkeyPatch
) -> None:
    from PySide6.QtMultimedia import QAudioFormat, QAudioSink, QtAudio

    import easymessage.ui.audio_runtime as hardware

    sink = Mock(spec=QAudioSink)
    sink.error.return_value = QtAudio.Error.OpenError
    sink.start.return_value = None
    fmt = QAudioFormat()
    fmt.setSampleRate(48000)
    fmt.setChannelCount(1)
    fmt.setSampleFormat(QAudioFormat.SampleFormat.Int16)
    monkeypatch.setattr(window.audio, "check_devices", lambda: None)
    monkeypatch.setattr(hardware, "select_device", lambda *args, **kwargs: object())
    monkeypatch.setattr(window.audio, "_format", lambda _: fmt)
    monkeypatch.setattr(hardware, "QAudioSink", lambda *args: sink)
    capture = Mock()
    monkeypatch.setattr(window.audio, "_open_input", capture)
    with pytest.raises(ValueError, match="воспроизведения"):
        window.audio.start("call")
    capture.assert_not_called()
    assert window.audio.mode == "idle" and window.audio.sink is None
    sink.stop.assert_called_once()
