"""Native UI actions preserve drafts, queue messages and require explicit key verification."""

import os
import socket
import sqlite3
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from nacl.signing import SigningKey
from PySide6.QtCore import QCoreApplication, QEvent, QPoint, Qt
from PySide6.QtGui import QImage
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QPushButton

from easymessage.app import seed_demo
from easymessage.crypto import Identity
from easymessage.models import Contact, NetworkSettings
from easymessage.storage import Store
from easymessage.ui.dialogs import ContactDialog, VerifyDialog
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
    QTest.qWait(180)
    scroll = window.message_scroll.verticalScrollBar()
    assert scroll.maximum() > 0
    scroll.setValue(80)
    window._event("changed", window.peer)
    QTest.qWait(180)
    assert scroll.value() == 80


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
