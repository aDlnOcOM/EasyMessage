"""Native UI actions preserve drafts, queue messages and require explicit key verification."""

import os
import socket
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from nacl.signing import SigningKey
from PySide6.QtCore import Qt
from PySide6.QtGui import QImage
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QPushButton

from easymessage.app import seed_demo
from easymessage.crypto import Identity
from easymessage.models import Contact, NetworkSettings
from easymessage.storage import Store
from easymessage.ui.dialogs import ContactDialog, VerifyDialog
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
    assert window.bridge is not None
    assert not window.bridge._worker.is_alive()
