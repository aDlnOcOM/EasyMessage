"""First-run, local mailbox setup, portable public cards and cancellation."""

import os
import time
from pathlib import Path

import pytest
from nacl.signing import SigningKey
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QDialog

from easymessage.models import NetworkSettings
from easymessage.ui.cards import MyCardDialog
from easymessage.ui.dialogs import ContactDialog, ProfileDialog
from easymessage.ui.lan_dialog import LanDialog
from easymessage.ui.theme import STYLESHEET


@pytest.fixture
def qt(monkeypatch: pytest.MonkeyPatch) -> QApplication:
    """Use a deterministic simulated adapter for the wizard."""
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    app = QApplication.instance() or QApplication([])
    assert isinstance(app, QApplication)
    app.setStyleSheet(STYLESHEET)
    monkeypatch.setattr(
        "easymessage.ui.lan_dialog.interfaces", lambda: [("Wi-Fi", "192.168.1.8", 24)]
    )
    monkeypatch.setattr("easymessage.ui.lan_dialog.available", lambda *_: True)
    return app


def test_setup_probes_folder_and_restores_settings(qt: QApplication, tmp_path: Path) -> None:
    old = NetworkSettings(managed_tor=True, advertised_host="example.org")
    dialog = LanDialog(old, tmp_path / "private")
    dialog.show()
    dialog.mode.setCurrentIndex(1)
    qt.processEvents()
    share = tmp_path / "Chat"
    share.mkdir()
    dialog.path.setText(str(share))
    dialog.apply()
    assert dialog.status.isVisible() and not dialog.result()
    dialog.check()
    assert dialog._busy and not dialog.save.isEnabled()
    deadline = time.monotonic() + 8
    while dialog._busy and time.monotonic() < deadline:
        QTest.qWait(50)
    assert dialog._checked and dialog.test.height() >= 30 and dialog.path.height() >= 30
    dialog.path.setText(str(share) + "2")
    assert not dialog._checked
    dialog.path.setText(str(share))
    dialog.check()
    while dialog._busy and time.monotonic() < deadline:
        QTest.qWait(50)
    dialog.apply()
    assert dialog.result() == QDialog.DialogCode.Accepted
    assert dialog.settings.lan_folder == str(share)
    assert dialog.settings.lan_box_id and not dialog.settings.active().tor_enabled
    reopened = LanDialog(dialog.settings, tmp_path / "private")
    assert reopened._checked == dialog.settings.lan_box_id
    reopened.disable()
    assert reopened.settings == old


def test_vpn_option_excludes_virtual_interfaces(
    qt: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def physical(ip: str, bits: int) -> tuple[int, str]:
        if ip.startswith("10."):
            raise OSError
        return 17, "ab" * 16

    monkeypatch.setattr(
        "easymessage.ui.lan_dialog.interfaces",
        lambda: [("Tunnel", "10.9.0.2", 24), ("Ethernet", "192.168.1.3", 24)],
    )
    monkeypatch.setattr("easymessage.windows_lan.adapter", physical)
    dlg = LanDialog(NetworkSettings(), tmp_path)
    assert dlg.network.count() == 2
    dlg.bypass.setChecked(True)
    assert dlg.network.count() == 1
    dlg.apply()
    assert dlg.settings.lan_adapter == "ab" * 16 and dlg.settings.lan_address == "192.168.1.3"
    restored = LanDialog(dlg.settings, tmp_path)
    assert restored.bypass.isChecked()
    restored.disable()
    assert not restored.settings.lan_adapter and restored.settings.tor_enabled


def test_first_launch_cancel_creates_no_profile(
    qt: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(LanDialog, "exec", lambda _: 0)
    window = ProfileDialog(tmp_path)
    window.name_input.setText("Лена")
    window.password.setText("strong test password")
    window.confirm.setText(window.password.text())
    window.lan_only.setChecked(True)
    window.unlock()
    assert not window.identity and not window.result() and not (tmp_path / "identity.json").exists()


def test_no_tor_only_override_or_profile_share(qt: QApplication, tmp_path: Path) -> None:
    dialog = LanDialog(NetworkSettings(tor_only=True, bind_host="127.0.0.1"), tmp_path)
    assert not dialog.save.isEnabled() and not dialog.mode.isEnabled()
    normal = LanDialog(NetworkSettings(), tmp_path)
    normal.mode.setCurrentIndex(1)
    normal.path.setText(str(tmp_path))
    normal.check()
    assert not normal._busy and "профиля" in normal.status.text()


def test_lan_card_file_round_trip(
    qt: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "Chat.emcard"
    key = SigningKey.generate().verify_key.encode().hex()
    cfg = NetworkSettings(
        lan_address="192.168.1.8",
        lan_prefix=24,
        advertised_host="example.org",
        lan_folder="private",
        lan_box_id="01" * 16,
    )
    for module in ("cards", "dialogs"):
        monkeypatch.setattr(
            f"easymessage.ui.{module}.choose_file",
            lambda parent, title, selected, **kwargs: selected(path),
        )
    card = MyCardDialog(key, cfg)
    card.save_card()
    assert path.read_text() == cfg.invitation(key).card()
    dialog = ContactDialog("cd" * 32)
    dialog.open_card()
    assert not dialog.contact
    dialog.import_card()
    assert dialog.contact and dialog.contact.id == key and not dialog.contact.verified
    assert dialog.contact.lan and not dialog.contact.direct and not dialog.contact.tor
    path.write_bytes(b"corrupt" * 1000)
    dialog.open_card()
    assert not dialog.card.toPlainText()
