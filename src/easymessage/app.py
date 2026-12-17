"""Application entry point, local profile lifecycle and isolated UI preview."""

import argparse
import logging
import os
import sys
import tempfile
import time
from pathlib import Path

from nacl.signing import SigningKey
from PySide6.QtCore import QBuffer, QIODevice, QLockFile, QPoint, Qt, QTimer
from PySide6.QtGui import (
    QColor,
    QFont,
    QFontDatabase,
    QImage,
    QImageReader,
    QLinearGradient,
    QPainter,
    QPdfWriter,
    QPolygon,
)
from PySide6.QtWidgets import QApplication, QMessageBox

from easymessage.crypto import Identity
from easymessage.models import (
    Contact,
    Endpoint,
    LocalProfile,
    Message,
    NetworkSettings,
    PublicProfile,
)
from easymessage.storage import Store
from easymessage.ui.audio_dialog import AudioDialog
from easymessage.ui.cards import MyCardDialog
from easymessage.ui.dialogs import ProfileDialog
from easymessage.ui.lan_dialog import LanDialog
from easymessage.ui.previews import PreviewDialog
from easymessage.ui.profile_editor import ProfileEditor
from easymessage.ui.profile_widgets import normalize_avatar
from easymessage.ui.theme import STYLESHEET
from easymessage.ui.window import MainWindow

logger = logging.getLogger(__name__)


def own_contact(public_key: str, settings: NetworkSettings) -> Contact:
    """Build the public invitation from explicitly configured advertised addresses."""
    return settings.invitation(public_key)


def seed_demo(store: Store) -> None:
    """Populate a disposable, network-disabled preview with clearly fictional content."""
    store.save_settings(NetworkSettings(name="Алексей", advertised_host="192.168.1.10"))
    demo_avatar = normalize_avatar(QImage.fromData(_demo_landscape()))
    store.save_profile(
        LocalProfile(
            public=PublicProfile(
                name="Алексей",
                about="Фотография и велопрогулки.",
                avatar=demo_avatar,
            )
        )
    )
    contacts = [
        Contact(
            SigningKey.generate().verify_key.encode().hex(),
            "Александра Морозова",
            Endpoint("192.168.1.24", 45820),
            verified=True,
            profile=PublicProfile(
                name="Александра Морозова",
                about="Фотография и путешествия.",
                avatar=demo_avatar,
                color="#c3a2ee",
                cover="waves",
            ),
        ),
        Contact(
            SigningKey.generate().verify_key.encode().hex(),
            "Марк Волков",
            Endpoint("192.168.1.31", 45820),
        ),
        Contact(
            SigningKey.generate().verify_key.encode().hex(), "Даша", Endpoint("192.168.1.15", 45820)
        ),
    ]
    for contact in contacts:
        store.save_contact(contact)
    start = time.time() - 1500
    for index, (outgoing, text) in enumerate(
        [
            (False, "Привет! Получилось подключиться напрямую?"),
            (True, "Да, всё работает. И ключи совпали 🔒"),
            (False, "Отлично. Отправляю место для нашей прогулки."),
            (True, "Как же там красиво. Давай в субботу?"),
            (False, "Договорились. И маршрут на всякий случай ↓"),
        ]
    ):
        store.save_message(
            Message(
                contacts[0].id,
                text=text,
                outgoing=outgoing,
                status="delivered",
                created=start + index * 130,
            )
        )
    data = "# Прогулка\n\n**Суббота, 11:00**\n\n1. Парк\n2. Набережная\n3. Кофейня".encode()
    picture = _demo_landscape()
    picture_blob = store.save_blob(picture)
    store.save_message(
        Message(
            contacts[0].id,
            kind="image",
            filename="Прогулка.png",
            size=len(picture),
            blob_id=picture_blob,
            outgoing=False,
            status="delivered",
            created=start + 310,
        )
    )
    blob = store.save_blob(data)
    store.save_message(
        Message(
            contacts[0].id,
            kind="file",
            filename="Маршрут.md",
            size=len(data),
            blob_id=blob,
            outgoing=False,
            status="delivered",
            created=start + 700,
        )
    )

    store.save_message(
        Message(
            contacts[0].id, text="Сохранил. До встречи!", status="delivered", created=start + 800
        )
    )
    store.save_message(
        Message(
            contacts[1].id,
            text="Спасибо за файлы, всё получил",
            outgoing=False,
            status="delivered",
            created=start - 2400,
        )
    )
    store.save_message(
        Message(
            contacts[2].id,
            text="На связи завтра?",
            outgoing=False,
            status="delivered",
            created=start - 4000,
        )
    )


def _demo_landscape() -> bytes:
    """Draw an original landscape postcard for the disposable attachment preview."""
    image = QImage(640, 320, QImage.Format.Format_RGB32)
    painter = QPainter(image)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    sky = QLinearGradient(0, 0, 0, 320)
    sky.setColorAt(0, QColor("#96aaa2"))
    sky.setColorAt(1, QColor("#d4c7a6"))
    painter.fillRect(image.rect(), sky)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor("#e8d8ac"))
    painter.drawEllipse(445, 35, 66, 66)
    for color, points in [
        (
            "#6b8271",
            [(0, 210), (130, 78), (270, 240), (410, 100), (640, 240), (640, 320), (0, 320)],
        ),
        (
            "#3d6554",
            [(0, 248), (210, 145), (400, 275), (550, 160), (640, 230), (640, 320), (0, 320)],
        ),
        (
            "#244b3c",
            [(0, 275), (150, 250), (335, 290), (470, 260), (640, 280), (640, 320), (0, 320)],
        ),
    ]:
        painter.setBrush(QColor(color))
        painter.drawPolygon(QPolygon([QPoint(x, y) for x, y in points]))
    painter.end()
    buffer = QBuffer()
    buffer.open(QIODevice.OpenModeFlag.WriteOnly)
    # PySide6 6.12's generated stub says bytes; the actual binding requires str.
    image.save(buffer, "PNG")  # type: ignore[call-overload]
    return buffer.data().data()


def _demo_pdf() -> bytes:
    """Generate two known pages in memory for the frozen viewer smoke test."""
    buffer = QBuffer()
    buffer.open(QIODevice.OpenModeFlag.WriteOnly)
    writer = QPdfWriter(buffer)
    writer.setResolution(96)
    painter = QPainter(writer)
    for index, title in enumerate(("Прогулка в субботу", "Встреча у набережной")):
        if index:
            writer.newPage()
        painter.setPen(QColor("#214c34"))
        painter.setFont(QFont("Segoe UI", 27, QFont.Weight.Bold))
        painter.drawText(50, 110, title)
        painter.setFont(QFont("Segoe UI", 17))
        painter.drawText(50, 175, "11:00   /   Парк, набережная и кофейня")
        painter.drawImage(50, 230, QImage.fromData(_demo_landscape()))
    painter.end()
    del writer
    return buffer.data().data()


def main(argv: list[str] | None = None) -> int:
    """Run the Windows desktop app or render an isolated, network-disabled preview."""
    parser = argparse.ArgumentParser(description="EasyMessage · приватный P2P-мессенджер")
    parser.add_argument("--data-dir", type=Path, help="Отдельная папка локального профиля")
    parser.add_argument(
        "--demo", action="store_true", help="Временный демонстрационный профиль без сети"
    )
    parser.add_argument("--empty", action="store_true", help="Пустой демонстрационный профиль")
    parser.add_argument(
        "--preview-profile", choices=("profile", "appearance"), help="Редактор профиля в демо"
    )
    parser.add_argument(
        "--preview-audio", action="store_true", help="Центр управления звуком в демо"
    )
    parser.add_argument(
        "--preview-call", action="store_true", help="Макет голосового звонка без микрофона"
    )
    parser.add_argument("--preview-pdf", action="store_true", help="Просмотр PDF в демо")
    parser.add_argument("--preview-lan", action="store_true", help="Локальная сеть в демо")
    parser.add_argument("--preview-card", action="store_true", help="Моя карточка в демо")
    parser.add_argument(
        "--audio-self-test", action="store_true", help="Проверка Opus и DSP без аудиоустройств"
    )
    parser.add_argument(
        "--screenshot", type=Path, help="Сохранить скриншот демо и завершить работу"
    )
    args = parser.parse_args(argv)
    if args.audio_self_test:
        try:
            from easymessage.audio import FRAME_BYTES, AudioSettings, OpusCodec, VoiceProcessor

            codec = OpusCodec()
            packet = codec.encode(bytes(FRAME_BYTES))[0]
            if len(codec.decode(packet)) != FRAME_BYTES:
                raise ValueError("Opus self-test failed")
            if len(VoiceProcessor(AudioSettings()).process(bytes(FRAME_BYTES))) != FRAME_BYTES:
                raise ValueError("DSP self-test failed")
            return 0
        except Exception:
            logger.exception("Audio self-test failed")
            return 1
    if args.screenshot and not args.demo:
        parser.error("--screenshot требует --demo, чтобы не захватить личную переписку")
    if args.preview_profile and not args.demo:
        parser.error("--preview-profile требует --demo")
    if (
        args.preview_audio
        or args.preview_call
        or args.preview_card
        or args.preview_lan
        or args.preview_pdf
    ) and not args.demo:
        parser.error("Просмотр требует --demo")
    if (
        sum(
            bool(value)
            for value in (
                args.preview_audio,
                args.preview_profile,
                args.preview_card,
                args.preview_lan,
                args.preview_pdf,
            )
        )
        > 1
    ):
        parser.error("Выберите одно окно для предпросмотра")
    logging.basicConfig(
        level=logging.WARNING, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    app = QApplication(sys.argv[:1])
    if os.environ.get("QT_QPA_PLATFORM") == "offscreen":
        font_folder = Path(os.environ.get("WINDIR", "C:/Windows")) / "Fonts"
        for name in ("segoeui.ttf", "seguisb.ttf", "consola.ttf", "seguiemj.ttf"):
            path = font_folder / name
            if path.exists():
                QFontDatabase.addApplicationFont(str(path))
    app.setApplicationName("EasyMessage")
    app.setOrganizationName("EasyMessage")
    app.setStyle("Fusion")
    app.setFont(QFont("Segoe UI", 10))
    app.setStyleSheet(STYLESHEET)
    QImageReader.setAllocationLimit(64)
    temporary = tempfile.TemporaryDirectory(prefix="easymessage-preview-") if args.demo else None
    folder = (
        Path(temporary.name)
        if temporary
        else args.data_dir
        or Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "EasyMessage" / "profile"
    )
    folder.mkdir(parents=True, exist_ok=True)
    lock = QLockFile(str(folder / "session.lock"))
    if not lock.tryLock(0):
        QMessageBox.information(None, "EasyMessage", "Этот профиль уже открыт в другом окне.")
        return 1
    if temporary:
        identity = Identity(SigningKey.generate(), os.urandom(32))
    else:
        dialog = ProfileDialog(folder)
        if not dialog.exec() or dialog.identity is None:
            return 0
        identity = dialog.identity
    try:
        store = Store(folder, identity.storage_key)
        if not temporary:
            store.configure_automatic_tor()
        attachments_ready = store.upgrade_attachments()
        if not temporary and dialog.is_new:
            store.save_profile(LocalProfile(public=PublicProfile(name=dialog.display_name)))
        first_lan = bool(not temporary and dialog.is_new and dialog.lan_settings)
        if first_lan and dialog.lan_settings:
            store.save_settings(dialog.lan_settings)
        if temporary and not args.empty:
            seed_demo(store)
        window = MainWindow(identity, store, demo=args.demo)
        if not attachments_ready:
            window.notify("Некоторые вложения повреждены или отсутствуют", error=True)
        window.show()
        if first_lan:
            QTimer.singleShot(0, window, window.my_card)
        if args.demo and not args.empty:
            window.contact_list.setCurrentRow(0)
        preview: ProfileEditor | AudioDialog | MyCardDialog | LanDialog | PreviewDialog | None = (
            None
        )
        if args.preview_pdf:
            preview = PreviewDialog("Маршрут.pdf", _demo_pdf(), window)
            preview.show()
        if args.preview_profile:
            preview = ProfileEditor(store.profile(), identity.public_key, window)
            if args.preview_profile == "appearance":
                preview.tabs.setCurrentIndex(1)
            preview.show()
            profile_preview = preview
            profile_preview.finished.connect(
                lambda result: window.save_profile(profile_preview.profile) if result else None
            )
        if args.preview_audio:
            preview = AudioDialog(window.audio, window)
            preview.show()
        if args.preview_lan:
            preview = LanDialog(store.settings(), folder, window, demo=True)
            preview.mode.setCurrentIndex(3)
            preview.show()
        if args.preview_card:
            preview = MyCardDialog(identity.public_key, store.settings(), demo=True, parent=window)
            preview.show()
        if args.preview_call:
            window.call_bar.show_call(
                {"state": "active", "remote_muted": False}, "Александра Морозова"
            )
            window.call_bar.timer.stop()
            window.call_bar.subtitle.setText("Демонстрация · микрофон и сеть отключены")
            window.call_bar.mute_button.setEnabled(False)
            window.call_bar.deafen_button.setEnabled(False)
        if args.screenshot:

            def capture() -> None:
                args.screenshot.parent.mkdir(parents=True, exist_ok=True)
                if isinstance(preview, PreviewDialog) and (
                    preview.image.isNull() or not preview.pdf or preview.pdf.pageCount() != 2
                ):
                    logger.error("PDF preview failed")
                    app.exit(1)
                    return
                target = preview or window
                if not target.grab().save(str(args.screenshot)):
                    logger.error("Failed to save preview screenshot")
                    app.exit(1)
                window.close()

            QTimer.singleShot(800, capture)
        result = app.exec()
    except Exception:
        logger.exception("Could not open the local profile")
        if not args.screenshot:
            QMessageBox.critical(
                None,
                "EasyMessage",
                "Не удалось открыть историю. Сохраните копию папки профиля "
                "и проверьте её целостность.",
            )
        result = 1
    lock.unlock()
    if temporary:
        temporary.cleanup()
    return result
