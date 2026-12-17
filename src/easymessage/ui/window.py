"""Three-pane, keyboard-friendly messenger window with real domain actions."""

import sqlite3
from collections import OrderedDict, deque
from datetime import datetime
from pathlib import Path
from typing import Any

from nacl.exceptions import CryptoError
from PySide6.QtCore import QSize, Qt, QTimer
from PySide6.QtGui import (
    QCloseEvent,
    QColor,
    QIcon,
    QKeyEvent,
    QKeySequence,
    QPainter,
    QPen,
    QPixmap,
    QShortcut,
)
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QStackedWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from easymessage import __version__
from easymessage.attachments import MAX_BATCH
from easymessage.crypto import Identity
from easymessage.models import MAX_TEXT_SIZE, Contact, LocalProfile, Message, fingerprint
from easymessage.storage import Store
from easymessage.ui.attachments import AttachmentReview, DropArea, attachment_card
from easymessage.ui.audio_dialog import AudioDialog
from easymessage.ui.audio_runtime import AudioRuntime
from easymessage.ui.bridge import Bridge
from easymessage.ui.call_bar import CallBar
from easymessage.ui.cards import ConfirmContactKeyDialog, MyCardDialog
from easymessage.ui.dialogs import ContactDialog, SettingsDialog, VerifyDialog, label
from easymessage.ui.file_dialog import choose_file
from easymessage.ui.lan_dialog import LanDialog
from easymessage.ui.previews import PreviewDialog, raster_image
from easymessage.ui.profile_editor import ProfileEditor
from easymessage.ui.profile_widgets import AvatarLabel, ProfileCard, avatar_pixmap
from easymessage.ui.theme import contrast_text, icon, stylesheet


def button(name: str, tooltip: str, callback: Any, primary: bool = False) -> QPushButton:
    """Create an accessible icon action with a visible keyboard focus target."""
    result = QPushButton()
    result.setIcon(icon(name, "#172015" if primary else "#a4b8a9"))
    result.setProperty("icon_name", name)
    result.setIconSize(QSize(21, 21))
    result.setToolTip(tooltip)
    result.setAccessibleName(tooltip)
    result.setCursor(Qt.CursorShape.PointingHandCursor)
    result.setFixedSize(42, 42)
    result.clicked.connect(callback)
    if primary:
        result.setObjectName("Primary")
    return result


def clear_layout(layout: QVBoxLayout) -> None:
    """Dispose a view's previous widgets without retaining stale signal closures."""
    while layout.count():
        item = layout.takeAt(0)
        widget = item.widget() if item else None
        if widget is not None:
            widget.deleteLater()


class Composer(QTextEdit):
    """Enter sends; Shift+Enter inserts a newline."""

    def __init__(self, send: Any) -> None:
        super().__init__()
        self.send = send
        self.setObjectName("Input")
        self.setAcceptRichText(False)
        self.setAcceptDrops(False)
        self.viewport().setAcceptDrops(False)
        self.setPlaceholderText("Сообщение")
        self.setFixedHeight(58)
        self.setTabChangesFocus(True)
        self.setAccessibleName("Текст сообщения")

    def keyPressEvent(self, event: QKeyEvent) -> None:
        """Send only on unmodified Enter while preserving multiline editing."""
        if event.key() in {Qt.Key.Key_Return, Qt.Key.Key_Enter} and not event.modifiers():
            self.send()
            event.accept()
        else:
            super().keyPressEvent(event)


class PrivacyArt(QWidget):
    """Quiet geometric illustration, drawn natively at any display scale."""

    def __init__(self) -> None:
        super().__init__()
        self.setFixedSize(230, 210)

    def paintEvent(self, event: Any) -> None:
        """Paint orbital connection rings and a private conversation symbol."""
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.translate(115, 105)
        for radius, color in [(94, "#213027"), (72, "#2a3e2d"), (50, "#354e35")]:
            painter.setPen(QPen(QColor(color), 1))
            painter.drawEllipse(-radius, -radius, radius * 2, radius * 2)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor("#203326"))
        painter.drawRoundedRect(-35, -35, 70, 70, 20, 20)
        painter.setPen(QPen(QColor("#badc9e"), 2))
        painter.drawRoundedRect(-17, -7, 34, 29, 6, 6)
        painter.drawArc(-10, -24, 20, 29, 0, 180 * 16)
        painter.drawLine(0, 4, 0, 12)
        for x, y, radius in [(-83, -44, 5), (65, 68, 4), (87, -33, 3), (-35, 62, 3)]:
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor("#a7ca88"))
            painter.drawEllipse(x, y, radius * 2, radius * 2)
        painter.end()


class MainWindow(QMainWindow):
    """Present local history, peer connectivity and explicit trust decisions."""

    def __init__(self, identity: Identity, store: Store, *, demo: bool = False) -> None:
        super().__init__()
        self.identity = identity
        self.store = store
        self.local_profile = store.profile()
        self.demo = demo
        self._closing = False
        self._pending_texts: set[str] = set()
        self._review: AttachmentReview | None = None
        self._preview: PreviewDialog | None = None
        self._thumbnails: OrderedDict[tuple[str, str, str], QPixmap] = OrderedDict()
        self._rendered_peer: str | None = None
        self._rendered_query = ""
        self._render_generation = 0
        self._history_offset = 0
        self.peer: str | None = None
        self.contacts: dict[str, Contact] = {}
        self.states: dict[str, dict[str, Any]] = {}
        self.call_data: dict[str, Any] | None = None
        self._ended_calls: deque[str] = deque(maxlen=128)
        self._capture_allowed: set[str] = set()
        self.audio = AudioRuntime(store.audio_settings())
        self.audio.setParent(self)
        self._last_mute: bool | None = None
        self.audio.fault.connect(self._audio_fault)
        self.audio.controls_changed.connect(self._audio_controls)
        self.drafts: dict[str, str] = {}
        self.unread: dict[str, int] = {}
        self.bridge: Bridge | None = None
        self._card_dialog: MyCardDialog | None = None
        self._identity_operation = False
        self._listener_ready = False
        self._history_timer = QTimer(self)
        self._history_timer.setSingleShot(True)
        self._history_timer.setInterval(100)
        self._history_timer.timeout.connect(self._flush_history)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.setWindowTitle("EasyMessage")
        self.setMinimumSize(1100, 720)
        self.resize(1440, 900)
        self.setWindowIcon(icon("chat", "#b4df93", 32))
        root = QWidget()
        root.setObjectName("Root")
        self.setCentralWidget(root)
        layout = QHBoxLayout(root)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(self._rail())
        layout.addWidget(self._sidebar())
        layout.addWidget(self._center(), 1)
        layout.addWidget(self._details())
        self._refresh_contacts()
        self.apply_appearance()
        if demo:
            self.status_label.setText("Демонстрация · сеть отключена")
            self.status_label.setStyleSheet("color: #d3c99b; font-size: 11px;")
        else:
            self.bridge = Bridge(identity, store)
            self.bridge.setParent(self)
            self.bridge.domain_event.connect(self._event)
            self.audio.receive = self.bridge.take_voice_packets
            self.audio.packet.connect(self.bridge.send_voice_packet)
            self.bridge.start()
        for shortcut, callback in [
            ("Ctrl+N", self.add_contact),
            ("Ctrl+F", self._focus_search),
            ("Ctrl+,", self.settings),
            ("Ctrl+P", self.edit_profile),
            ("Ctrl+I", self.my_card),
            ("Ctrl+Shift+L", self.lan_settings),
            ("Ctrl+Shift+A", self.audio_settings),
            ("Ctrl+Shift+M", self.toggle_microphone),
            ("Ctrl+L", self.close),
        ]:
            QShortcut(QKeySequence(shortcut), self).activated.connect(callback)

    def _rail(self) -> QFrame:
        frame = QFrame()
        frame.setObjectName("Rail")
        frame.setFixedWidth(76)
        layout = QVBoxLayout(frame)
        layout.setContentsMargins(13, 24, 13, 22)
        layout.setSpacing(16)
        brand = self.brand = label("e")
        brand.setFixedSize(48, 48)
        brand.setAlignment(Qt.AlignmentFlag.AlignCenter)
        brand.setStyleSheet(
            "background: #b4df93; color: #172515; border-radius: 15px; "
            "font-size: 37px; font-weight: 600;"
        )
        layout.addWidget(brand)
        layout.addSpacing(21)
        chats = button("chat", "Диалоги", self._focus_contacts)
        chats.setObjectName("RailButton")
        chats.setCheckable(True)
        chats.setChecked(True)
        layout.addWidget(chats, 0, Qt.AlignmentFlag.AlignHCenter)
        layout.addWidget(
            button("plus", "Добавить собеседника · Ctrl+N", self.add_contact),
            0,
            Qt.AlignmentFlag.AlignHCenter,
        )
        layout.addStretch()
        layout.addWidget(
            button("copy", "Моя карточка · Ctrl+I", self.my_card), 0, Qt.AlignmentFlag.AlignHCenter
        )
        layout.addWidget(
            button("headphones", "Голос и звук · Ctrl+Shift+A", self.audio_settings),
            0,
            Qt.AlignmentFlag.AlignHCenter,
        )
        layout.addWidget(
            button("settings", "Соединение · Ctrl+,", self.settings),
            0,
            Qt.AlignmentFlag.AlignHCenter,
        )
        layout.addWidget(
            button("lock", "Заблокировать и закрыть · Ctrl+L", self.close),
            0,
            Qt.AlignmentFlag.AlignHCenter,
        )
        self.profile_button = QPushButton()
        self.profile_button.setFixedSize(48, 48)
        self.profile_button.setIconSize(QSize(36, 36))
        self.profile_button.setToolTip("Мой профиль · Ctrl+P")
        self.profile_button.setAccessibleName("Открыть мой профиль")
        self.profile_button.clicked.connect(self.edit_profile)
        layout.addWidget(self.profile_button, 0, Qt.AlignmentFlag.AlignHCenter)
        return frame

    def _sidebar(self) -> QFrame:
        frame = QFrame()
        frame.setObjectName("Sidebar")
        frame.setFixedWidth(292)
        layout = QVBoxLayout(frame)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        head = QWidget()
        top = QVBoxLayout(head)
        top.setContentsMargins(22, 25, 20, 16)
        top.setSpacing(10)
        top.addWidget(label("EasyMessage", "Title"))
        top.addSpacing(8)
        row = QHBoxLayout()
        title = label("Сообщения")
        title.setStyleSheet("font-size: 16px; font-weight: 600;")
        row.addWidget(title)
        row.addStretch()
        self.contact_count = label("0", "Muted")
        row.addWidget(self.contact_count)
        top.addLayout(row)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Поиск собеседника")
        self.search.addAction(icon("search"), QLineEdit.ActionPosition.LeadingPosition)
        self.search.textChanged.connect(self._filter_contacts)
        top.addWidget(self.search)
        layout.addWidget(head)
        self.contact_list = QListWidget()
        self.contact_list.setSpacing(3)
        self.contact_list.currentItemChanged.connect(self._select_contact)
        layout.addWidget(self.contact_list, 1)
        self.no_contacts = label("Нет собеседников", "Muted", True)
        self.no_contacts.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.no_contacts.setContentsMargins(22, 20, 22, 20)
        layout.addWidget(self.no_contacts)
        bottom = QWidget()
        foot = QVBoxLayout(bottom)
        foot.setContentsMargins(20, 16, 20, 20)
        foot.setSpacing(12)
        add = QPushButton("  Новый диалог")
        add.setIcon(icon("plus", "#172015"))
        add.setProperty("icon_name", "plus")
        add.setObjectName("Primary")
        add.clicked.connect(self.add_contact)
        foot.addWidget(add)
        lan = QPushButton("  Локальная сеть")
        lan.setObjectName("Outline")
        lan.setIcon(icon("lan"))
        lan.setToolTip("Локальная сеть и хранилище · Ctrl+Shift+L")
        lan.clicked.connect(self.lan_settings)
        foot.addWidget(lan)
        self.mailbox_status = label("", "Muted", True)
        self.mailbox_status.hide()
        foot.addWidget(self.mailbox_status)
        self.status_label = label("Запускаем локальный узел…", "Muted", True)
        self.status_label.setStyleSheet("font-size: 11px; color: #8d9e90;")
        foot.addWidget(self.status_label)
        foot.addWidget(label(f"v{__version__}", "Eyebrow"))
        layout.addWidget(bottom)
        return frame

    def _center(self) -> QWidget:
        frame = DropArea(self._drop_target, self._review_files)
        layout = QVBoxLayout(frame)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        header = QFrame()
        header.setObjectName("Header")
        header.setFixedHeight(94)
        head = QHBoxLayout(header)
        head.setContentsMargins(28, 16, 24, 16)
        self.header_avatar = AvatarLabel("EM", "em", 44)
        head.addWidget(self.header_avatar)
        titles = QVBoxLayout()
        titles.setSpacing(4)
        self.chat_name = label("Сообщения")
        self.chat_name.setStyleSheet("font-size: 16px; font-weight: 600;")
        self.chat_status = label("Выберите собеседника", "Muted")
        self.chat_status.setWordWrap(True)
        self.chat_status.setMaximumHeight(34)
        self.chat_status.setStyleSheet("font-size: 11px; color: #8da58f;")
        titles.addWidget(self.chat_name)
        titles.addWidget(self.chat_status)
        head.addLayout(titles, 1)
        self.e2ee = label("E2EE", "Pill")
        self.e2ee.setFixedHeight(27)
        self.e2ee.setToolTip("Содержимое сообщений и файлов всегда зашифровано между устройствами")
        head.addWidget(self.e2ee)
        head.addSpacing(10)
        self.call_button = button("phone", "Голосовой звонок", self.start_call)
        self.call_button.setEnabled(False)
        head.addWidget(self.call_button)
        head.addWidget(button("search", "Поиск в текущем диалоге · Ctrl+F", self._focus_search))
        self.info_button = button(
            "info", "Показать или скрыть сведения о диалоге", self._toggle_details
        )
        head.addWidget(self.info_button)
        layout.addWidget(header)
        self.call_bar = CallBar(self.audio)
        self.call_bar.accept_requested.connect(self.accept_call)
        self.call_bar.hangup_requested.connect(self.hangup_call)
        self.call_bar.settings_requested.connect(self.audio_settings)
        layout.addWidget(self.call_bar)
        self.message_search = QLineEdit()
        self.message_search.setAcceptDrops(False)
        self.message_search.setPlaceholderText("Найти в сообщениях и именах файлов…")
        self.message_search.addAction(icon("search"), QLineEdit.ActionPosition.LeadingPosition)
        close_action = self.message_search.addAction(
            icon("close"), QLineEdit.ActionPosition.TrailingPosition
        )
        close_action.triggered.connect(self._close_search)
        self.message_search.textChanged.connect(self._search_history)
        self.message_search.returnPressed.connect(self._search_history)
        self.message_search.hide()
        layout.addWidget(self.message_search)
        self.pager = QWidget()
        pages = QHBoxLayout(self.pager)
        pages.setContentsMargins(28, 4, 28, 4)
        self.newer_messages = QPushButton("Новее")
        self.newer_messages.clicked.connect(lambda: self._change_page(-100))
        pages.addWidget(self.newer_messages)
        self.page_label = label("", "Muted")
        pages.addWidget(self.page_label)
        pages.addStretch()
        self.older_messages = QPushButton("Ранее")
        self.older_messages.clicked.connect(lambda: self._change_page(100))
        pages.addWidget(self.older_messages)
        self.pager.hide()
        layout.addWidget(self.pager)
        self.toast = label("", "Toast", True)
        self.toast.hide()
        self._toast_timer = QTimer(self)
        self._toast_timer.setSingleShot(True)
        self._toast_timer.timeout.connect(self.toast.hide)
        layout.addWidget(self.toast)
        self.stack = QStackedWidget()
        self.stack.addWidget(self._welcome())
        self.message_scroll = QScrollArea()
        self.message_scroll.setWidgetResizable(True)
        self.message_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.message_container = QWidget()
        self.message_layout = QVBoxLayout(self.message_container)
        self.message_layout.setContentsMargins(30, 20, 30, 20)
        self.message_layout.setSpacing(13)
        self.message_scroll.setWidget(self.message_container)
        self.stack.addWidget(self.message_scroll)
        layout.addWidget(self.stack, 1)
        composer_wrap = QWidget()
        compose = QVBoxLayout(composer_wrap)
        compose.setContentsMargins(24, 10, 24, 17)
        compose.setSpacing(9)
        self.composer_frame = QFrame()
        self.composer_frame.setObjectName("Composer")
        row = QHBoxLayout(self.composer_frame)
        row.setContentsMargins(9, 7, 9, 7)
        row.setSpacing(7)
        self.attach = button(
            "attach", f"Прикрепить или перетащить до {MAX_BATCH} файлов по 8 МБ", self.attach_file
        )
        row.addWidget(self.attach)
        self.composer = Composer(self.send_text)
        self.composer.textChanged.connect(self._composer_changed)
        row.addWidget(self.composer, 1)
        self.send_button = button("send", "Отправить · Enter", self.send_text, True)
        row.addWidget(self.send_button)
        compose.addWidget(self.composer_frame)
        hints = QHBoxLayout()
        hints.addStretch()
        hint = label("Enter — отправить · Shift+Enter — новая строка", "Muted")
        hint.setStyleSheet("font-size: 10px; color: #7b9080;")
        hints.addWidget(hint)
        compose.addLayout(hints)
        layout.addWidget(composer_wrap)
        self.composer_frame.setEnabled(False)
        return frame

    def _welcome(self) -> QWidget:
        widget = QWidget()
        layout = QVBoxLayout(widget)
        layout.setContentsMargins(30, 30, 30, 30)
        layout.setSpacing(16)
        layout.addStretch(2)
        layout.addWidget(PrivacyArt(), 0, Qt.AlignmentFlag.AlignHCenter)
        hero = label("Новый диалог", "Hero")
        hero.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(hero)
        subtitle = label(
            "Добавьте карточку собеседника, чтобы начать переписку.",
            "Muted",
            True,
        )
        subtitle.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(subtitle)
        layout.addSpacing(8)
        add = QPushButton("Добавить собеседника")
        add.setObjectName("Primary")
        add.clicked.connect(self.add_contact)
        layout.addWidget(add, 0, Qt.AlignmentFlag.AlignHCenter)
        layout.addStretch(3)
        return widget

    def _details(self) -> QFrame:
        self.details_frame = QFrame()
        self.details_frame.setObjectName("Details")
        self.details_frame.setFixedWidth(266)
        outer = QVBoxLayout(self.details_frame)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        body = QWidget()
        self.details_layout = QVBoxLayout(body)
        self.details_layout.setContentsMargins(22, 28, 22, 22)
        self.details_layout.setSpacing(18)
        self._render_details()
        scroll.setWidget(body)
        outer.addWidget(scroll)
        return self.details_frame

    def _render_details(self) -> None:
        clear_layout(self.details_layout)
        contact = self.contacts.get(self.peer or "")
        self.details_layout.addWidget(label("СВЕДЕНИЯ О ДИАЛОГЕ", "Eyebrow"))
        self.details_layout.addSpacing(12)
        if contact:
            if contact.profile:
                self.details_layout.addWidget(
                    ProfileCard(contact.profile, contact.id, compact=True)
                )
            else:
                self.details_layout.addWidget(
                    AvatarLabel(contact.name, contact.id, 72), 0, Qt.AlignmentFlag.AlignHCenter
                )
                name = label(contact.name, "Title", True)
                name.setAlignment(Qt.AlignmentFlag.AlignCenter)
                self.details_layout.addWidget(name)
            status = label(
                "Ключ проверен" if contact.verified else "Ключ ещё не проверен",
                "Green" if contact.verified else "Muted",
            )
            status.setAlignment(Qt.AlignmentFlag.AlignCenter)
            self.details_layout.addWidget(status)
        card = QFrame()
        card.setObjectName("Card")
        secure = QVBoxLayout(card)
        secure.setContentsMargins(16, 17, 16, 17)
        secure.setSpacing(12)
        security_title = QHBoxLayout()
        lock = QLabel()
        lock.setPixmap(icon("lock", "#b6d99d", 16).pixmap(16, 16))
        security_title.addWidget(lock)
        security_label = label("Сквозное шифрование", "Green")
        security_label.setStyleSheet("font-weight: 600; color: #b6d99d;")
        security_title.addWidget(security_label, 1)
        secure.addLayout(security_title)
        self.details_layout.addWidget(card)
        if contact:
            self.details_layout.addWidget(label("КЛЮЧ СОБЕСЕДНИКА", "Eyebrow"))
            groups = fingerprint(contact.public_key).split()
            value = label("\n".join(" ".join(groups[i : i + 4]) for i in range(0, 16, 4)))
            value.setStyleSheet(
                "font-family: Consolas; font-size: 12px; color: #a8bbac; line-height: 1.5;"
            )
            value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            self.details_layout.addWidget(value)
            verify = QPushButton("Проверить ключи")
            verify.setObjectName("Outline")
            verify.setIcon(icon("shield", "#bad99f"))
            verify.clicked.connect(self.verify_peer)
            self.details_layout.addWidget(verify)
            update = QPushButton("Обновить карточку")
            update.clicked.connect(self.update_contact_card)
            self.details_layout.addWidget(update)
            self.details_layout.addSpacing(5)
            self.details_layout.addWidget(label("СОЕДИНЕНИЕ", "Eyebrow"))
            state = self.states.get(contact.id, {})
            route = state.get("route") or "Ожидание собеседника"
            self.details_layout.addWidget(label(route, "Muted", True))
            addresses = []
            if contact.lan:
                addresses.append(f"LAN  ·  {contact.lan.host}:{contact.lan.port}")
            if contact.direct:
                addresses.append(f"P2P  ·  {contact.direct.host}:{contact.direct.port}")
            if contact.tor:
                addresses.append("Tor  ·  onion-адрес добавлен")
            self.details_layout.addWidget(
                label("\n".join(addresses) or "Адреса не указаны в карточке", "Muted", True)
            )
            count = self.store.message_count(contact.id)
            self.details_layout.addWidget(label(f"Сообщений в истории: {count}", "Muted"))
        else:
            for title, text in [
                (
                    "01  /  ДОБАВЬТЕ СОБЕСЕДНИКА",
                    "Обменяйтесь карточками через доверенный канал.",
                ),
                ("02  /  ПРОВЕРЬТЕ КЛЮЧИ", "Сравните отпечатки по доверенному каналу."),
                (
                    "03  /  ОБЩАЙТЕСЬ НАПРЯМУЮ",
                    "В локальной сети можно включить доставку через общую папку.",
                ),
            ]:
                self.details_layout.addWidget(label(title, "Eyebrow"))
                self.details_layout.addWidget(label(text, "Muted", True))
        self.details_layout.addStretch()

    def _refresh_contacts(self) -> None:
        self.contacts = {c.id: c for c in self.store.contacts()}
        messages = self.store.latest_messages()
        latest: dict[str, Message] = {}
        for stored_message in messages:
            latest[stored_message.peer_id] = stored_message
        selected = self.peer
        self.contact_list.blockSignals(True)
        self.contact_list.clear()
        contacts = sorted(
            self.contacts.values(),
            key=lambda c: latest[c.id].created if c.id in latest else 0,
            reverse=True,
        )
        for contact in contacts:
            item = QListWidgetItem()
            item.setData(Qt.ItemDataRole.UserRole, contact.id)
            item.setSizeHint(QSize(260, 72 if self.local_profile.appearance.compact else 88))
            widget = QWidget()
            row = QHBoxLayout(widget)
            row.setContentsMargins(12, 13, 12, 13)
            row.setSpacing(11)
            row.addWidget(AvatarLabel(contact.name, contact.id, profile=contact.profile))
            text = QVBoxLayout()
            text.setSpacing(7)
            name = label(contact.name)
            name.setStyleSheet("font-weight: 600;")
            text.addWidget(name)
            message = latest.get(contact.id)
            preview = "Начните разговор"
            if message:
                preview = message.text if message.kind == "text" else "▧  " + message.filename
                if message.outgoing:
                    preview = "Вы: " + preview
            text.addWidget(
                label(preview.replace("\n", " ")[:21] + ("…" if len(preview) > 21 else ""), "Muted")
            )
            row.addLayout(text, 1)
            tail = QVBoxLayout()
            tail.setSpacing(7)
            stamp = datetime.fromtimestamp(message.created).strftime("%H:%M") if message else ""
            stamp_label = label(stamp, "Muted")
            stamp_label.setStyleSheet("font-size: 10px; color: #8a9e90;")
            tail.addWidget(stamp_label)
            state = self.states.get(contact.id, {}).get("state")
            tail.addWidget(
                label(
                    str(self.unread.get(contact.id))
                    if self.unread.get(contact.id)
                    else ("●" if state == "online" else ""),
                    "Green",
                ),
                0,
                Qt.AlignmentFlag.AlignRight,
            )
            row.addLayout(tail)
            widget.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
            self.contact_list.addItem(item)
            self.contact_list.setItemWidget(item, widget)
            if contact.id == selected:
                self.contact_list.setCurrentItem(item)
        self.contact_list.blockSignals(False)
        self.contact_count.setText(str(len(contacts)))
        self.no_contacts.setVisible(not contacts)
        self._filter_contacts()

    def _filter_contacts(self) -> None:
        query = self.search.text().strip().casefold()
        for index in range(self.contact_list.count()):
            item = self.contact_list.item(index)
            item.setHidden(
                query not in self.contacts[item.data(Qt.ItemDataRole.UserRole)].name.casefold()
            )

    def _select_contact(
        self, current: QListWidgetItem | None, previous: QListWidgetItem | None
    ) -> None:
        if not current:
            return
        if self.peer:
            self.drafts[self.peer] = self.composer.toPlainText()
        self.peer = current.data(Qt.ItemDataRole.UserRole)
        self._history_offset = 0
        self.unread[self.peer] = 0
        contact = self.contacts[self.peer]
        self.chat_name.setText(contact.name)
        self.header_avatar.set_profile(contact.name, contact.id, contact.profile)
        self.composer.setPlainText(self.drafts.get(self.peer, ""))
        self.composer_frame.setEnabled(True)
        self.stack.setCurrentIndex(1)
        self.message_search.clear()
        self._update_status()
        self._render_messages()
        self._render_details()
        self.composer.setFocus()

    def _update_status(self) -> None:
        if not self.peer:
            return
        state = self.states.get(self.peer, {})
        if self.demo:
            text = "Демонстрационный диалог · сеть отключена"
        elif state.get("state") == "online":
            text = f"В сети  ·  {state['route']}  ·  E2EE"
        elif state.get("state") == "connecting":
            text = "Подключаемся к собеседнику…"
        else:
            contact = self.contacts.get(self.peer)
            if self.mailbox_status.isVisible() and contact:
                if not contact.lan:
                    text = "Не в сети · попросите LAN-карточку"
                elif not contact.verified:
                    text = "Для доставки через папку сверьте ключи"
                else:
                    text = "Не в сети · " + self.mailbox_status.text()
            else:
                text = state.get("reason") or "Не в сети · сообщения останутся в очереди"
        self.chat_status.setText(text)
        self.call_button.setEnabled(
            bool(
                not self.demo
                and not self.call_data
                and state.get("state") == "online"
                and state.get("voice")
            )
        )
        self.call_button.setToolTip(
            "Голосовой звонок"
            if state.get("voice")
            else "Для звонка оба собеседника должны быть в сети и поддерживать голос"
        )

    def _search_history(self) -> None:
        self._history_offset = 0
        self._render_messages()

    def _change_page(self, delta: int) -> None:
        self._history_offset = max(0, self._history_offset + delta)
        self._render_messages()

    def _render_messages(self) -> None:
        if not self.peer:
            return
        scroll = self.message_scroll.verticalScrollBar()
        position = scroll.value()
        query = self.message_search.text().strip().casefold()
        follow = (
            self._rendered_peer != self.peer
            or self._rendered_query != query
            or scroll.maximum() - position <= 40
        )
        self._rendered_peer, self._rendered_query = self.peer, query
        self._render_generation += 1
        generation = self._render_generation
        clear_layout(self.message_layout)
        messages = self.store.message_page(self.peer, self._history_offset, query)
        has_older = (
            len(messages) == 100
            if query
            else (self.store.message_count(self.peer) > self._history_offset + len(messages))
        )
        self.pager.setVisible(bool(has_older or self._history_offset))
        self.older_messages.setEnabled(has_older)
        self.newer_messages.setEnabled(self._history_offset > 0)
        self.page_label.setText(
            f"{self._history_offset + 1}–{self._history_offset + len(messages)}"
        )
        if not messages:
            self.message_layout.addStretch()
            empty = label(
                "Ничего не найдено" if query else "Нет сообщений",
                "Muted",
                True,
            )
            empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
            self.message_layout.addWidget(empty)
            self.message_layout.addStretch()
            return
        date = ""
        for message in messages:
            day = datetime.fromtimestamp(message.created).strftime("%d.%m.%Y")
            if day != date:
                date = day
                day_label = label(day, "Muted")
                day_label.setStyleSheet("font-size: 10px; color: #839b87; padding: 9px;")
                self.message_layout.addWidget(day_label, 0, Qt.AlignmentFlag.AlignHCenter)
            row = QWidget()
            row_layout = QHBoxLayout(row)
            row_layout.setContentsMargins(0, 0, 0, 0)
            bubble = self._bubble(message)
            if message.outgoing:
                row_layout.addStretch(1)
                row_layout.addWidget(bubble)
            else:
                row_layout.addWidget(bubble)
                row_layout.addStretch(1)
            self.message_layout.addWidget(row)
        self.message_layout.addStretch(1)

        def restore_scroll() -> None:
            if not self._closing and self._render_generation == generation:
                scroll.setValue(scroll.maximum() if follow else position)

        QTimer.singleShot(100, restore_scroll)

    def _bubble(self, message: Message) -> QFrame:
        frame = QFrame()
        frame.setObjectName("BubbleOut" if message.outgoing else "BubbleIn")
        frame.setMaximumWidth(490)
        frame.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Minimum)
        layout = QVBoxLayout(frame)
        spacing = 7 if self.local_profile.appearance.compact else 11
        layout.setContentsMargins(15, spacing, 15, spacing)
        layout.setSpacing(8)
        if message.kind == "text":
            body = label(message.text, wrap=True)
            body.setObjectName("MessageBody")
            body.ensurePolished()
            body.setMinimumWidth(
                min(360, max(160, body.fontMetrics().horizontalAdvance(message.text) + 4))
            )
            body.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            layout.addWidget(body)
        else:
            attachment_card(
                layout,
                message.filename,
                message.size,
                lambda: self._thumbnail(message),
                lambda: self.preview_attachment(message),
                lambda: self.save_attachment(message),
            )
        footer = datetime.fromtimestamp(message.created).strftime("%H:%M")
        if message.outgoing:
            footer += "  ·  " + {
                "delivered": "Доставлено",
                "failed": "Ошибка отправки",
                "stored": "В хранилище",
            }.get(message.status, "В очереди")
        if message.outgoing and message.lan_only and message.status == "queued":
            footer += " · только LAN"
        meta = label(footer, "Muted")
        meta.setStyleSheet("font-size: 10px; color: #a1b59e;")
        if message.original_peer_id and message.original_peer_id != message.peer_id:
            meta.setToolTip(
                "История прежнего ключа собеседника:\n" + fingerprint(message.original_peer_id)
            )
        layout.addWidget(meta, 0, Qt.AlignmentFlag.AlignRight)
        return frame

    def _event(self, kind: str, data: Any) -> None:
        if self._closing:
            return
        if kind == "identity_changing":
            self._stop_local_call("ended")
        elif kind == "identity":
            self.identity = data
            self.apply_appearance()
            self._refresh_card()
            self._render_details()
        elif kind in {"identity_finished", "contact_finished"}:
            self._identity_operation = False
            self.setEnabled(True)
            if self._card_dialog:
                self._card_dialog.set_busy(False)
                if data["success"]:
                    self._refresh_card()
            if data["success"]:
                self.notify(
                    "Новая карточка готова. Передайте её собеседникам."
                    if kind == "identity_finished"
                    else "Ключ контакта обновлён"
                )
        elif kind == "contact_replaced":
            old, new = data["old"], data["new"]
            if old in self.drafts:
                self.drafts[new] = self.drafts.pop(old)
            if old in self.unread:
                self.unread[new] = self.unread.pop(old)
            self.states.pop(old, None)
            if self.peer == old:
                self.peer = new
            self._refresh_contacts()
            self._refresh_peer_header()
            self._render_messages()
            self._render_details()
        elif kind == "card":
            self._refresh_card()
        elif kind == "tor":
            state = data.get("state")
            self.status_label.setText(
                "Tor готов" + (" · входящий порт недоступен" if not self._listener_ready else "")
                if state == "ready"
                else data.get("reason", "")
                if state == "error"
                else f"Tor · подключение {data.get('progress', 0)}%"
            )
        elif kind == "mailbox":
            self.mailbox_status.setText(str(data))
            self.mailbox_status.show()
            self._update_status()
        elif kind == "settings_saved":
            if data["success"]:
                self._refresh_card()
                if data.get("lan") and self._listener_ready:
                    self.notify("LAN включена. Обменяйтесь карточками и сверьте ключи.")
                    QTimer.singleShot(0, self, self.my_card)
                elif self._listener_ready:
                    self.notify("Настройки применены")
        elif kind == "files_saved":
            failures = data["failed"]
            if failures:
                first, reason = failures[0]
                saved = len(data["files"]) - len(failures)
                self.notify(
                    f"В очереди {saved} из {len(data['files'])}. "
                    f"Не добавлено — {len(failures)}. {first.path.name[:42]} · {reason}",
                    error=True,
                )
            elif data["peer"] != self.peer:
                self.notify(f"Файлов в очереди — {len(data['files'])}.")
        elif kind == "text_saved":
            self._pending_texts.discard(data["peer"])
            if data["success"]:
                if self.peer == data["peer"] and self.composer.toPlainText() == data["text"]:
                    self.composer.clear()
                if self.drafts.get(data["peer"]) == data["text"]:
                    self.drafts.pop(data["peer"], None)
            self._composer_changed()
        elif kind == "call":
            call_id, state = data["id"], data["state"]
            if state == "ended":
                self._remember_ended_call(call_id)
                if not self.call_data or self.call_data["id"] != call_id:
                    return
            elif (
                call_id in self._ended_calls
                or state in {"active", "connecting"}
                and (not self.call_data or self.call_data["id"] != call_id)
                or self.call_data
                and self.call_data["id"] != call_id
            ):
                return
            name = (
                self.contacts[data["peer"]].name if data["peer"] in self.contacts else "Собеседник"
            )
            if state in {"incoming", "connecting", "active"}:
                for viewer in (self._preview, self._review.viewer if self._review else None):
                    if viewer and viewer.player and viewer.player.isPlaying():
                        viewer.player.pause()
            self.call_bar.show_call(data, name)
            if data["state"] == "ended":
                if self.bridge:
                    self.bridge.set_audio_call(None)
                self.audio.stop()
                self.call_data = None
                self._last_mute = None
                reasons = {
                    "busy": "Собеседник уже разговаривает",
                    "declined": "Собеседник отклонил звонок",
                    "timeout": "Нет ответа на звонок",
                    "connection_lost": "Связь прервана. Микрофон выключен; можно позвонить снова.",
                    "audio_unavailable": "Аудиоустройство недоступно",
                }
                self.notify(reasons.get(data.get("reason", ""), "Звонок завершён"))
            else:
                self.call_data = data
                if state == "outgoing":
                    self._capture_allowed.add(call_id)
                if data["state"] == "incoming":
                    if self.audio.mode in {"test", "speaker"}:
                        self.audio.stop()
                    QApplication.alert(self, 3000)
                elif data["state"] == "active" and self.audio.mode != "call":
                    if call_id not in self._capture_allowed:
                        self._stop_local_call("declined")
                        return
                    try:
                        if self.bridge:
                            self.bridge.set_audio_call(call_id)
                        self.audio.start("call")
                    except (ValueError, OSError) as exc:
                        self._audio_fault(str(exc))
            self._update_status()
        elif kind == "call_stats":
            self.audio.network_stats.emit(data)
            self.call_bar.show_stats(data)
        elif kind == "error":
            self.notify(str(data), error=True)
            if self._identity_operation and self._card_dialog:
                self._card_dialog.status.setText(str(data))
        elif kind == "profile":
            self._refresh_contacts()
            if data == self.peer:
                self._refresh_peer_header()
                self._render_details()
        elif kind == "listener":
            self._listener_ready = bool(data["ok"])
            self.mailbox_status.hide()
            self.status_label.setText(
                f"●  LAN напрямую · {data['lan']}"
                if data.get("pinned")
                else f"●  Локальная сеть · {data['lan']}"
                if data.get("lan")
                else f"●  Локальный узел · порт {data['port']}"
                if data["ok"]
                else "●  Входящий порт недоступен"
            )
        elif kind == "peer":
            self.states[data["id"]] = data
            self._update_status()
            if not self._history_timer.isActive():
                self._history_timer.start()
        elif kind in {"changed", "received"}:
            if kind == "received":
                if data != self.peer:
                    self.unread[data] = self.unread.get(data, 0) + 1
                if data != self.peer or not self.isActiveWindow() or self.isMinimized():
                    QApplication.alert(self, 5000)
            if not self._history_timer.isActive():
                self._history_timer.start()

    def _flush_history(self) -> None:
        if not self._closing:
            self._refresh_contacts()
            if not self.message_search.text().strip() and self._history_offset == 0:
                self._render_messages()
            self._render_details()

    def notify(self, text: str, *, error: bool = False) -> None:
        """Show a nonmodal status message without interrupting typing."""
        self.toast.setText(text)
        self.toast.setObjectName("Error" if error else "Toast")
        self.toast.style().unpolish(self.toast)
        self.toast.style().polish(self.toast)
        self.toast.show()
        self._toast_timer.start(9000)

    def add_contact(self) -> None:
        """Import or refresh a contact, preserving verification only for the same key."""
        dialog = ContactDialog(
            self.identity.public_key, self, retired_keys=self.identity.retired_keys
        )
        if dialog.exec() and dialog.contact:
            contact = dialog.contact
            existing = self.contacts.get(contact.id)
            if existing:
                contact.preserve_routes(existing)
                contact.verified = existing.verified
                contact.profile = existing.profile
                contact.retired_keys = existing.retired_keys
                if contact.profile:
                    contact.name = contact.profile.name
            try:
                self.store.save_contact(contact)
            except ValueError as exc:
                self.notify(str(exc), error=True)
                return
            self._refresh_contacts()
            for index in range(self.contact_list.count()):
                item = self.contact_list.item(index)
                if item.data(Qt.ItemDataRole.UserRole) == contact.id:
                    self.contact_list.setCurrentItem(item)
                    break
            if self.bridge:
                self.bridge.submit(self.bridge.engine.refresh_contacts(restart=True))
            self.notify("Собеседник добавлен. Передайте ему вашу карточку и сравните ключи.")

    def _refresh_card(self) -> None:
        if self._card_dialog:
            self._card_dialog.set_card(self.identity.public_key, self.store.settings())

    def my_card(self) -> None:
        """Show the current public invitation, including the automatically generated onion route."""
        if self._card_dialog:
            self._card_dialog.raise_()
            return
        dialog = self._card_dialog = MyCardDialog(
            self.identity.public_key, self.store.settings(), demo=self.demo, parent=self
        )
        dialog.rotate_requested.connect(self._rotate_identity)
        dialog.settings_requested.connect(self.settings)
        dialog.exec()
        self._card_dialog = None
        dialog.deleteLater()

    def _rotate_identity(self, password: str) -> None:
        if self.bridge is None or self._identity_operation:
            return
        self._identity_operation = True
        self._stop_local_call("ended")
        self.setEnabled(False)
        self.bridge.submit(
            self.bridge.engine.rotate_identity(password), completion=("identity_finished", {})
        )

    def update_contact_card(self) -> None:
        """Update a selected contact, requiring independent confirmation for a different key."""
        if not self.peer or self._identity_operation:
            return
        old = self.contacts[self.peer]
        dialog = ContactDialog(
            self.identity.public_key, self, retired_keys=self.identity.retired_keys
        )
        dialog.setWindowTitle("Обновить карточку собеседника")
        if not dialog.exec() or dialog.contact is None:
            return
        contact = dialog.contact
        if contact.id == old.id:
            contact.preserve_routes(old)
            contact.verified, contact.profile, contact.retired_keys = (
                old.verified,
                old.profile,
                old.retired_keys,
            )
            self.store.save_contact(contact)
            if self.bridge:
                self.bridge.submit(self.bridge.engine.refresh_contacts(restart=True))
            self._refresh_contacts()
            self._render_details()
            self.notify("Адреса собеседника обновлены")
            return
        if not ConfirmContactKeyDialog(old, contact, self).exec():
            return
        if self.bridge:
            self._identity_operation = True
            self._stop_local_call("ended")
            self.setEnabled(False)
            self.bridge.submit(
                self.bridge.engine.replace_contact(old.id, contact),
                completion=("contact_finished", {}),
            )
        else:
            try:
                self.store.replace_contact_key(old.id, contact, verified_new_key=True)
                self._event("contact_replaced", {"old": old.id, "new": contact.id})
            except (ValueError, OSError, sqlite3.Error) as exc:
                self.notify(str(exc), error=True)

    def verify_peer(self) -> None:
        """Require an explicit out-of-band comparison before marking a key verified."""
        if not self.peer:
            return
        contact = self.contacts[self.peer]
        if VerifyDialog(self.identity.public_key, contact, self).exec():
            contact.verified = True
            self.store.save_contact(contact)
            self._render_details()
            self.notify("Отпечаток ключа собеседника подтверждён.")

    def lan_settings(self) -> None:
        """Configure the private subnet and optional shared delivery folder."""
        dialog = LanDialog(self.store.settings(), self.store.folder, self, demo=self.demo)
        if dialog.exec() and self.bridge:
            self._stop_local_call("ended")
            self.bridge.submit(
                self.bridge.engine.apply_settings(dialog.settings),
                completion=("settings_saved", {"lan": bool(dialog.settings.lan_address)}),
            )
            self.notify("Переподключение…")
        dialog.deleteLater()

    def settings(self) -> None:
        """Edit local network settings and make a public invitation available."""
        dialog = SettingsDialog(self.store.settings(), self.identity.public_key, self)
        if dialog.exec():
            if self.bridge:
                self.bridge.submit(
                    self.bridge.engine.apply_settings(dialog.settings),
                    completion=("settings_saved", {}),
                )
                self.notify("Применение настроек…")
            else:
                self.store.save_settings(dialog.settings)
                self.notify("Настройки сохранены")

    def edit_profile(self) -> None:
        """Open a staged editor from the avatar button without interrupting networking."""
        dialog = ProfileEditor(self.store.profile(), self.identity.public_key, self)
        if dialog.exec():
            try:
                self.save_profile(dialog.profile)
            except (ValueError, OSError, sqlite3.Error) as exc:
                self.notify(f"Не удалось сохранить профиль: {exc}", error=True)

    def save_profile(self, profile: LocalProfile) -> None:
        """Persist profile edits before updating views or making them eligible for sharing."""
        self.store.save_profile(profile)
        self.local_profile = self.store.profile()
        self.apply_appearance()
        self._refresh_contacts()
        self._render_messages()
        self.notify("Профиль сохранён")

    def apply_appearance(self) -> None:
        """Apply local preferences and the current avatar without restarting the service."""
        appearance = self.local_profile.appearance
        app = QApplication.instance()
        if isinstance(app, QApplication):
            app.setStyleSheet(stylesheet(appearance))
        self.profile_button.setIcon(
            QIcon(
                avatar_pixmap(
                    self.local_profile.public.name,
                    self.identity.public_key,
                    36,
                    self.local_profile.public,
                )
            )
        )
        self.profile_button.setToolTip(f"{self.local_profile.public.name} · Мой профиль · Ctrl+P")
        text_color = contrast_text(appearance.accent)
        self.brand.setStyleSheet(
            f"background: {appearance.accent}; color: {text_color}; border-radius: 15px; "
            "font-size: 37px; font-weight: 600;"
        )
        for action in self.findChildren(QPushButton):
            name = action.property("icon_name")
            if action.objectName() == "Primary" and name:
                action.setIcon(icon(str(name), text_color))
        self.message_layout.setSpacing(8 if appearance.compact else 13)
        self.composer.setFixedHeight(48 if appearance.compact else 58)

    def _refresh_peer_header(self) -> None:
        if self.peer and self.peer in self.contacts:
            contact = self.contacts[self.peer]
            self.chat_name.setText(contact.name)
            self.header_avatar.set_profile(contact.name, contact.id, contact.profile)

    def start_call(self) -> None:
        """Invite an online peer after checking devices without opening the microphone."""
        if not self.peer or not self.bridge:
            self.notify("В демонстрации звонки отключены")
            return
        try:
            self.audio.check_devices()
        except (ValueError, OSError) as exc:
            self.notify(f"{exc}. Откройте «Голос и звук».", error=True)
            return
        if self.audio.mode in {"test", "speaker"}:
            self.audio.stop()
        self.bridge.submit(self.bridge.engine.voice.invite(self.peer))

    def accept_call(self) -> None:
        """Explicitly consent to a call; hardware waits until media keys are confirmed."""
        if not self.bridge or not self.call_data:
            return
        try:
            self.audio.check_devices()
            self._capture_allowed.add(self.call_data["id"])
            self.bridge.submit(self.bridge.engine.voice.accept(self.call_data["id"]))
        except (ValueError, OSError) as exc:
            self.notify(str(exc), error=True)
            self._stop_local_call("audio_unavailable")

    def _remember_ended_call(self, call_id: str) -> None:
        if call_id not in self._ended_calls:
            self._ended_calls.append(call_id)
        self._capture_allowed.discard(call_id)

    def _stop_local_call(self, reason: str) -> None:
        call, self.call_data = self.call_data, None
        if call:
            self._remember_ended_call(call["id"])
        if self.bridge:
            self.bridge.set_audio_call(None)
        self.audio.stop()
        self._last_mute = None
        if call:
            self.call_bar.show_call({**call, "state": "ended"}, "")
            if self.bridge:
                self.bridge.submit(self.bridge.engine.voice.hangup(reason, call_id=call["id"]))
        self._update_status()

    def hangup_call(self) -> None:
        """Release capture immediately, without waiting for a network acknowledgement."""
        reason = "declined" if self.call_data and self.call_data["state"] == "incoming" else "ended"
        self._stop_local_call(reason)

    def toggle_microphone(self) -> None:
        """Hard-mute the microphone only during a live call."""
        if self.audio.mode == "call":
            self.audio.set_muted(not self.audio.muted)

    def _audio_controls(self) -> None:
        if self.bridge and self.call_data and self.audio.mode == "call":
            muted = (
                self.audio.muted
                or self.audio.deafened
                or (self.audio.settings.push_to_talk and not self.audio.ptt_pressed)
            )
            if muted != self._last_mute:
                self._last_mute = muted
                self.bridge.submit(
                    self.bridge.engine.voice.set_muted(muted, call_id=self.call_data["id"])
                )

    def _audio_fault(self, message: str) -> None:
        self._stop_local_call("audio_unavailable")
        self.notify(message, error=True)

    def audio_settings(self) -> None:
        """Open local audio controls without starting capture merely by opening the dialog."""
        dialog = AudioDialog(self.audio, self)
        if dialog.exec():
            try:
                self.store.save_audio_settings(dialog.settings)
                self.audio.configure(dialog.settings)
                self.notify("Настройки голоса сохранены на этом устройстве")
            except (ValueError, OSError, sqlite3.Error) as exc:
                self.notify(f"Не удалось сохранить звук: {exc}", error=True)

    def _composer_changed(self) -> None:
        length = len(self.composer.toPlainText().strip())
        self.send_button.setEnabled(
            bool(self.peer and self.peer not in self._pending_texts and 0 < length <= MAX_TEXT_SIZE)
        )

    def send_text(self) -> None:
        """Hand text to the durable outbox; offline status never disables writing."""
        original = self.composer.toPlainText()
        text = original.strip()
        if not self.peer or not text or self.peer in self._pending_texts:
            return
        if len(text) > MAX_TEXT_SIZE:
            self.notify(f"Максимум {MAX_TEXT_SIZE} символов в одном сообщении.", error=True)
            return
        if self.bridge:
            self._pending_texts.add(self.peer)
            self._composer_changed()
            self.bridge.submit(
                self.bridge.engine.queue_text(self.peer, text),
                completion=("text_saved", {"peer": self.peer, "text": original}),
            )
        else:
            try:
                self.store.save_message(Message(self.peer, text=text))
            except (ValueError, OSError, sqlite3.Error) as exc:
                self.notify(f"Не удалось сохранить сообщение: {exc}", error=True)
                return
            self._event("changed", self.peer)
            self.notify("Демонстрация: сообщение сохранено локально; сеть отключена.")
            self.composer.clear()
            self.drafts.pop(self.peer, None)

    def _drop_target(self) -> str | None:
        if self._closing or self._identity_operation or self._review:
            return None
        return self.peer

    def attach_file(self) -> None:
        """Choose one or more files for the contact selected when the picker opened."""
        peer = self._drop_target()
        if peer:
            choose_file(
                self,
                "Прикрепить файлы",
                lambda paths: self._review_files(peer, paths),
                multiple=True,
            )

    def _review_files(self, peer: str, paths: list[Path]) -> None:
        if self._closing or self._review:
            return
        contact = self.contacts.get(peer)
        if self._identity_operation or not contact:
            self.notify("Контакт изменился. Выберите собеседника заново.", error=True)
            return
        if self._preview:
            self._preview.reject()
        try:
            review = AttachmentReview(contact.name, paths, self)
        except ValueError as exc:
            self.notify(str(exc), error=True)
            return
        self._review = review

        def submit() -> None:
            if self._closing or not review.items:
                return
            if self._identity_operation or peer not in self.contacts:
                self.notify("Контакт изменился. Выберите собеседника заново.", error=True)
            elif self.bridge:
                self.bridge.submit(self.bridge.engine.queue_files(peer, tuple(review.items)))
            else:
                self.notify("В демонстрации передача файлов отключена.")

        def finished() -> None:
            self._review = None
            review.deleteLater()

        review.accepted.connect(submit)
        review.finished.connect(finished)
        review.open()

    def _thumbnail(self, message: Message) -> QPixmap:
        key = (message.blob_id, message.content_hash, message.filename)
        if self._closing:
            return QPixmap()
        if key in self._thumbnails:
            self._thumbnails.move_to_end(key)
            return self._thumbnails[key]
        try:
            data = self.store.read_blob(message.blob_id, message.content_hash)
            still = raster_image(message.filename, data, QSize(302, 164))
        except (OSError, ValueError, CryptoError):
            return QPixmap()
        pixmap = QPixmap.fromImage(still)
        self._thumbnails[key] = pixmap
        if len(self._thumbnails) > 24:
            self._thumbnails.popitem(last=False)
        return pixmap

    def preview_attachment(self, message: Message) -> None:
        """Authenticate a local blob before opening a single memory-backed viewer."""
        if self._closing:
            return
        try:
            data = self.store.read_blob(message.blob_id, message.content_hash)
        except (OSError, ValueError, CryptoError):
            self.notify("Файл недоступен или повреждён.", error=True)
            return
        if self._preview:
            self._preview.reject()
        viewer = PreviewDialog(message.filename, data, self, lambda: self.save_attachment(message))
        self._preview = viewer

        def finished() -> None:
            self._preview = None
            viewer.deleteLater()

        viewer.finished.connect(finished)
        viewer.show()

    def save_attachment(self, message: Message) -> None:
        """Decrypt an attachment only to the destination explicitly chosen by the user."""

        def selected(path: Path) -> None:
            if self._closing:
                return
            try:
                path.write_bytes(self.store.read_blob(message.blob_id, message.content_hash))
                self.notify("Файл сохранён в выбранную папку.")
            except (OSError, ValueError, CryptoError) as exc:
                self.notify(f"Не удалось сохранить файл: {exc}", error=True)

        choose_file(
            self,
            "Сохранить расшифрованный файл",
            selected,
            save=True,
            suggested_name=message.filename,
        )

    def _focus_search(self) -> None:
        if self.peer:
            self.message_search.show()
            self.message_search.setFocus()
        else:
            self.search.setFocus()

    def _close_search(self) -> None:
        self.message_search.clear()
        self.message_search.hide()

    def _focus_contacts(self) -> None:
        self.search.setFocus()

    def _toggle_details(self) -> None:
        self.details_frame.setVisible(not self.details_frame.isVisible())

    def closeEvent(self, event: QCloseEvent) -> None:
        """Flush networking and history before closing the unlocked profile."""
        self._closing = True
        if self._preview:
            self._preview.reject()
        if self._review:
            self._review.reject()
        self._thumbnails.clear()
        self._toast_timer.stop()
        self._history_timer.stop()
        self.audio.shutdown()
        if self.bridge and not self.bridge.stop():
            event.ignore()
            QTimer.singleShot(500, self.close)
            return
        self.store.close()
        event.accept()
