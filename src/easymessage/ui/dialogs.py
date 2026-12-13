"""Profile, invitation, key-verification and transport dialogs."""

from dataclasses import replace
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from easymessage.crypto import Identity
from easymessage.models import Contact, NetworkSettings, fingerprint
from easymessage.ui.file_dialog import choose_file
from easymessage.ui.theme import icon


def label(text: str, name: str = "", wrap: bool = False) -> QLabel:
    """Create plain-text labels so remote names cannot inject rich text."""
    result = QLabel(text)
    result.setTextFormat(Qt.TextFormat.PlainText)
    result.setObjectName(name)
    result.setWordWrap(wrap)
    return result


class ProfileDialog(QDialog):
    """Create or unlock an encrypted local profile without a server account."""

    def __init__(self, folder: Path) -> None:
        super().__init__()
        self.folder = folder
        self.identity: Identity | None = None
        self.is_new = not (folder / "identity.json").exists()
        self.display_name = "Я"
        self.setWindowTitle("EasyMessage · локальный профиль")
        self.setFixedWidth(470)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(36, 36, 36, 32)
        layout.setSpacing(18)
        layout.addWidget(label("EASYMESSAGE", "Eyebrow"))
        layout.addWidget(label("Создать профиль" if self.is_new else "Открыть профиль", "Title"))
        layout.addWidget(
            label(
                "Пароль защищает ключи и локальную историю."
                if self.is_new
                else "Введите пароль, чтобы открыть ключи и локальную историю.",
                "Muted",
                True,
            )
        )
        self.name_input = QLineEdit()
        self.name_input.setMaxLength(80)
        self.name_input.setPlaceholderText("Ваше имя")
        if self.is_new:
            layout.addWidget(self.name_input)
        self.password = QLineEdit()
        self.password.setEchoMode(QLineEdit.EchoMode.Password)
        self.password.setPlaceholderText("Пароль · не менее 10 символов")
        self.password.setMaxLength(1024)
        layout.addWidget(self.password)
        self.lan_settings: NetworkSettings | None = None
        self.lan_only = QCheckBox("Только локальная сеть · без интернета")
        self.confirm = QLineEdit()
        self.confirm.setEchoMode(QLineEdit.EchoMode.Password)
        self.confirm.setPlaceholderText("Повторите пароль")
        self.confirm.setMaxLength(1024)
        if self.is_new:
            layout.addWidget(self.confirm)
            layout.addWidget(self.lan_only)
            layout.addWidget(
                label("Пароль нельзя сбросить. Сохраните его в надёжном месте.", "Muted", True)
            )
        self.error = label("", "Error", True)
        self.error.hide()
        layout.addWidget(self.error)
        button = QPushButton("Создать профиль" if self.is_new else "Открыть мессенджер")
        button.setObjectName("Primary")
        button.clicked.connect(self.unlock)
        self.password.returnPressed.connect(self.unlock)
        self.confirm.returnPressed.connect(self.unlock)
        layout.addWidget(button)

    def unlock(self) -> None:
        """Authenticate the vault before allowing access to any history."""
        try:
            password = self.password.text()
            if self.is_new and password != self.confirm.text():
                raise ValueError("Пароли не совпадают")
            if self.is_new:
                from easymessage.models import PublicProfile

                self.display_name = PublicProfile(name=self.name_input.text()).name
            self.lan_settings = None
            if self.is_new and self.lan_only.isChecked():
                if len(password) < 10:
                    raise ValueError("Используйте пароль длиной не менее 10 символов")
                from easymessage.ui.lan_dialog import LanDialog

                setup = LanDialog(
                    NetworkSettings(name=self.display_name, managed_tor=True), self.folder, self
                )
                if not setup.exec():
                    return
                self.lan_settings = setup.settings
            self.identity = (
                Identity.create(self.folder, password)
                if self.is_new
                else Identity.unlock(self.folder, password)
            )
            self.password.clear()
            self.confirm.clear()
            self.accept()
        except (ValueError, OSError) as exc:
            self.error.setText(str(exc))
            self.error.show()


class ContactDialog(QDialog):
    """Import a public card received via an independently trusted channel."""

    def __init__(
        self, own_key: str, parent: QWidget | None = None, *, retired_keys: tuple[str, ...] = ()
    ) -> None:
        super().__init__(parent)
        self.own_key = own_key
        self.retired_keys = retired_keys
        self.contact: Contact | None = None
        self.setWindowTitle("Добавить собеседника")
        self.resize(520, 390)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 28, 28, 28)
        layout.setSpacing(16)
        layout.addWidget(label("Новый собеседник", "Title"))
        layout.addWidget(
            label(
                "Попросите собеседника скопировать свою карточку в EasyMessage и передать её вам. "
                "Для соединения оба участника должны добавить карточки друг друга.",
                "Muted",
                True,
            )
        )
        self.card = QTextEdit()
        self.card.setPlaceholderText("easymessage:…")
        self.card.setAcceptRichText(False)
        layout.addWidget(self.card)
        load = QPushButton("Открыть карточку из файла…")
        load.setObjectName("Outline")
        load.clicked.connect(self.open_card)
        layout.addWidget(load)
        self.error = label("", "Error", True)
        self.error.hide()
        layout.addWidget(self.error)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Cancel)
        buttons.button(QDialogButtonBox.StandardButton.Cancel).setText("Отмена")
        add = buttons.addButton("Добавить собеседника", QDialogButtonBox.ButtonRole.AcceptRole)
        add.setObjectName("Primary")
        add.clicked.connect(self.import_card)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def open_card(self) -> None:
        """Load an untrusted bounded public card for explicit confirmation."""

        def read(path: Path) -> None:
            try:
                with path.open("rb") as stream:
                    value = stream.read(4097).decode("ascii")
                parsed = Contact.parse_card(value)
                self.card.setPlainText(value)
                self.error.setText(f"Карточка · {parsed.name}. Сверьте ключи после добавления.")
            except (OSError, ValueError, TypeError, AttributeError):
                self.card.clear()
                self.error.setText("Файл не содержит корректную карточку EasyMessage.")
            self.error.show()

        choose_file(self, "Открыть карточку", read, name_filter="Карточка EasyMessage (*.emcard)")

    def import_card(self) -> None:
        """Validate an invitation without inheriting its claimed verification state."""
        try:
            self.contact = Contact.parse_card(self.card.toPlainText())
            if self.contact.id == self.own_key or self.contact.id in self.retired_keys:
                raise ValueError("Это ваша карточка. Нужна карточка собеседника.")
            self.accept()
        except (ValueError, TypeError, AttributeError) as exc:
            self.error.setText(str(exc))
            self.error.show()


class VerifyDialog(QDialog):
    """Explicit out-of-band comparison of full pinned identity fingerprints."""

    def __init__(self, own_key: str, contact: Contact, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Проверка ключей")
        self.resize(540, 410)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 28, 28, 28)
        layout.setSpacing(16)
        layout.addWidget(label("Проверка ключей", "Title"))
        layout.addWidget(
            label(
                "Сравните оба отпечатка при личной встрече или по другому доверенному каналу. "
                "Подтверждайте только полное совпадение всех групп.",
                "Muted",
                True,
            )
        )
        for title, key in [("ВАШ КЛЮЧ", own_key), (f"КЛЮЧ: {contact.name}", contact.public_key)]:
            layout.addWidget(label(title, "Eyebrow"))
            groups = fingerprint(key).split()
            value = label(" ".join(groups[:8]) + "\n" + " ".join(groups[8:]))
            value.setStyleSheet(
                "font-family: Consolas; font-size: 15px; color: #c4e6ab; "
                "padding: 12px; background: #1d2c21; border-radius: 9px;"
            )
            value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            layout.addWidget(value)
        self.confirm = QCheckBox("Я сравнил(а) оба отпечатка. Они полностью совпадают.")
        layout.addWidget(self.confirm)
        button = QPushButton("Подтвердить ключ собеседника")
        button.setObjectName("Primary")
        button.setEnabled(False)
        self.confirm.toggled.connect(button.setEnabled)
        button.clicked.connect(self.accept)
        layout.addWidget(button)


class SettingsDialog(QDialog):
    """Expose honest transport configuration; Tor is never presented as bundled."""

    def __init__(
        self, settings: NetworkSettings, own_key: str, parent: QWidget | None = None
    ) -> None:
        super().__init__(parent)
        self.settings = replace(settings)
        self.own_key = own_key
        self.fields: dict[str, QLineEdit | QSpinBox] = {}
        self.setWindowTitle("Настройки соединения")
        self.resize(620, 730)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(12)
        layout.addWidget(label("Соединение", "Title"))
        tabs = QTabWidget()
        network = QWidget()
        network_layout = QVBoxLayout(network)
        network_layout.setContentsMargins(0, 12, 0, 0)
        network_scroll = QScrollArea()
        network_scroll.setWidgetResizable(True)
        network_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        network_scroll.setWidget(network)
        tabs.addTab(network_scroll, "Подключение")
        if settings.lan_address:
            layout.addWidget(
                label(
                    "Активна локальная сеть. Настройки интернета применятся после выхода из неё.",
                    "Muted",
                    True,
                )
            )
        layout.addWidget(tabs, 1)
        group = QGroupBox("Прямое соединение")
        form = QFormLayout(group)
        form.setSpacing(10)
        for key, title in [
            ("bind_host", "Слушать на адресе"),
            ("port", "TCP-порт"),
            ("advertised_host", "Адрес в вашей карточке"),
        ]:
            self._field(form, settings, key, title)
        self.fields["advertised_host"].setToolTip(
            "Локальный IP для одной сети; внешний IP/имя и проброс порта — для интернета."
        )
        network_layout.addWidget(group)
        tor = QGroupBox("Резервный транспорт Tor")
        tor_form = QFormLayout(tor)
        self.managed_tor = QCheckBox("Встроенный Tor · настройка автоматически")
        self.managed_tor.setChecked(settings.managed_tor)
        tor_form.addRow(self.managed_tor)
        self.tor_enabled = QCheckBox("Использовать Tor при недоступности прямого P2P")
        self.tor_enabled.setChecked(settings.tor_enabled)
        tor_form.addRow(self.tor_enabled)
        self.tor_only = QCheckBox("Только Tor · не раскрывать IP собеседнику напрямую")
        self.tor_only.setChecked(settings.tor_only)
        tor_form.addRow(self.tor_only)
        for key, title in [
            ("socks_host", "SOCKS5-адрес"),
            ("socks_port", "SOCKS5-порт"),
            ("onion_host", "Ваш .onion v3"),
            ("onion_port", "Порт onion-сервиса"),
        ]:
            self._field(tor_form, settings, key, title)
        self.bridge_mode = QComboBox()
        for title, mode in (
            ("Автоматически", "auto"),
            ("Без мостов", "direct"),
            ("Мосты obfs4", "obfs4"),
            ("Snowflake", "snowflake"),
        ):
            self.bridge_mode.addItem(title, mode)
        self.bridge_mode.setCurrentIndex(self.bridge_mode.findData(settings.tor_bridge_mode))
        tor_form.addRow("Доступ к сети Tor", self.bridge_mode)
        self.managed_tor.toggled.connect(self._managed_fields)
        self._managed_fields()
        network_layout.addWidget(tor)
        network_layout.addWidget(
            label(
                "Встроенный Tor создаёт адрес без настройки маршрутизатора. Для ручного Tor "
                "выключите автоматическую настройку. В режиме «Только Tor» слушайте 127.0.0.1.",
                "Muted",
                True,
            )
        )
        incoming = QWidget()
        incoming_layout = QVBoxLayout(incoming)
        incoming_layout.setContentsMargins(0, 12, 0, 0)
        limits = QGroupBox("Входящая история и файлы")
        limits_form = QFormLayout(limits)
        for key, title in (
            ("inbox_peer_mib", "Объём от одного собеседника"),
            ("inbox_total_mib", "Общий объём"),
            ("inbox_peer_messages", "Сообщений от одного собеседника"),
            ("inbox_total_messages", "Сообщений всего"),
        ):
            self._field(limits_form, settings, key, title)
        incoming_layout.addWidget(limits)
        incoming_layout.addWidget(
            label(
                "После достижения лимита новые сообщения не принимаются и не подтверждаются. "
                "Сохранённая история остаётся доступной. Чтобы продолжить приём, увеличьте лимит.",
                "Muted",
                True,
            )
        )
        incoming_layout.addWidget(
            label(
                "От одного собеседника: до 60 сообщений, 8 файлов и 32 МиБ трафика в минуту. "
                "Для диска сохраняется запас 64 МиБ.",
                "Muted",
                True,
            )
        )
        incoming_layout.addStretch()
        tabs.addTab(incoming, "Входящие данные")
        layout.addWidget(
            label(
                "Сохранение настроек переподключит собеседников и завершит звонок.", "Muted", True
            )
        )
        self.error = label("", "Error", True)
        self.error.hide()
        layout.addWidget(self.error)
        row = QHBoxLayout()
        copy = QPushButton("Скопировать мою карточку")
        copy.setIcon(icon("copy"))
        copy.setObjectName("Outline")
        copy.clicked.connect(self.copy_card)
        row.addWidget(copy)
        row.addStretch()
        save = QPushButton("Сохранить")
        save.setObjectName("Primary")
        save.clicked.connect(self.save)
        row.addWidget(save)
        layout.addLayout(row)

    def _managed_fields(self) -> None:
        automatic = self.managed_tor.isChecked()
        for name in ("socks_host", "socks_port", "onion_host"):
            if name in self.fields:
                self.fields[name].setEnabled(not automatic)
        self.bridge_mode.setEnabled(automatic)

    def _field(self, form: QFormLayout, settings: NetworkSettings, key: str, title: str) -> None:
        value = getattr(settings, key)
        field: QLineEdit | QSpinBox
        if isinstance(value, int):
            field = QSpinBox()
            field.setRange(
                1, 16384 if key.endswith("_mib") else 100000 if key.startswith("inbox_") else 65535
            )
            if key.endswith("_mib"):
                field.setSuffix(" МиБ")
            field.setValue(value)
        else:
            field = QLineEdit(str(value))
            field.setMaxLength(253)
        self.fields[key] = field
        form.addRow(title, field)

    def collect(self) -> NetworkSettings:
        """Validate edited values before saving or exporting an invitation."""
        values: dict[str, Any] = {
            key: field.value() if isinstance(field, QSpinBox) else field.text().strip()
            for key, field in self.fields.items()
        }
        result = replace(
            self.settings,
            **values,
            tor_enabled=self.tor_enabled.isChecked(),
            tor_only=self.tor_only.isChecked(),
            managed_tor=self.managed_tor.isChecked(),
            tor_bridge_mode=self.bridge_mode.currentData(),
        )
        result.validate()
        return result

    def copy_card(self) -> None:
        """Export the exact currently edited public connection information."""
        try:
            settings = self.collect()
            card = settings.invitation(self.own_key)
            if not (card.lan or card.direct or card.tor):
                raise ValueError(
                    "В карточке нет адреса. Сохраните настройки и дождитесь адреса Tor."
                )
            QApplication.clipboard().setText(card.card())
            self.error.setText("Карточка скопирована. Сохраните настройки перед подключением.")
            self.error.show()
        except ValueError as exc:
            self.error.setText(str(exc))
            self.error.show()

    def save(self) -> None:
        """Accept only a complete valid configuration."""
        try:
            self.settings = self.collect()
            self.accept()
        except ValueError as exc:
            self.error.setText(str(exc))
            self.error.show()
