"""Own invitation and explicit, out-of-band approval of contact-key changes."""

from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QHBoxLayout,
    QLineEdit,
    QPushButton,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from easymessage.models import Contact, NetworkSettings, fingerprint
from easymessage.ui.dialogs import label
from easymessage.ui.file_dialog import choose_file


class MyCardDialog(QDialog):
    """Export public connection data and request a password-confirmed signing-key rotation."""

    rotate_requested = Signal(str)
    settings_requested = Signal()

    def __init__(
        self,
        key: str,
        settings: NetworkSettings,
        *,
        demo: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.busy = False
        self.setWindowTitle("Моя карточка · EasyMessage")
        self.resize(580, 610)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 28, 28, 28)
        layout.setSpacing(14)
        layout.addWidget(label("Моя карточка", "Title"))
        layout.addWidget(label("Передайте её собеседнику через доверенный канал.", "Muted", True))
        self.key = label("", wrap=True)
        self.key.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.key.setStyleSheet("font-family: Consolas; font-size: 13px;")
        layout.addWidget(self.key)
        self.card = QTextEdit()
        self.card.setAcceptRichText(False)
        self.card.setReadOnly(True)
        self.card.setAccessibleName("Моя публичная карточка")
        layout.addWidget(self.card, 1)
        self.status = label("", "Muted", True)
        layout.addWidget(self.status)
        row = QHBoxLayout()
        self.copy = QPushButton("Скопировать карточку")
        self.copy.setObjectName("Primary")
        self.copy.clicked.connect(self.copy_card)
        row.addWidget(self.copy)
        self.export = QPushButton("Сохранить в файл…")
        self.export.clicked.connect(self.save_card)
        row.addWidget(self.export)
        settings_button = QPushButton("Подключение")
        settings_button.clicked.connect(self.settings_requested.emit)
        row.addWidget(settings_button)
        layout.addLayout(row)
        self.rotate = QPushButton("Создать новую карточку и ключ…")
        self.rotate.setObjectName("Outline")
        self.rotate.setEnabled(not demo)
        self.rotate.clicked.connect(self.request_rotation)
        layout.addWidget(self.rotate)
        layout.addWidget(
            label(
                "При смене ключа ваши контакты и история сохранятся. Собеседникам потребуется "
                "новая карточка и повторная проверка отпечатка.",
                "Muted",
                True,
            )
        )
        self._demo = demo
        self.set_card(key, settings)

    def set_card(self, key: str, settings: NetworkSettings) -> None:
        """Refresh addresses and the current fingerprint without exposing private key material."""
        groups = fingerprint(key).split()
        self.key.setText("\n".join(" ".join(groups[i : i + 4]) for i in range(0, 16, 4)))
        contact = settings.invitation(key)
        self.card.setPlainText(contact.card())
        self.export.setVisible(bool(contact.lan))
        self.export.setEnabled(not self.busy and not self._demo)
        self._has_route = bool(contact.lan or contact.direct or contact.tor)
        self.copy.setEnabled(self._has_route and not self.busy)
        if not self.busy:
            self.status.setText(
                "Карточка LAN · добавьте друг друга через Ctrl+N и сверьте ключи."
                if contact.lan
                else "Карточка готова"
                if self._has_route
                else (
                    "Tor создаёт адрес подключения…"
                    if settings.managed_tor
                    else "В карточке нет адреса. Настройте подключение."
                )
            )

    def save_card(self) -> None:
        """Export a public LAN invitation for transfer by USB, without secrets or paths."""
        text = self.card.toPlainText()
        contact = Contact.parse_card(text)
        if self._demo or self.busy or not contact.lan:
            return

        def write(path: Path) -> None:
            if self.busy or self.card.toPlainText() != text:
                self.status.setText("Карточка изменилась. Сохраните её заново.")
                return
            try:
                with path.open("x", encoding="ascii") as stream:
                    stream.write(text)
                self.status.setText("Передайте файл собеседнику. Он откроет его через Ctrl+N.")
            except FileExistsError:
                self.status.setText("Файл уже существует. Выберите другое имя.")
            except OSError:
                self.status.setText("Не удалось записать файл. Выберите другую папку.")

        choose_file(
            self,
            "Сохранить публичную карточку",
            write,
            name_filter="Карточка EasyMessage (*.emcard)",
            save=True,
            suggested_name=f"EasyMessage-{contact.id[:8]}.emcard",
        )

    def copy_card(self) -> None:
        """Copy only a routable public invitation."""
        if self._has_route and not self.busy:
            QApplication.clipboard().setText(self.card.toPlainText())
            self.status.setText("Карточка скопирована")

    def set_busy(self, value: bool) -> None:
        """Prevent a second rotation or dismissal while the vault replacement is committing."""
        self.busy = value
        self.rotate.setEnabled(not value and not self._demo)
        self.export.setEnabled(not value and not self._demo)
        self.copy.setEnabled(not value and self._has_route)
        if value:
            self.status.setText("Создание новой карточки…")

    def request_rotation(self) -> None:
        """Require the existing profile password and a deliberate key-changing action."""
        if self.busy or self._demo:
            return
        confirm = QDialog(self)
        confirm.setWindowTitle("Сменить ключ личности")
        confirm.setMinimumWidth(500)
        layout = QVBoxLayout(confirm)
        layout.setContentsMargins(26, 26, 26, 26)
        layout.setSpacing(16)
        layout.addWidget(label("Новый ключ личности", "Title"))
        layout.addWidget(
            label(
                "Звонок завершится. Контакты, файлы, история и пароль останутся. "
                "Передайте новую карточку собеседникам. Прежний ключ перестанет использоваться "
                "в этом приложении.",
                "Muted",
                True,
            )
        )
        password = QLineEdit()
        password.setEchoMode(QLineEdit.EchoMode.Password)
        password.setMaxLength(1024)
        password.setPlaceholderText("Текущий пароль профиля")
        layout.addWidget(password)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Cancel)
        buttons.button(QDialogButtonBox.StandardButton.Cancel).setText("Отмена")
        change = buttons.addButton("Сменить ключ", QDialogButtonBox.ButtonRole.AcceptRole)
        change.setObjectName("Primary")
        change.setEnabled(False)
        password.textChanged.connect(lambda value: change.setEnabled(bool(value)))
        change.clicked.connect(confirm.accept)
        buttons.rejected.connect(confirm.reject)
        layout.addWidget(buttons)
        if confirm.exec():
            value = password.text()
            password.clear()
            self.set_busy(True)
            self.rotate_requested.emit(value)
        password.clear()

    def reject(self) -> None:
        """Allow cancellation before commitment, never halfway through an atomic key change."""
        if not self.busy:
            super().reject()

    def closeEvent(self, event: QCloseEvent) -> None:
        """Keep the operation result visible while the identity is being committed."""
        if self.busy:
            event.ignore()
        else:
            super().closeEvent(event)


class ConfirmContactKeyDialog(QDialog):
    """Require a fresh fingerprint comparison; matching names never authorize replacement."""

    def __init__(self, old: Contact, new: Contact, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Обновить ключ собеседника")
        self.resize(570, 520)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 28, 28, 28)
        layout.setSpacing(16)
        layout.addWidget(label("Изменился ключ собеседника", "Title"))
        layout.addWidget(
            label(
                "Сравните новый отпечаток с собеседником через другой доверенный канал. "
                "Совпадения имени недостаточно. История сохранится с отметкой прежнего ключа.",
                "Muted",
                True,
            )
        )
        for title, key in (("ПРЕЖНИЙ КЛЮЧ", old.public_key), ("НОВЫЙ КЛЮЧ", new.public_key)):
            layout.addWidget(label(title, "Eyebrow"))
            value = label(fingerprint(key), wrap=True)
            value.setStyleSheet("font-family: Consolas; font-size: 13px;")
            value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            layout.addWidget(value)
        self.confirm = QCheckBox("Новый отпечаток совпадает с полученным от собеседника")
        layout.addWidget(self.confirm)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Cancel)
        buttons.button(QDialogButtonBox.StandardButton.Cancel).setText("Отмена")
        self.apply = buttons.addButton("Обновить контакт", QDialogButtonBox.ButtonRole.AcceptRole)
        self.apply.setObjectName("Primary")
        self.apply.setEnabled(False)
        self.confirm.toggled.connect(self.apply.setEnabled)
        self.apply.clicked.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
