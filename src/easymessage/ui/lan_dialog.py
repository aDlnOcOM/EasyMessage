"""Guided local networking and optional encrypted store-and-forward setup."""

from dataclasses import replace
from pathlib import Path
from queue import Empty, SimpleQueue
from threading import Thread

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from easymessage import windows_lan
from easymessage.lan import available, interfaces
from easymessage.mailbox_files import probe
from easymessage.models import NetworkSettings
from easymessage.ui.dialogs import label
from easymessage.ui.theme import icon


def _check_folder(
    result: SimpleQueue[tuple[str, str]], path: str, ip: str, prefix: int, guid: str
) -> None:
    try:
        if not available(ip, prefix):
            raise ValueError("Сеть изменилась. Обновите список сетей.")
        result.put((probe(path, ip, prefix, guid), ""))
    except ValueError as exc:
        result.put(("", str(exc)))
    except OSError:
        result.put(
            (
                "",
                "Откройте папку в Проводнике. Проверьте адрес, пароль и право записи.",
            )
        )


class LanDialog(QDialog):
    """Select one adapter and optionally prove access to an existing protected share."""

    def __init__(
        self,
        settings: NetworkSettings,
        profile: Path,
        parent: QWidget | None = None,
        *,
        demo: bool = False,
    ) -> None:
        super().__init__(parent)
        self.settings = replace(settings)
        self.profile = profile
        self.demo = demo
        self.setWindowTitle("Локальная сеть · EasyMessage")
        self.setFixedWidth(580)
        self.resize(580, 460)
        self._result: SimpleQueue[tuple[str, str]] = SimpleQueue()
        self._timer = QTimer(self)
        self._timer.setInterval(100)
        self._timer.timeout.connect(self._poll)
        self._checked = ""
        self._checked_adapter = ""
        self._busy = False
        layout = QVBoxLayout(self)
        layout.setContentsMargins(26, 22, 26, 24)
        layout.setSpacing(12)
        header = QHBoxLayout()
        header.addWidget(label("Локальная сеть", "Title"))
        header.addStretch()
        header.addWidget(label("Только LAN" if settings.lan_address else "Без интернета", "Pill"))
        layout.addLayout(header)
        layout.addWidget(
            label(
                "Для чатов и звонков оба ПК должны быть в одной домашней сети.",
                "Muted",
                True,
            )
        )

        layout.addWidget(label("1   Сеть этого компьютера"))
        row = QHBoxLayout()
        self.network = QComboBox()
        self.network.setMinimumWidth(250)
        self.network.setAccessibleName("Сеть этого компьютера")
        self.network.currentIndexChanged.connect(self._invalidate)
        row.addWidget(self.network, 1)
        self.reload = QPushButton("Обновить")
        self.reload.clicked.connect(self.refresh)
        row.addWidget(self.reload)
        layout.addLayout(row)
        self.bypass = QCheckBox("Подключаться к LAN напрямую, в обход VPN и прокси")
        self.bypass.setChecked(bool(settings.lan_adapter))
        self.bypass.setToolTip(
            "Только для EasyMessage. Если VPN блокирует LAN, разрешите доступ "
            "к локальной сети в его настройках. Маршрут общей папки выбирает Windows."
        )
        layout.addWidget(self.bypass)

        layout.addWidget(label("2   Доставка сообщений"))
        self.mode = QComboBox()
        self.mode.setAccessibleName("Доставка сообщений")
        self.mode.addItems(
            [
                "Напрямую · очередь на этом ПК",
                "Общая папка на этом ПК",
                "Папка на другом ПК или NAS",
                "USB-диск на роутере",
            ]
        )
        self.mode.setCurrentIndex(
            3
            if settings.lan_router
            else 2
            if settings.lan_folder.startswith("\\\\")
            else 1
            if settings.lan_folder
            else 0
        )
        layout.addWidget(self.mode)
        self.guide = label("", "Muted", True)
        layout.addWidget(self.guide)
        self.panel = QFrame()
        self.panel.setObjectName("Card")
        self.panel.setMinimumHeight(157)
        box = QVBoxLayout(self.panel)
        box.setContentsMargins(14, 12, 14, 12)
        box.setSpacing(9)
        folder = QHBoxLayout()
        self.path = QLineEdit(settings.lan_folder)
        self.path.setAccessibleName("Папка доставки")
        self.path.setMaxLength(512)
        self.path.textChanged.connect(self._invalidate)
        folder.addWidget(self.path, 1)
        self.browse = QPushButton("Обзор…")
        self.browse.clicked.connect(self.choose_folder)
        folder.addWidget(self.browse)
        box.addLayout(folder)
        check = QHBoxLayout()
        self.test = QPushButton("Проверить папку")
        self.test.setObjectName("Outline")
        self.test.clicked.connect(self.check)
        check.addWidget(self.test)
        self.box_code = label("", "Green", True)
        check.addWidget(self.box_code, 1)
        box.addLayout(check)
        box.addWidget(
            label(
                "Сравните код папки на обоих ПК. Ключи и история остаются на вашем устройстве.",
                "Muted",
                True,
            )
        )
        layout.addWidget(self.panel)
        layout.addWidget(label("3   Добавьте друг друга"))
        layout.addWidget(
            label(
                "Сохраните карточки через Ctrl+I. Обменяйтесь файлами на флешке и "
                "откройте их через Ctrl+N. Для доставки через папку сверьте ключи лично.",
                "Muted",
                True,
            )
        )
        self.status = label("", "Error", True)
        self.status.hide()
        layout.addWidget(self.status)
        layout.addStretch()
        bottom = QHBoxLayout()
        self.restore = QPushButton("Выйти из LAN")
        self.restore.setVisible(bool(settings.lan_address))
        self.restore.setToolTip("Вернуть прежние настройки интернета и Tor")
        self.restore.setAutoDefault(False)
        self.restore.clicked.connect(self.disable)
        bottom.addWidget(self.restore)
        bottom.addStretch()
        cancel = QPushButton("Отмена")
        cancel.clicked.connect(self.reject)
        bottom.addWidget(cancel)
        self.save = QPushButton("Применить" if settings.lan_address else "Включить LAN")
        self.save.setObjectName("Primary")
        self.save.setIcon(icon("shield", "#172015"))
        self.save.clicked.connect(self.apply)
        self.save.setDefault(True)
        bottom.addWidget(self.save)
        layout.addLayout(bottom)
        self.mode.currentIndexChanged.connect(self._mode_changed)
        self.bypass.toggled.connect(self.refresh)
        self.bypass.toggled.connect(self._picker_mode)
        self._mode_changed()
        self.refresh()
        if settings.lan_folder and self.network.currentData() == (
            settings.lan_address,
            settings.lan_prefix,
        ):
            self._checked = settings.lan_box_id
            self._checked_adapter = settings.lan_adapter
            self._show_code()
        if settings.tor_only:
            self._error(
                "Включён режим «Только Tor». Сначала отключите его в «Соединении» (Ctrl+,)."
            )
            self.save.setEnabled(False)
            self.mode.setEnabled(False)
            self.bypass.setEnabled(False)
        if demo:
            self.save.setEnabled(False)
            self.test.setEnabled(False)
            self.browse.setEnabled(False)

    def refresh(self) -> None:
        """Refresh available interfaces without connecting to any peer."""
        previous = self.network.currentData()
        self.network.clear()
        choices = [("Wi-Fi", "192.168.1.24", 24)] if self.demo else interfaces()
        if self.bypass.isChecked() and not self.demo:
            physical = []
            for name, ip, bits in choices:
                try:
                    windows_lan.adapter(ip, bits)
                except OSError:
                    continue
                physical.append((name, ip, bits))
            choices = physical
        for name, ip, bits in choices:
            self.network.addItem(f"{name}   ·   {ip}", (ip, bits))
            if (ip, bits) == previous or (not previous and ip == self.settings.lan_address):
                self.network.setCurrentIndex(self.network.count() - 1)
        if not choices:
            self._error(
                windows_lan.NO_INTERFACE
                if self.bypass.isChecked()
                else "Подключите Wi-Fi или кабель Ethernet и нажмите «Обновить»."
            )
        elif (
            not previous
            and self.settings.lan_address
            and self.settings.lan_address not in [i[1] for i in choices]
        ):
            self.network.setCurrentIndex(-1)
            self._error("Прежний адрес недоступен. Выберите сеть и передайте новую карточку.")

    def _error(self, message: str) -> None:
        self.status.setText(message)
        self.status.setVisible(bool(message))
        self.setMinimumHeight((635 if self.mode.currentIndex() else 449) + (54 if message else 0))

    def _invalidate(self) -> None:
        self._checked = ""
        self.box_code.clear()
        if not self.settings.tor_only:
            self._error("")

    def _picker_mode(self) -> None:
        # The Windows picker can access SMB before the application receives its path.
        self.browse.setVisible(not (self.bypass.isChecked() and self.mode.currentIndex() in (2, 3)))

    def _mode_changed(self) -> None:
        self._picker_mode()
        self._invalidate()
        index = self.mode.currentIndex()
        self.panel.setVisible(index > 0)
        self.setMinimumHeight(635 if index else 449)
        self.guide.setText(
            (
                "Сообщения отправятся, когда оба приложения будут открыты в одной сети.",
                "В свойствах отдельной папки выберите «Доступ» → «Общий доступ». "
                "Разрешите чтение и запись пользователю с паролем. Оставьте ПК включённым.",
                "Откройте папку в Проводнике и войдите по паролю. Вставьте путь с IP "
                "компьютера. Оставьте этот компьютер включённым.",
                "Подключите USB-диск. В настройках роутера включите SMB 2/3 с паролем "
                "и правом записи только для домашней сети. Откройте папку в Проводнике.",
            )[index]
        )
        self.path.setPlaceholderText(r"D:\Chat" if index == 1 else r"\\192.168.1.10\Chat")
        if self.sender() is self.mode:
            self.path.clear()
        if not self.network.count():
            self._error(
                windows_lan.NO_INTERFACE
                if self.bypass.isChecked()
                else "Подключите Wi-Fi или кабель Ethernet и нажмите «Обновить»."
            )
        QTimer.singleShot(0, self, self.adjustSize)

    def choose_folder(self) -> None:
        """Open the native Windows directory picker without blocking Qt timers."""
        dialog = QFileDialog(self, "Папка для зашифрованной доставки")
        dialog.setFileMode(QFileDialog.FileMode.Directory)
        dialog.setOption(QFileDialog.Option.ShowDirsOnly)
        dialog.setSupportedSchemes(["file"])
        dialog.fileSelected.connect(lambda path: self.path.setText(str(Path(path))))
        dialog.finished.connect(dialog.deleteLater)
        dialog.open()

    def _set_busy(self, value: bool) -> None:
        self._busy = value
        for widget in (
            self.network,
            self.bypass,
            self.mode,
            self.path,
            self.browse,
            self.test,
            self.save,
            self.reload,
            self.restore,
        ):
            widget.setEnabled(not value)

    def check(self) -> None:
        """Test access in a worker that never holds a reference to Qt widgets or keys."""
        if self.demo or self.settings.tor_only or self._busy:
            return
        self._invalidate()
        network = self.network.currentData()
        if not network:
            self._error("Подключитесь к локальной сети.")
            return
        path = self.path.text().strip()
        if not path:
            self._error("Выберите папку или вставьте путь из Проводника.")
            return
        folder = Path(path)
        if (self.mode.currentIndex() == 1) == folder.drive.startswith("\\\\"):
            self._error("Выберите место хранения, соответствующее пути к папке.")
            return
        if self.profile in (folder, *folder.parents) or folder in self.profile.parents:
            self._error("Выберите отдельную папку за пределами профиля EasyMessage.")
            return
        try:
            guid = windows_lan.adapter(*network)[1] if self.bypass.isChecked() else ""
        except OSError:
            self._error(windows_lan.NO_INTERFACE)
            return
        self._checked_adapter = guid
        self._set_busy(True)
        self.box_code.setText("Проверяем доступ…")
        Thread(target=_check_folder, args=(self._result, path, *network, guid), daemon=True).start()
        self._timer.start()
        QTimer.singleShot(8000, self, self._pending_hint)

    def _pending_hint(self) -> None:
        if self._busy:
            self.box_code.setText("Папка не отвечает. Можно отменить настройку.")

    def _show_code(self) -> None:
        self.box_code.setText("Код папки  ·  " + self._checked[:8].upper())

    def _poll(self) -> None:
        try:
            self._checked, error = self._result.get_nowait()
        except Empty:
            return
        self._timer.stop()
        self._set_busy(False)
        self.box_code.clear()
        if error:
            self._error(error)
        else:
            self._show_code()
            if self.mode.currentIndex() == 1:
                address, _ = self.network.currentData()
                share = Path(self.path.text().strip()).name
                self.guide.setText(
                    "Если имя общего ресурса совпадает с именем папки, на другом ПК "
                    f"введите  \\\\{address}\\{share}"
                )

    def apply(self) -> None:
        """Keep Internet preferences intact for a later return from LAN mode."""
        network = self.network.currentData()
        if self._busy or self.demo:
            return
        if not network:
            self._error("Выберите сеть этого компьютера.")
            return
        shared = bool(self.mode.currentIndex())
        if shared and not self._checked:
            self._error("Нажмите «Проверить папку» перед подключением.")
            return
        try:
            guid = windows_lan.adapter(*network)[1] if self.bypass.isChecked() else ""
        except OSError:
            self._error(windows_lan.NO_INTERFACE)
            return
        if shared and self._checked_adapter != guid:
            self._error("Адаптер изменился. Проверьте папку заново.")
            return
        try:
            result = replace(
                self.settings,
                lan_adapter=guid,
                lan_address=network[0],
                lan_prefix=network[1],
                lan_folder=self.path.text().strip() if shared else "",
                lan_router=self.mode.currentIndex() == 3,
                lan_box_id=self._checked if shared else "",
            )
            result.validate()
        except ValueError as exc:
            self._error(str(exc))
            return
        self.settings = result
        self.accept()

    def disable(self) -> None:
        """Restore the previous Internet transport and stop polling the folder."""
        self.settings = replace(
            self.settings,
            lan_adapter="",
            lan_address="",
            lan_prefix=0,
            lan_folder="",
            lan_box_id="",
            lan_router=False,
        )
        self.accept()
