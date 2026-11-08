"""A staged profile editor: public presentation and device-local appearance."""

from dataclasses import asdict
from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QCheckBox,
    QColorDialog,
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from easymessage.models import (
    MAX_ABOUT_LENGTH,
    Appearance,
    LocalProfile,
    PublicProfile,
    validate_color,
)
from easymessage.ui.dialogs import label
from easymessage.ui.profile_widgets import (
    AvatarCropDialog,
    AvatarLabel,
    ProfileCard,
    read_avatar_source,
)
from easymessage.ui.theme import stylesheet


class ColorPicker(QWidget):
    """Named color presets plus arbitrary RGB selection through the native picker."""

    changed = Signal(str)

    def __init__(self, value: str) -> None:
        super().__init__()
        self.value = value
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(7)
        for color in ("#b4df93", "#8dbef3", "#c3a2ee", "#edac9a", "#dfc47a"):
            swatch = QPushButton()
            swatch.setFixedSize(25, 25)
            swatch.setToolTip(color)
            swatch.setAccessibleName(f"Выбрать цвет {color}")
            swatch.setStyleSheet(f"background: {color}; border-radius: 12px; padding: 0;")
            swatch.clicked.connect(lambda checked=False, value=color: self.set_color(value))
            layout.addWidget(swatch)
        self.custom = QPushButton("Свой цвет…")
        self.custom.setObjectName("Outline")
        self.custom.setToolTip(value)
        self.custom.clicked.connect(self.choose)
        layout.addWidget(self.custom)
        layout.addStretch()

    def set_color(self, color: str) -> None:
        """Commit a valid RGB choice to this draft, never arbitrary stylesheet text."""
        validate_color(color)
        self.value = color
        self.custom.setToolTip(color)
        self.custom.setStyleSheet(f"border: 1px solid {color};")
        self.changed.emit(color)

    def choose(self) -> None:
        """Open the system color picker without modifying the saved profile."""
        color = QColorDialog.getColor(QColor(self.value), self, "Выберите свой цвет")
        if color.isValid():
            self.set_color(color.name())


class ProfileEditor(QDialog):
    """Edit an isolated draft with live previews; Cancel discards every change."""

    def __init__(
        self, profile: LocalProfile, public_key: str, parent: QWidget | None = None
    ) -> None:
        super().__init__(parent)
        self.profile = LocalProfile.from_dict(asdict(profile))
        self.public_key = public_key
        self.avatar_data = profile.public.avatar
        self.setWindowTitle("Мой профиль · EasyMessage")
        self.setObjectName("ProfileEditor")
        self.resize(960, 780)
        self.setMinimumSize(880, 680)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 26, 28, 24)
        layout.setSpacing(14)
        layout.addWidget(label("ЛИЧНОЕ ПРОСТРАНСТВО", "Eyebrow"))
        layout.addWidget(label("Профиль, который похож на вас", "Title"))
        layout.addWidget(label("Фото и пара слов о себе. Всё остальное — в вашем стиле.", "Muted"))
        columns = QHBoxLayout()
        columns.setSpacing(28)
        self.tabs = QTabWidget()
        self.tabs.addTab(self._identity_tab(), "Профиль")
        self.tabs.addTab(self._appearance_tab(), "Оформление")
        columns.addWidget(self.tabs, 1)
        right = QFrame()
        right.setObjectName("Card")
        right.setFixedWidth(300)
        preview = QVBoxLayout(right)
        preview.setContentsMargins(18, 20, 18, 20)
        preview.setSpacing(16)
        preview.addWidget(label("ТАК ВАС ВИДЯТ СОБЕСЕДНИКИ", "Eyebrow"))
        self.card_container = QVBoxLayout()
        preview.addLayout(self.card_container)
        self.visibility_hint = label("", "Muted", True)
        preview.addWidget(self.visibility_hint)
        preview.addStretch()
        preview.addWidget(label("ВАШ КЛЮЧ ОСТАЁТСЯ ПРЕЖНИМ", "Eyebrow"))
        preview.addWidget(
            label("Смена фото, имени и цвета не меняет ключи, контакты или историю.", "Muted", True)
        )
        columns.addWidget(right)
        layout.addLayout(columns, 1)
        self.error = label("", "Error", True)
        self.error.hide()
        layout.addWidget(self.error)
        footer = QHBoxLayout()
        footer.addWidget(label("Изменения применятся после сохранения.", "Muted"))
        footer.addStretch()
        cancel = QPushButton("Отмена")
        cancel.clicked.connect(self.reject)
        footer.addWidget(cancel)
        self.save_button = QPushButton("Сохранить профиль")
        self.save_button.setObjectName("Primary")
        self.save_button.clicked.connect(self.save)
        footer.addWidget(self.save_button)
        layout.addLayout(footer)
        self._connect_changes()
        self.update_preview()

    def _identity_tab(self) -> QWidget:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        widget = QWidget()
        layout = QVBoxLayout(widget)
        layout.setContentsMargins(0, 10, 12, 10)
        layout.setSpacing(12)
        photo = QHBoxLayout()
        self.photo = AvatarLabel(self.profile.public.name, self.public_key, 72, self.profile.public)
        photo.addWidget(self.photo)
        name_box = QVBoxLayout()
        name_box.addWidget(label("Имя"))
        self.name_input = QLineEdit(self.profile.public.name)
        self.name_input.setMaxLength(80)
        self.name_input.setPlaceholderText("Как вас зовут?")
        self.name_input.setAccessibleName("Имя профиля")
        name_box.addWidget(self.name_input)
        photo.addLayout(name_box, 1)
        actions = QVBoxLayout()
        self.upload_button = QPushButton("Выбрать фото")
        self.upload_button.setObjectName("Outline")
        self.upload_button.clicked.connect(self.choose_avatar)
        actions.addWidget(self.upload_button)
        self.remove_button = QPushButton("Убрать фото")
        self.remove_button.clicked.connect(self.remove_avatar)
        actions.addWidget(self.remove_button)
        photo.addLayout(actions)
        layout.addLayout(photo)
        layout.addWidget(label("PNG, JPEG или WebP · кадрирование и масштаб", "Muted"))
        layout.addWidget(label("О себе"))
        self.about_input = QPlainTextEdit(self.profile.public.about)
        self.about_input.setPlaceholderText("Чем увлекаетесь? Что для вас важно?")
        self.about_input.setFixedHeight(80)
        self.about_input.setAccessibleName("Описание профиля")
        layout.addWidget(self.about_input)
        self.about_count = label("", "Muted")
        layout.addWidget(self.about_count, 0, Qt.AlignmentFlag.AlignRight)
        layout.addWidget(label("Цвет вашей карточки"))
        self.profile_color = ColorPicker(self.profile.public.color)
        layout.addWidget(self.profile_color)
        layout.addWidget(label("Обложка"))
        self.cover_input = QComboBox()
        for title, value in [
            ("Орбиты", "orbits"),
            ("Волны", "waves"),
            ("Геометрия", "grid"),
            ("Без узора", "solid"),
        ]:
            self.cover_input.addItem(title, value)
        self.cover_input.setCurrentIndex(self.cover_input.findData(self.profile.public.cover))
        layout.addWidget(self.cover_input)
        self.share_input = QCheckBox("Делиться фото, описанием и оформлением карточки")
        self.share_input.setChecked(self.profile.share_details)
        layout.addWidget(self.share_input)
        layout.addWidget(
            label(
                "Только с добавленными собеседниками, через E2EE. Имя передаётся всегда.",
                "Muted",
                True,
            )
        )
        layout.addStretch()
        scroll.setWidget(widget)
        return scroll

    def _appearance_tab(self) -> QWidget:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        widget = QWidget()
        layout = QVBoxLayout(widget)
        layout.setContentsMargins(0, 12, 12, 12)
        layout.setSpacing(14)
        layout.addWidget(label("Только на этом устройстве", "Green"))
        layout.addWidget(label("Эти настройки не передаются собеседникам.", "Muted", True))
        layout.addWidget(label("Тема приложения"))
        self.theme_input = QComboBox()
        for title, value in [
            ("Лес · тёмно-зелёная", "forest"),
            ("Полночь · тёмно-синяя", "midnight"),
            ("Графит · нейтральная", "graphite"),
        ]:
            self.theme_input.addItem(title, value)
        self.theme_input.setCurrentIndex(self.theme_input.findData(self.profile.appearance.theme))
        layout.addWidget(self.theme_input)
        layout.addWidget(label("Акцентный цвет интерфейса"))
        self.accent_input = ColorPicker(self.profile.appearance.accent)
        layout.addWidget(self.accent_input)
        row = QHBoxLayout()
        row.addWidget(label("Размер текста сообщений"))
        self.font_input = QSpinBox()
        self.font_input.setRange(12, 18)
        self.font_input.setSuffix(" px")
        self.font_input.setValue(self.profile.appearance.font_size)
        row.addWidget(self.font_input)
        layout.addLayout(row)
        layout.addWidget(label("Форма сообщений"))
        self.bubble_input = QComboBox()
        for title, value in [
            ("Округлая", "rounded"),
            ("Мягкие углы", "soft"),
            ("Прямоугольная", "square"),
        ]:
            self.bubble_input.addItem(title, value)
        self.bubble_input.setCurrentIndex(
            self.bubble_input.findData(self.profile.appearance.bubble_style)
        )
        layout.addWidget(self.bubble_input)
        self.compact_input = QCheckBox("Компактные диалоги и интервалы")
        self.compact_input.setChecked(self.profile.appearance.compact)
        layout.addWidget(self.compact_input)
        self.chat_preview = QFrame()
        self.chat_preview.setObjectName("Root")
        self.chat_preview.setMinimumHeight(158)
        self.chat_preview_layout = QVBoxLayout(self.chat_preview)
        self.chat_preview_layout.setContentsMargins(16, 16, 16, 16)
        layout.insertWidget(2, self.chat_preview)
        reset = QPushButton("Вернуть стандартное оформление")
        reset.setObjectName("Outline")
        reset.clicked.connect(self.reset_appearance)
        layout.addWidget(reset)
        layout.addStretch()
        scroll.setWidget(widget)
        return scroll

    def _connect_changes(self) -> None:
        self.name_input.textChanged.connect(self.update_preview)
        self.about_input.textChanged.connect(self.update_preview)
        for combo in (self.cover_input, self.theme_input, self.bubble_input):
            combo.currentIndexChanged.connect(self.update_preview)
        for picker in (self.profile_color, self.accent_input):
            picker.changed.connect(self.update_preview)
        self.share_input.toggled.connect(self.update_preview)
        self.compact_input.toggled.connect(self.update_preview)
        self.font_input.valueChanged.connect(self.update_preview)

    def collect(self) -> LocalProfile:
        """Validate a complete draft, keeping public and private fields separate."""
        return LocalProfile(
            public=PublicProfile(
                name=self.name_input.text(),
                about=self.about_input.toPlainText(),
                avatar=self.avatar_data,
                color=self.profile_color.value,
                cover=self.cover_input.currentData(),
            ),
            appearance=Appearance(
                theme=self.theme_input.currentData(),
                accent=self.accent_input.value,
                font_size=self.font_input.value(),
                compact=self.compact_input.isChecked(),
                bubble_style=self.bubble_input.currentData(),
            ),
            share_details=self.share_input.isChecked(),
        )

    def update_preview(self) -> None:
        """Refresh both previews locally without saving or broadcasting drafts."""
        count = len(self.about_input.toPlainText())
        self.about_count.setText(f"{count} / {MAX_ABOUT_LENGTH}")
        try:
            draft = self.collect()
        except ValueError as exc:
            self.error.setText(str(exc))
            self.error.show()
            self.save_button.setEnabled(False)
            return
        self.error.hide()
        self.save_button.setEnabled(True)
        self.remove_button.setEnabled(bool(self.avatar_data))
        self.photo.set_profile(draft.public.name, self.public_key, draft.public)
        while self.card_container.count():
            item = self.card_container.takeAt(0)
            if item and (widget := item.widget()):
                widget.deleteLater()
        self.card_container.addWidget(ProfileCard(draft.shared(), self.public_key))
        self.visibility_hint.setText(
            "Карточка обновится у собеседников при подключении."
            if draft.share_details
            else "После сохранения собеседникам будет передаваться только имя."
        )
        while self.chat_preview_layout.count():
            item = self.chat_preview_layout.takeAt(0)
            if item and (widget := item.widget()):
                widget.deleteLater()
        self.chat_preview.setStyleSheet(stylesheet(draft.appearance))
        for outgoing, text in [(False, "Здесь всё по-вашему."), (True, "Именно так мне нравится.")]:
            bubble = QFrame()
            bubble.setObjectName("BubbleOut" if outgoing else "BubbleIn")
            box = QVBoxLayout(bubble)
            box.setContentsMargins(12, 8 if draft.appearance.compact else 12, 12, 8)
            body = label(text)
            body.setObjectName("MessageBody")
            box.addWidget(body)
            self.chat_preview_layout.addWidget(
                bubble, 0, Qt.AlignmentFlag.AlignRight if outgoing else Qt.AlignmentFlag.AlignLeft
            )

    def choose_avatar(self) -> None:
        """Read and crop a user-selected file without persisting the source path."""
        filename, _ = QFileDialog.getOpenFileName(
            self, "Фото профиля", "", "Изображения (*.png *.jpg *.jpeg *.webp)"
        )
        if filename:
            self.load_avatar(Path(filename))

    def load_avatar(self, path: Path) -> None:
        """Stage an avatar only after successful decoding and crop acceptance."""
        try:
            dialog = AvatarCropDialog(read_avatar_source(path), self)
            if dialog.exec():
                self.avatar_data = dialog.result_avatar
                self.update_preview()
        except (ValueError, OSError) as exc:
            self.error.setText(str(exc))
            self.error.show()

    def remove_avatar(self) -> None:
        """Return to initials in the draft; Cancel still restores the original photo."""
        self.avatar_data = ""
        self.update_preview()

    def reset_appearance(self) -> None:
        """Reset just private appearance controls, preserving the public card."""
        defaults = Appearance()
        self.theme_input.setCurrentIndex(self.theme_input.findData(defaults.theme))
        self.accent_input.set_color(defaults.accent)
        self.font_input.setValue(defaults.font_size)
        self.bubble_input.setCurrentIndex(self.bubble_input.findData(defaults.bubble_style))
        self.compact_input.setChecked(defaults.compact)
        self.update_preview()

    def save(self) -> None:
        """Accept a validated draft for the application service to persist."""
        try:
            self.profile = self.collect()
            self.accept()
        except ValueError as exc:
            self.error.setText(str(exc))
            self.error.show()
