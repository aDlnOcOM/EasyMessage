"""File drops, attachment cards and explicit review before queueing a batch."""

from collections.abc import Callable
from html import escape
from pathlib import Path

from PySide6.QtCore import QSize, Qt, QTimer
from PySide6.QtGui import (
    QDragEnterEvent,
    QDragLeaveEvent,
    QDragMoveEvent,
    QDropEvent,
    QIcon,
    QPaintEvent,
    QPixmap,
)
from PySide6.QtWidgets import (
    QDialog,
    QFrame,
    QHBoxLayout,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from easymessage.attachments import (
    MAX_BATCH,
    Selection,
    display_size,
    local_drop_path,
    preview_kind,
)
from easymessage.ui.dialogs import label
from easymessage.ui.previews import KINDS, PreviewDialog
from easymessage.ui.theme import icon


def drop_paths(event: QDropEvent) -> list[Path]:
    """Accept only local file URLs and copy operations, never move a source file."""
    if not event.possibleActions() & Qt.DropAction.CopyAction:
        return []
    mime = event.mimeData()
    if not mime.hasUrls():
        return []
    urls = mime.urls()
    if not 0 < len(urls) <= MAX_BATCH:
        return []
    paths = []
    for url in urls:
        if not url.isLocalFile() or url.authority() or url.hasQuery() or url.hasFragment():
            return []
        path = Path(url.toLocalFile())
        if not local_drop_path(path):
            return []
        paths.append(path)
    return paths


class DropArea(QWidget):
    """Highlight the chat during a drag and pin its recipient until the drop."""

    def __init__(
        self, current: Callable[[], str | None], review: Callable[[str, list[Path]], None]
    ) -> None:
        super().__init__()
        self.setAcceptDrops(True)
        self.current = current
        self.review = review
        self.target: str | None = None
        self.hint = label("", wrap=True)
        self.hint.setParent(self)
        self.hint.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self.hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.hint.setStyleSheet(
            "background: rgba(25, 46, 35, 235); color: #ceefaf; border: 2px dashed #a8d88d;"
            "border-radius: 14px; font-size: 18px; font-weight: 600;"
        )
        self.hint.hide()

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        """Show the drop target without opening any of the files."""
        self.target = self.current()
        if not self.target or not drop_paths(event):
            self.target = None
            event.ignore()
            return
        self.hint.setText(f"Прикрепить к сообщению\nДо {MAX_BATCH} файлов по 8 МБ")
        self.hint.setGeometry(self.rect().adjusted(12, 12, -12, -12))
        self.hint.raise_()
        self.hint.show()
        self.dragMoveEvent(event)

    def dragMoveEvent(self, event: QDragMoveEvent) -> None:
        """Keep the operation a copy even when the user holds Shift."""
        if (
            self.target
            and self.current() == self.target
            and event.possibleActions() & Qt.DropAction.CopyAction
        ):
            event.setDropAction(Qt.DropAction.CopyAction)
            event.accept()
        else:
            event.ignore()

    def dragLeaveEvent(self, event: QDragLeaveEvent) -> None:
        """Clear the overlay when a drag is cancelled."""
        self.target = None
        self.hint.hide()
        event.accept()

    def dropEvent(self, event: QDropEvent) -> None:
        """Review the paths only if the original chat is still active."""
        peer, self.target = self.target, None
        self.hint.hide()
        paths = drop_paths(event)
        if not peer or self.current() != peer or not paths:
            event.ignore()
            return
        event.setDropAction(Qt.DropAction.CopyAction)
        event.accept()
        self.review(peer, paths)


class Thumbnail(QPushButton):
    """Load one still frame only after this chat card has actually become visible."""

    def __init__(self, load: Callable[[], QPixmap]) -> None:
        super().__init__()
        self.load = load
        self.pending = True
        self.setFixedSize(302, 164)
        self.setStyleSheet("padding: 0; background: #101714; border-radius: 8px;")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setAccessibleName("Открыть изображение")

    def paintEvent(self, event: QPaintEvent) -> None:
        """Defer the first read until after layout and scroll restoration."""
        super().paintEvent(event)
        if self.pending:
            self.pending = False
            QTimer.singleShot(120, self, self._load)

    def _load(self) -> None:
        if self.visibleRegion().isEmpty():
            self.pending = True
            return
        image = self.load()
        if image.isNull():
            self.setText("Миниатюра недоступна")
        else:
            self.setIcon(QIcon(image))
            self.setIconSize(image.size())


def attachment_card(
    layout: QVBoxLayout,
    filename: str,
    size: int,
    thumbnail: Callable[[], QPixmap],
    preview: Callable[[], None],
    save: Callable[[], None],
) -> None:
    """Keep saving available even if a format cannot be decoded."""
    kind = preview_kind(filename)
    if kind in {"image", "gif"}:
        still = Thumbnail(thumbnail)
        still.clicked.connect(preview)
        layout.addWidget(still)
    title = label(filename)
    title.setText(title.fontMetrics().elidedText(filename, Qt.TextElideMode.ElideMiddle, 295))
    title.setAccessibleName(filename)
    title.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    title.setStyleSheet("font-weight: 600;")
    layout.addWidget(title)
    row = QHBoxLayout()
    row.setSpacing(7)
    row.addWidget(label(KINDS[kind], "Pill"))
    row.addWidget(label(display_size(size), "Muted"))
    row.addStretch()
    if kind != "file":
        show = QPushButton({"audio": "Слушать", "video": "Смотреть"}.get(kind, "Просмотр"))
        show.setObjectName("Outline")
        show.clicked.connect(preview)
        row.addWidget(show)
    download = QPushButton(icon("download", "#c6dcb4"), "Сохранить" if kind == "file" else "")
    download.setAccessibleName("Сохранить файл")
    download.setToolTip("Сохранить файл…")
    download.clicked.connect(save)
    row.addWidget(download)
    layout.addLayout(row)


class AttachmentReview(QDialog):
    """Review and remove individual local files before explicit submission."""

    def __init__(self, recipient: str, paths: list[Path], parent: QWidget) -> None:
        if len(paths) > MAX_BATCH:
            raise ValueError(f"Выберите не больше {MAX_BATCH} файлов за раз.")
        items = []
        skipped = []
        for path in dict.fromkeys(paths):
            try:
                items.append(Selection.inspect(path))
            except (ValueError, OSError) as exc:
                reason = str(exc) if isinstance(exc, ValueError) else "Файл недоступен."
                skipped.append(f"{path.name[:42]} · {reason}")
        if not items:
            raise ValueError(skipped[0] if skipped else "Выберите файл.")
        super().__init__(parent)
        self.setWindowTitle("Прикрепить файлы")
        self.setMinimumWidth(490)
        self.items = items
        self.viewer: PreviewDialog | None = None
        root = QVBoxLayout(self)
        root.setContentsMargins(22, 20, 22, 20)
        root.setSpacing(14)
        root.addWidget(label("Отправка файлов", "Title"))
        root.addWidget(label(f"Кому · {recipient}", "Green", True))
        area = QScrollArea()
        area.setWidgetResizable(True)
        content = QWidget()
        rows = QVBoxLayout(content)
        rows.setContentsMargins(0, 0, 6, 0)
        rows.setSpacing(6)
        area.setWidget(content)
        root.addWidget(area, 1)
        self.warning = label("", "Error", True)
        root.addWidget(self.warning)
        footer = QHBoxLayout()
        self.total = label("", "Muted")
        footer.addWidget(self.total, 1)
        cancel = QPushButton("Отмена")
        cancel.clicked.connect(self.reject)
        footer.addWidget(cancel)
        self.send = QPushButton("Отправить")
        self.send.setObjectName("Primary")
        self.send.clicked.connect(self.accept)
        footer.addWidget(self.send)
        root.addLayout(footer)
        for item in self.items:
            rows.addWidget(self._row(item))
        rows.addStretch()
        if skipped:
            self.warning.setText(f"Пропущено файлов — {len(skipped)}. {skipped[0]}")
        else:
            self.warning.hide()
        self._update_total()
        self.resize(560, 174 + min(6, len(self.items)) * 63 + (52 if skipped else 0))
        for button in self.findChildren(QPushButton):
            button.setAutoDefault(False)

    def _row(self, item: Selection) -> QWidget:
        frame = QFrame()
        frame.setObjectName("Card")
        row = QHBoxLayout(frame)
        row.setContentsMargins(12, 8, 8, 8)
        title = label(item.path.name)
        title.setText(
            title.fontMetrics().elidedText(item.path.name, Qt.TextElideMode.ElideMiddle, 255)
        )
        title.setAccessibleName(item.path.name)
        title.setToolTip(f"<qt>{escape(str(item.path))}</qt>")
        text = QVBoxLayout()
        text.setSpacing(4)
        text.addWidget(title)
        kind = preview_kind(item.path.name)
        text.addWidget(label(f"{KINDS[kind]}  ·  {display_size(item.size)}", "Muted"))
        row.addLayout(text, 1)
        if kind != "file":
            show = QPushButton("Просмотр")
            show.clicked.connect(lambda: self._preview(item))
            row.addWidget(show)
        remove = QPushButton(icon("close"), "")
        remove.setToolTip("Убрать из списка")
        remove.setAccessibleName(f"Убрать {item.path.name}")
        remove.setFixedSize(QSize(36, 36))

        def discard() -> None:
            self.items.remove(item)
            frame.hide()
            frame.deleteLater()
            self._update_total()
            if not self.items:
                self.reject()

        remove.clicked.connect(discard)
        row.addWidget(remove)
        return frame

    def _preview(self, item: Selection) -> None:
        try:
            contents = item.read()
        except (ValueError, OSError):
            self.warning.setText("Файл недоступен или изменился. Прикрепите его заново.")
            self.warning.show()
            return
        self.viewer = PreviewDialog(item.path.name, contents, self)
        self.viewer.finished.connect(self.viewer.deleteLater)
        self.viewer.finished.connect(self._clear_viewer)
        self.viewer.open()

    def _clear_viewer(self) -> None:
        self.viewer = None

    def _update_total(self) -> None:
        self.total.setText(display_size(sum(item.size for item in self.items)))
        self.send.setText(f"Отправить ({len(self.items)})")
        self.send.setEnabled(bool(self.items))

    def done(self, result: int) -> None:
        """Stop any active preview before the selection is released."""
        if self.viewer:
            self.viewer.reject()
        super().done(result)
