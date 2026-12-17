"""Local, memory-backed viewers for authenticated attachments and reviewed files."""

from codecs import getincrementaldecoder
from collections.abc import Callable
from html import escape
from pathlib import Path
from typing import Any

from PySide6.QtCore import QBuffer, QByteArray, QIODevice, QSize, Qt, QTimer, QUrl
from PySide6.QtGui import (
    QImage,
    QImageReader,
    QMovie,
    QPainter,
    QPixmap,
    QResizeEvent,
    QTextDocument,
)
from PySide6.QtMultimedia import QAudioOutput, QMediaPlayer
from PySide6.QtMultimediaWidgets import QVideoWidget
from PySide6.QtPdf import QPdfDocument
from PySide6.QtWidgets import (
    QDialog,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QSlider,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from easymessage.attachments import IMAGE_FORMATS, display_size, media_header, preview_kind
from easymessage.models import MAX_FILE_SIZE
from easymessage.ui.dialogs import label
from easymessage.ui.theme import icon

KINDS = {
    "pdf": "PDF",
    "markdown": "Markdown",
    "video": "Видео",
    "audio": "Аудио",
    "image": "Фото",
    "gif": "GIF",
    "file": "Файл",
}
MARKDOWN_LIMIT = 128 * 1024


def _buffer(data: bytes, parent: QWidget | None = None) -> QBuffer:
    buffer = QBuffer(parent)
    buffer.setData(data)
    buffer.open(QIODevice.OpenModeFlag.ReadOnly)
    return buffer


def raster_image(filename: str, data: bytes, bound: QSize) -> QImage:
    """Decode just the first raster frame with a fixed reader and bounded dimensions."""
    fmt = IMAGE_FORMATS.get(Path(filename).suffix.casefold())
    if not fmt or not 0 < len(data) <= MAX_FILE_SIZE:
        return QImage()
    source = _buffer(data)
    reader = QImageReader(source, fmt)
    reader.setAutoDetectImageFormat(False)
    reader.setAutoTransform(True)
    size = reader.size()
    if (
        size.isEmpty()
        or max(size.width(), size.height()) > 8192
        or size.width() * size.height() > 16_000_000
    ):
        return QImage()
    if size.width() > bound.width() or size.height() > bound.height():
        reader.setScaledSize(size.scaled(bound, Qt.AspectRatioMode.KeepAspectRatio))
    result = reader.read()
    if result.width() > bound.width() or result.height() > bound.height():
        result = result.scaled(
            bound, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation
        )
    return result


class LocalDocument(QTextDocument):
    """Block resource lookups, including file, network and inline image URLs."""

    def loadResource(self, type: int, name: QUrl | str, /) -> Any:
        """Return only a transparent placeholder or an empty resource."""
        if type == QTextDocument.ResourceType.ImageResource.value:
            image = QImage(1, 1, QImage.Format.Format_ARGB32)
            image.fill(Qt.GlobalColor.transparent)
            return image
        return QByteArray(b"")


def _clock(milliseconds: int) -> str:
    minutes, seconds = divmod(max(0, milliseconds) // 1000, 60)
    return f"{minutes}:{seconds:02d}"


class PreviewDialog(QDialog):
    """Render a single attachment without a disk copy, external apps or autoplaying audio."""

    def __init__(
        self,
        filename: str,
        data: bytes,
        parent: QWidget,
        save: Callable[[], None] | None = None,
    ) -> None:
        super().__init__(parent)
        self.kind = preview_kind(filename)
        self.setWindowTitle("Просмотр · EasyMessage")
        self.resize(780, 630)
        self.setMinimumSize(480, 220)
        self.root = QVBoxLayout(self)
        self.root.setContentsMargins(20, 18, 20, 18)
        self.root.setSpacing(14)
        header = QHBoxLayout()
        header.addWidget(label(KINDS[self.kind], "Pill"))
        title = label(filename)
        title.setText(title.fontMetrics().elidedText(filename, Qt.TextElideMode.ElideMiddle, 300))
        title.setAccessibleName(filename)
        title.setToolTip(f"<qt>{escape(filename)}</qt>")
        header.addWidget(title, 1)
        header.addWidget(label(display_size(len(data)), "Muted"))
        self.root.addLayout(header)
        self.error = label("", "Error", True)
        self.error.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.error.hide()
        self.root.addWidget(self.error)
        self.content = QWidget()
        self.body = QVBoxLayout(self.content)
        self.body.setContentsMargins(0, 0, 0, 0)
        self.body.setSpacing(12)
        self.root.addWidget(self.content, 1)
        footer = QHBoxLayout()
        self.info = label("", "Muted")
        footer.addWidget(self.info, 1)
        if save:
            download = QPushButton(icon("download"), "Сохранить…")
            download.clicked.connect(save)
            footer.addWidget(download)
        close = QPushButton("Закрыть")
        close.setObjectName("Outline")
        close.clicked.connect(self.reject)
        footer.addWidget(close)
        self.root.addLayout(footer)
        self.pdf: QPdfDocument | None = None
        self.movie: QMovie | None = None
        self.player: QMediaPlayer | None = None
        self.source: QBuffer | None = None
        self.image = QPixmap()
        self._released = False
        if not 0 < len(data) <= MAX_FILE_SIZE:
            self._invalid()
        elif self.kind == "markdown":
            self._markdown(data)
        elif self.kind == "pdf" and b"%PDF-" in data[:1024]:
            self._pdf(data)
        elif self.kind in ("image", "gif"):
            self._picture(filename, data)
        elif self.kind in ("audio", "video") and media_header(data):
            self._media(data)
        else:
            self._invalid()
        for action in self.findChildren(QPushButton):
            action.setAutoDefault(False)

    def _invalid(
        self, message: str = "Не удалось открыть файл. Проверьте формат и содержимое."
    ) -> None:
        if self._released:
            return
        if self.player:
            self.player.stop()
        self.content.hide()
        self.info.clear()
        self.error.setText(message)
        self.error.show()
        self.resize(560, 220)

    def _markdown(self, data: bytes) -> None:
        try:
            decoder = getincrementaldecoder("utf-8-sig")()
            text = decoder.decode(data[:MARKDOWN_LIMIT], final=len(data) <= MARKDOWN_LIMIT)
            if "\x00" in text:
                raise ValueError
        except ValueError:
            self._invalid("Для просмотра нужен Markdown в кодировке UTF-8.")
            return
        edit = QTextEdit()
        edit.setReadOnly(True)
        edit.setAcceptDrops(False)
        edit.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
            | Qt.TextInteractionFlag.TextSelectableByKeyboard
        )
        edit.setStyleSheet(
            "QTextEdit { background: #17211d; border-radius: 10px; font-size: 15px; }"
        )
        document = LocalDocument(edit)
        document.setDocumentMargin(22)
        edit.setDocument(document)
        features = QTextDocument.MarkdownFeature
        document.setMarkdown(text, features.MarkdownDialectGitHub | features.MarkdownNoHTML)
        self.body.addWidget(edit)
        self.info.setText("Первые 128 КБ" if len(data) > MARKDOWN_LIMIT else "UTF-8")

    def _canvas(self) -> QHBoxLayout:
        self.viewport_area = QScrollArea()
        self.viewport_area.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.canvas = QLabel()
        self.canvas.setScaledContents(True)
        self.viewport_area.setWidget(self.canvas)
        self.body.addWidget(self.viewport_area, 1)
        controls = QHBoxLayout()
        self.body.addLayout(controls)
        self.fit = QPushButton("Вписать")
        self.fit.setCheckable(True)
        self.fit.setChecked(True)
        self.fit.toggled.connect(self._scale)
        controls.addWidget(self.fit)
        self.actual = QPushButton("100 %")
        self.actual.clicked.connect(lambda: self.fit.setChecked(False))
        controls.addWidget(self.actual)
        controls.addStretch()
        return controls

    def resizeEvent(self, event: QResizeEvent) -> None:
        """Keep the fitted frame proportional when the viewer changes size."""
        super().resizeEvent(event)
        if not self.image.isNull():
            QTimer.singleShot(0, self, self._scale)

    def _scale(self) -> None:
        if self.image.isNull() or self._released:
            return
        size = self.image.size()
        if self.fit.isChecked():
            available = self.viewport_area.viewport().size()
            if size.width() > available.width() or size.height() > available.height():
                size.scale(available, Qt.AspectRatioMode.KeepAspectRatio)
                size = size.expandedTo(QSize(1, 1))
        self.canvas.resize(size)
        self.actual.setEnabled(self.fit.isChecked())
        self.fit.setText("Вписано" if self.fit.isChecked() else "Вписать")

    def _picture(self, filename: str, data: bytes) -> None:
        image = raster_image(filename, data, QSize(8192, 8192))
        if image.isNull():
            self._invalid("Не удалось прочитать изображение или превышен лимит 16 Мп.")
            return
        self.image = QPixmap.fromImage(image)
        controls = self._canvas()
        self.info.setText(f"{image.width()} × {image.height()}")
        self.canvas.setPixmap(self.image)
        if self.kind == "gif":
            self.source = _buffer(data, self)
            movie = self.movie = QMovie(self.source, b"gif", self)
            movie.setCacheMode(QMovie.CacheMode.CacheNone)
            if not movie.isValid():
                self._invalid()
                return
            self.canvas.setMovie(movie)
            toggle = QPushButton("Пауза")
            controls.addWidget(toggle)

            def animate() -> None:
                if movie.state() == QMovie.MovieState.NotRunning:
                    movie.start()
                else:
                    movie.setPaused(movie.state() == QMovie.MovieState.Running)

            toggle.clicked.connect(animate)
            movie.stateChanged.connect(
                lambda state: toggle.setText(
                    "Пауза" if state == QMovie.MovieState.Running else "Запустить"
                )
            )
            movie.error.connect(lambda: self._invalid())
            movie.start()
        self._scale()

    def _pdf(self, data: bytes) -> None:
        self.source = _buffer(data, self)
        self.pdf = QPdfDocument(self)
        self.page = 0
        controls = self._canvas()
        self.previous = QPushButton("Назад")
        self.forward = QPushButton("Далее")
        self.counter = label("")
        controls.addWidget(self.previous)
        controls.addWidget(self.counter)
        controls.addWidget(self.forward)
        self.previous.clicked.connect(lambda: self._page(self.page - 1))
        self.forward.clicked.connect(lambda: self._page(self.page + 1))
        self.previous.setEnabled(False)
        self.forward.setEnabled(False)
        self.pdf.statusChanged.connect(self._pdf_status)
        self.pdf.passwordRequired.connect(lambda: self._invalid("PDF защищён паролем."))
        self.pdf.load(self.source)

    def _pdf_status(self, state: QPdfDocument.Status) -> None:
        if self._released:
            return
        if state == QPdfDocument.Status.Ready:
            self._page(0)
        elif state == QPdfDocument.Status.Error and not self.error.text():
            self._invalid()

    def _page(self, page: int) -> None:
        if not self.pdf or self._released:
            return
        if not 0 <= page < self.pdf.pageCount():
            self._invalid()
            return
        size = self.pdf.pagePointSize(page)
        if not (0 < size.width() <= 20000 and 0 < size.height() <= 20000):
            self._invalid()
            return
        target = size.toSize().scaled(1800, 1800, Qt.AspectRatioMode.KeepAspectRatio)
        if target.isEmpty():
            self._invalid()
            return
        frame = self.pdf.render(page, target)
        if frame.isNull():
            self._invalid()
            return
        self.image = QPixmap(target)
        self.image.fill(Qt.GlobalColor.white)
        painter = QPainter(self.image)
        painter.drawImage(0, 0, frame)
        painter.end()
        self.canvas.setPixmap(self.image)
        self.page = page
        self.viewport_area.verticalScrollBar().setValue(0)
        self.previous.setEnabled(page > 0)
        self.forward.setEnabled(page + 1 < self.pdf.pageCount())
        self.counter.setText(f"{page + 1} / {self.pdf.pageCount()}")
        self._scale()

    def _media(self, data: bytes) -> None:
        self.source = _buffer(data, self)
        player = self.player = QMediaPlayer(self)
        output = QAudioOutput(self)
        output.setVolume(0.6)
        player.setAudioOutput(output)
        if self.kind == "video":
            screen = QVideoWidget()
            self.body.addWidget(screen, 1)
            player.setVideoOutput(screen)
        else:
            self.resize(640, 250)
            art = QLabel()
            art.setAlignment(Qt.AlignmentFlag.AlignCenter)
            art.setPixmap(icon("headphones", "#b4df93", 52).pixmap(52, 52))
            self.body.addWidget(art, 1)
        self.seek = QSlider(Qt.Orientation.Horizontal)
        self.seek.setAccessibleName("Позиция воспроизведения")
        self.seek.setEnabled(False)
        self.seek.setRange(0, 0)
        self.body.addWidget(self.seek)
        row = QHBoxLayout()
        self.body.addLayout(row)
        self._initial_label = "Смотреть" if self.kind == "video" else "Слушать"
        self.play = QPushButton(self._initial_label)
        self.play.setObjectName("Primary")
        self.play.setEnabled(False)
        self.play.clicked.connect(self._toggle)
        row.addWidget(self.play)
        self.time = label("0:00 / 0:00")
        row.addWidget(self.time)
        row.addStretch()
        row.addWidget(label("Громкость", "Muted"))
        volume = QSlider(Qt.Orientation.Horizontal)
        volume.setAccessibleName("Громкость плеера")
        volume.setRange(0, 100)
        volume.setValue(60)
        volume.setFixedWidth(104)
        volume.valueChanged.connect(lambda value: output.setVolume(value / 100))
        row.addWidget(volume)
        self.seek.sliderMoved.connect(player.setPosition)
        self.seek.actionTriggered.connect(lambda: player.setPosition(self.seek.sliderPosition()))
        player.positionChanged.connect(self._position)
        player.durationChanged.connect(lambda: self._position(player.position()))
        player.seekableChanged.connect(self.seek.setEnabled)
        player.mediaStatusChanged.connect(self._media_state)
        player.playbackStateChanged.connect(self._playback_state)
        player.errorOccurred.connect(lambda: self._invalid("Файл повреждён или кодек недоступен."))
        self.info.setText("Загрузка…")
        player.setSourceDevice(self.source)

    def _playback_state(self, state: QMediaPlayer.PlaybackState) -> None:
        if not self.player or self._released:
            return
        if state == QMediaPlayer.PlaybackState.PlayingState:
            self.play.setText("Пауза")
        elif self.player.mediaStatus() == QMediaPlayer.MediaStatus.EndOfMedia:
            self.play.setText("Повторить")
        elif self.player.position() == 0:
            self.play.setText(self._initial_label)
        else:
            self.play.setText("Продолжить")

    def _position(self, position: int) -> None:
        if self.player and not self._released:
            duration = self.player.duration()
            self.time.setText(f"{_clock(position)} / {_clock(duration)}")
            if not self.seek.isSliderDown():
                self.seek.setRange(0, min(2**31 - 1, max(0, duration)))
                self.seek.setValue(max(0, min(position, self.seek.maximum())))

    def _media_state(self, state: QMediaPlayer.MediaStatus) -> None:
        if not self.player or self._released:
            return
        status = QMediaPlayer.MediaStatus
        if state == status.InvalidMedia:
            self._invalid("Файл повреждён или кодек недоступен.")
        elif state == status.LoadedMedia:
            if not (self.player.hasVideo() if self.kind == "video" else self.player.hasAudio()):
                self._invalid()
                return
            if self.kind == "video" and not self.play.isEnabled():
                # Prime the video sink with a still frame, without starting playback.
                self.player.pause()
            self.play.setEnabled(True)
            self.info.clear()
        elif state == status.EndOfMedia:
            self.play.setText("Повторить")

    def _toggle(self) -> None:
        if self.player and not self._released:
            if self.player.isPlaying():
                self.player.pause()
            else:
                self.player.play()

    def done(self, result: int) -> None:
        """Detach decoders before releasing their shared memory buffer."""
        self._released = True
        if self.player:
            self.player.stop()
            self.player.setSource(QUrl())
        if self.movie:
            self.movie.stop()
        if self.pdf:
            self.pdf.close()
        if self.source:
            self.source.close()
        super().done(result)
